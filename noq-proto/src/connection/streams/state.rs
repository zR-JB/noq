use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque, btree_map},
    sync::Arc,
    vec::Vec,
};
use core::{convert::TryFrom, mem};

use tracing::{debug, trace};

use super::{
    PendingStream, PendingStreamsQueue, Recv, ResetAtOutcome, Retransmits, Send, SendState,
    ShouldTransmit, StreamEvent, StreamHalf,
};
use crate::{
    Dir, Duration, Instant, MAX_STREAM_COUNT, PathId, Side, StreamId, TransportError, VarInt,
    connection::{
        PacketBuilder,
        buffer_budget::{
            Allocation, AllocationError, BufferBudget, MIN_BUFFER_BYTES, SharedBudget,
        },
        packet_map::btree_entry_lease,
        paths::PathIdKey,
        spaces::{ControlKind, reserve_control_vec},
        stats::FrameStats,
    },
    frame::{self, FrameStruct},
    transport_parameters::TransportParameters,
};

#[derive(Debug)]
pub(super) struct StreamRecv(pub(super) Box<Recv>);

impl StreamRecv {
    pub(super) fn as_open_recv(&self) -> Option<&Recv> {
        Some(&self.0)
    }

    pub(super) fn as_open_recv_mut(&mut self) -> Option<&mut Recv> {
        Some(&mut self.0)
    }

    pub(super) fn into_inner(self) -> Box<Recv> {
        self.0
    }
}

struct StreamEvents {
    values: VecDeque<StreamEvent>,
    allocation: Allocation,
    allocation_failed: bool,
}

impl StreamEvents {
    fn new(budget: Arc<BufferBudget>) -> Self {
        Self {
            values: VecDeque::new(),
            allocation: Allocation { budget, bytes: 0 },
            allocation_failed: false,
        }
    }

    fn push_back(&mut self, event: StreamEvent) {
        if self.allocation_failed || self.values.contains(&event) {
            return;
        }
        let reserved = self.reserve(self.values.len() + 1);
        if reserved.is_ok() {
            self.values.push_back(event);
        }
        self.allocation_failed |= reserved.is_err();
    }

    fn reserve(&mut self, total: usize) -> Result<(), AllocationError> {
        if total <= self.values.capacity() {
            return Ok(());
        }
        let capacity = total.max(self.values.capacity().saturating_mul(2)).max(4);
        let mut allocation = self.allocation.budget.acquire(
            capacity
                .checked_mul(mem::size_of::<StreamEvent>())
                .ok_or(AllocationError)?,
        )?;
        let mut values = VecDeque::new();
        values
            .try_reserve_exact(capacity)
            .map_err(|_| AllocationError)?;
        let bytes = values
            .capacity()
            .checked_mul(mem::size_of::<StreamEvent>())
            .ok_or(AllocationError)?;
        allocation.resize(bytes)?;
        values.append(&mut self.values);
        self.values = values;
        self.allocation.absorb(allocation);
        self.allocation.resize(bytes)
    }

    fn pop_front(&mut self) -> Option<StreamEvent> {
        self.values.pop_front()
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.values = VecDeque::new();
        self.allocation.resize(0).expect("releasing stream events");
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamsBlocked {
    No,
    Unreported,
    Reported,
}

#[allow(unreachable_pub)] // fuzzing only
pub struct StreamsState {
    pub(super) side: Side,
    // Set of streams that are currently open, or could be immediately opened by the peer
    pub(super) send: BTreeMap<StreamId, Option<Box<Send>>>,
    pub(super) recv: BTreeMap<StreamId, Option<StreamRecv>>,
    send_allocation: Allocation,
    recv_allocation: Allocation,
    pub(super) blocked_allocation: Allocation,
    pub(super) allocation_failed: bool,
    pub(super) reassembly: Arc<BufferBudget>,
    pub(in crate::connection) transmit: Arc<BufferBudget>,
    slots: Arc<BufferBudget>,
    pub(super) next: [u64; 2],
    /// Maximum number of locally-initiated streams that may be opened over the lifetime of the
    /// connection so far, per direction
    pub(super) max: [u64; 2],
    /// Maximum number of remotely-initiated streams that may be opened.
    ///
    /// This is over the lifetime of the connection so far, per direction.
    pub(super) max_remote: [u64; 2],
    /// Value of `max_remote` most recently transmitted to the peer in a `MAX_STREAMS` frame
    sent_max_remote: [u64; 2],
    /// Number of streams the peer may open and which aren't fully closed.
    pub(super) allocated_remote_count: [u64; 2],
    /// Size of the desired stream flow control window. May be smaller than
    /// `allocated_remote_count` due to `set_max_concurrent` calls.
    max_concurrent_remote_count: [u64; 2],
    /// Whether `max_concurrent_remote_count` has ever changed
    flow_control_adjusted: bool,
    /// Lowest remotely-initiated stream index that haven't actually been opened by the peer
    pub(super) next_remote: [u64; 2],
    /// Whether the remote opened streams which are not yet reported to the application.
    ///
    /// Per directionality.
    opened: [bool; 2],
    // Next to report to the application, once opened
    pub(super) next_reported_remote: [u64; 2],
    /// Number of outbound streams
    ///
    /// This differs from `self.send.len()` in that it does not include streams that the peer is
    /// permitted to open but which have not yet been opened.
    pub(super) send_streams: usize,
    /// Streams with outgoing data queued, sorted by priority
    pub(super) pending: PendingStreamsQueue,

    events: StreamEvents,
    /// Streams blocked on connection-level flow control or stream window space
    ///
    /// Streams are only added to this list when a write fails.
    pub(super) connection_blocked: Vec<StreamId>,
    /// Send streams owing a RESET_STREAM or RESET_STREAM_AT, charged with their stream state
    send_control: BTreeSet<StreamId>,
    /// Receive streams owing a STOP_SENDING or MAX_STREAM_DATA, charged with their stream state
    recv_control: BTreeSet<StreamId>,
    /// Connection-level flow control budget dictated by the peer
    pub(super) max_data: u64,
    /// The initial receive window
    receive_window: u64,
    /// Limit on incoming data, which is transmitted through `MAX_DATA` frames
    local_max_data: u64,
    /// The last value of `MAX_DATA` which had been queued for transmission in
    /// an outgoing `MAX_DATA` frame
    sent_max_data: VarInt,
    /// Sum of current offsets of all send streams.
    pub(super) data_sent: u64,
    /// Sum of end offsets of all receive streams. Includes gaps, so it's an upper bound.
    data_recvd: u64,
    /// Total quantity of unacknowledged outgoing data
    pub(in crate::connection) unacked_data: u64,
    /// Configured upper bound for `unacked_data`.
    ///
    /// Note this may be less than `unacked_data` if the user has set a new value.
    pub(super) send_window: u64,
    /// Configured upper bound for how much unacked data the peer can send us per stream
    pub(super) stream_receive_window: u64,

    // Pertinent state from the TransportParameters supplied by the peer
    initial_max_stream_data_uni: VarInt,
    initial_max_stream_data_bidi_local: VarInt,
    initial_max_stream_data_bidi_remote: VarInt,

    /// The shrink to be applied to local_max_data when receive_window is shrunk
    receive_window_shrink_debt: u64,
    /// The window autotuning starts from, and the most it grows `receive_window` to
    initial_receive_window: Option<u64>,
    receive_window_limit: u64,
    /// Bytes the application consumed, and when and after how many the autotuning epoch began
    bytes_read: u64,
    tuning_epoch: Option<(Instant, u64)>,
    /// The latest STREAM frame arrival and smoothed RTT, which time autotuning epochs
    clock: Option<(Instant, Duration)>,
    /// Whether the locally-initiated stream limit has been hit, per direction
    pub(super) streams_blocked: [StreamsBlocked; 2],
    /// Whether streams are interleaved by default.
    /// [`TransportConfig::send_fairness`] sets this default. [`SendStream::set_incremental`]
    /// overrides it for an individual stream and describes how interleaving works within a
    /// priority group.
    ///
    /// [`TransportConfig::send_fairness`]: crate::TransportConfig::send_fairness
    /// [`SendStream::set_incremental`]: crate::SendStream::set_incremental
    pub(super) default_incremental: bool,
    /// Whether the peer advertised the `reset_stream_at` transport parameter, i.e. whether it can
    /// receive RESET_STREAM_AT frames. Gates use of [`SendStream::reset_at`].
    pub(super) peer_reset_stream_at: bool,
}

impl StreamsState {
    #[allow(unreachable_pub)] // fuzzing only
    pub fn new(
        side: Side,
        max_remote_uni: VarInt,
        max_remote_bi: VarInt,
        send_window: u64,
        receive_window: VarInt,
        initial_receive_window: Option<VarInt>,
        stream_receive_window: VarInt,
        default_incremental: bool,
        shared: Option<&Arc<dyn SharedBudget>>,
    ) -> Self {
        let receive_window_limit = receive_window;
        let receive_window =
            initial_receive_window.map_or(receive_window, |initial| initial.min(receive_window));
        let reassembly = BufferBudget::for_receive(receive_window.into(), shared);
        let transmit = BufferBudget::new(send_window, shared);
        let floor = Self::floor_bytes(max_remote_bi, max_remote_uni);
        let slots =
            BufferBudget::with_floor(send_window.saturating_add(floor as u64), shared, floor);
        let mut this = Self {
            side,
            send: BTreeMap::new(),
            recv: BTreeMap::new(),
            send_allocation: Allocation {
                budget: slots.clone(),
                bytes: 0,
            },
            recv_allocation: Allocation {
                budget: slots.clone(),
                bytes: 0,
            },
            blocked_allocation: Allocation {
                budget: slots.clone(),
                bytes: 0,
            },
            allocation_failed: false,
            reassembly,
            transmit,
            next: [0, 0],
            max: [0, 0],
            max_remote: [max_remote_bi.into(), max_remote_uni.into()],
            sent_max_remote: [max_remote_bi.into(), max_remote_uni.into()],
            allocated_remote_count: [max_remote_bi.into(), max_remote_uni.into()],
            max_concurrent_remote_count: [max_remote_bi.into(), max_remote_uni.into()],
            flow_control_adjusted: false,
            next_remote: [0, 0],
            opened: [false, false],
            next_reported_remote: [0, 0],
            send_streams: 0,
            pending: PendingStreamsQueue::new(slots.clone()),
            events: StreamEvents::new(slots.clone()),
            connection_blocked: Vec::new(),
            send_control: BTreeSet::new(),
            recv_control: BTreeSet::new(),
            max_data: 0,
            receive_window: receive_window.into(),
            local_max_data: receive_window.into(),
            sent_max_data: receive_window,
            data_sent: 0,
            data_recvd: 0,
            unacked_data: 0,
            send_window,
            stream_receive_window: stream_receive_window.into(),
            initial_max_stream_data_uni: 0u32.into(),
            initial_max_stream_data_bidi_local: 0u32.into(),
            initial_max_stream_data_bidi_remote: 0u32.into(),
            receive_window_shrink_debt: 0,
            initial_receive_window: initial_receive_window.map(u64::from),
            receive_window_limit: receive_window_limit.into(),
            bytes_read: 0,
            tuning_epoch: None,
            clock: None,
            streams_blocked: [StreamsBlocked::No; 2],
            default_incremental,
            peer_reset_stream_at: false,
            slots,
        };
        this.allocation_failed = this.charge_streams(0, 0).is_err();
        debug_assert!(this.slots.used() <= floor - MIN_BUFFER_BYTES);
        this
    }

    pub(crate) fn floor_bytes(max_remote_bi: VarInt, max_remote_uni: VarInt) -> usize {
        let bi = usize::try_from(max_remote_bi.into_inner()).unwrap_or(usize::MAX);
        let uni = usize::try_from(max_remote_uni.into_inner()).unwrap_or(usize::MAX);
        slot_bytes(bi, bi.saturating_add(uni)).saturating_add(MIN_BUFFER_BYTES)
    }

    pub(crate) fn set_params(&mut self, params: &TransportParameters) {
        self.peer_reset_stream_at = params.reset_stream_at;
        self.initial_max_stream_data_uni = params.initial_max_stream_data_uni;
        self.initial_max_stream_data_bidi_local = params.initial_max_stream_data_bidi_local;
        self.initial_max_stream_data_bidi_remote = params.initial_max_stream_data_bidi_remote;
        self.max[Dir::Bi as usize] = params.initial_max_streams_bidi.into();
        self.max[Dir::Uni as usize] = params.initial_max_streams_uni.into();
        for dir in Dir::iter() {
            let i = dir as usize;
            if self.streams_blocked[i] != StreamsBlocked::No && self.next[i] < self.max[i] {
                self.streams_available(dir);
            }
        }
        self.received_max_data(params.initial_max_data);
        for (&id, slot) in self.send.iter_mut() {
            if id.initiator() != self.side
                && id.dir() == Dir::Bi
                && let Some(s) = slot.as_mut()
            {
                s.max_data = params.initial_max_stream_data_bidi_local.into();
            }
        }
    }

    /// Ensure we have space for at least a full flow control window of remotely-initiated streams
    /// to be open, and notify the peer if the window has moved
    fn ensure_remote_streams(&mut self, dir: Dir) {
        let new_count = self.max_concurrent_remote_count[dir as usize]
            .saturating_sub(self.allocated_remote_count[dir as usize]);
        self.allocated_remote_count[dir as usize] += new_count;
        self.max_remote[dir as usize] += new_count;
    }

    pub(crate) fn zero_rtt_rejected(&mut self) {
        // Revert to initial state for outgoing streams
        for dir in Dir::iter() {
            for i in 0..self.next[dir as usize] {
                // We don't bother calling `stream_freed` here because we explicitly reset affected
                // counters below.
                let id = StreamId::new(self.side, dir, i);
                self.send.remove(&id).unwrap();
                self.send_control.remove(&id);
                if let Dir::Bi = dir {
                    self.recv.remove(&id).unwrap();
                    self.recv_control.remove(&id);
                }
            }
            self.next[dir as usize] = 0;

            // If 0-RTT was rejected, any flow control frames we sent were lost.
            if self.flow_control_adjusted {
                // Conservative approximation of whatever we sent in transport parameters
                self.sent_max_remote[dir as usize] = 0;
            }
        }

        self.pending.clear();
        self.send_streams = 0;
        self.data_sent = 0;
        self.unacked_data = 0;
        self.connection_blocked.clear();
        self.refund_streams();
    }

    /// Process incoming stream frame
    ///
    /// If successful, returns whether a `MAX_DATA` frame needs to be transmitted
    pub(crate) fn received(
        &mut self,
        frame: frame::Stream,
        payload_len: usize,
    ) -> Result<ShouldTransmit, TransportError> {
        let id = frame.id;
        self.validate_receive_id(id).inspect_err(|_e| {
            debug!("received illegal STREAM frame");
        })?;

        // Create state for this stream if the remote peer created it.
        let newly_created = self.ensure_remote(id);

        let Some(rs) = self.recv.get_mut(&id).map(get_or_insert_recv(
            self.stream_receive_window,
            self.reassembly.clone(),
        )) else {
            trace!("dropping frame for closed stream");
            return Ok(ShouldTransmit(false));
        };

        if !rs.is_receiving() {
            trace!("dropping frame for finished stream");
            return Ok(ShouldTransmit(false));
        }

        let (new_bytes, closed) =
            rs.ingest(frame, payload_len, self.data_recvd, self.local_max_data)?;
        self.data_recvd = self.data_recvd.saturating_add(new_bytes);

        if !rs.stopped {
            // Newly opened streams are inherently readable; the app discovers them via
            // `StreamEvent::Opened` and a separate `Readable` would be redundant.
            if !newly_created {
                self.events.push_back(StreamEvent::Readable { id });
            }
            return Ok(ShouldTransmit(false));
        }

        // We don't buffer data on stopped streams, so issue flow control credit immediately
        let credit = rs.take_unread_credit();

        // Stopped streams become closed instantly on FIN, so check whether we need to clean up
        if closed {
            let rs = self.recv.remove(&id).flatten().unwrap();
            self.stream_recv_freed(id, rs);
        }

        Ok(self.add_read_credits(credit))
    }

    /// Process incoming RESET_STREAM frame
    ///
    /// If successful, returns whether a `MAX_DATA` frame needs to be transmitted
    #[allow(unreachable_pub)] // fuzzing only
    pub fn received_reset(
        &mut self,
        frame: frame::ResetStream,
    ) -> Result<ShouldTransmit, TransportError> {
        let frame::ResetStream {
            id,
            error_code,
            final_offset,
        } = frame;
        self.validate_receive_id(id).inspect_err(|_e| {
            debug!("received illegal RESET_STREAM frame");
        })?;

        // Create state for this stream if the remote peer created it.
        let newly_created = self.ensure_remote(id);

        let Some(rs) = self.recv.get_mut(&id).map(get_or_insert_recv(
            self.stream_receive_window,
            self.reassembly.clone(),
        )) else {
            trace!("received RESET_STREAM on closed stream");
            return Ok(ShouldTransmit(false));
        };

        // State transition
        if !rs.reset(
            error_code,
            final_offset,
            self.data_recvd,
            self.local_max_data,
        )? {
            // Redundant reset
            return Ok(ShouldTransmit(false));
        }
        let credit = rs.take_unread_credit();
        let stopped = rs.stopped;
        let end = rs.end;
        if stopped {
            // Stopped streams should be disposed immediately on reset
            let rs = self.recv.remove(&id).flatten().unwrap();
            self.stream_recv_freed(id, rs);
        } else if !newly_created {
            // Newly opened streams are inherently readable; the app discovers them via
            // `StreamEvent::Opened` and a separate `Readable` would be redundant.
            self.events.push_back(StreamEvent::Readable { id });
        }

        // Update connection-level flow control. `reset` checked that end <= final_offset.
        self.data_recvd = self
            .data_recvd
            .saturating_add(u64::from(final_offset) - end);
        Ok(match credit {
            0 => ShouldTransmit(false),
            _ => self.add_read_credits(credit),
        })
    }

    /// Process incoming RESET_STREAM_AT (reliable reset) frame
    ///
    /// If successful, returns whether a `MAX_DATA` frame needs to be transmitted.
    #[allow(unreachable_pub)] // fuzzing only
    pub fn received_reset_at(
        &mut self,
        frame: frame::ResetStreamAt,
    ) -> Result<ShouldTransmit, TransportError> {
        let frame::ResetStreamAt {
            id,
            error_code,
            final_offset,
            reliable_size,
        } = frame;
        self.validate_receive_id(id).inspect_err(|_e| {
            debug!("received illegal RESET_STREAM_AT frame");
        })?;

        // Create state for this stream if the remote peer created it.
        let newly_created = self.ensure_remote(id);

        let Some(rs) = self.recv.get_mut(&id).map(get_or_insert_recv(
            self.stream_receive_window,
            self.reassembly.clone(),
        )) else {
            trace!("received RESET_STREAM_AT on closed stream");
            return Ok(ShouldTransmit(false));
        };

        // A stopped stream discards incoming data, so partial delivery is moot: treat the reliable
        // reset exactly like an ordinary RESET_STREAM, accounting the final size and disposing of
        // the stream immediately.
        if rs.stopped {
            if !rs.reset(
                error_code,
                final_offset,
                self.data_recvd,
                self.local_max_data,
            )? {
                // Redundant reset
                return Ok(ShouldTransmit(false));
            }
            let credit = rs.take_unread_credit();
            let end = rs.end;
            let rs = self.recv.remove(&id).flatten().unwrap();
            self.stream_recv_freed(id, rs);
            self.data_recvd = self
                .data_recvd
                .saturating_add(u64::from(final_offset) - end);
            return Ok(self.add_read_credits(credit));
        }

        let outcome = rs.reset_at(
            error_code,
            final_offset,
            reliable_size,
            self.data_recvd,
            self.local_max_data,
        )?;

        let ResetAtOutcome::Applied {
            received_delta,
            credit,
        } = outcome
        else {
            // Redundant, or an attempt to increase the reliable size, which is ignored.
            return Ok(ShouldTransmit(false));
        };

        if !newly_created {
            // Newly opened streams are inherently readable; the app discovers them via
            // `StreamEvent::Opened` and a separate `Readable` would be redundant.
            self.events.push_back(StreamEvent::Readable { id });
        }

        self.data_recvd = self.data_recvd.saturating_add(received_delta);
        Ok(self.add_read_credits(credit))
    }

    /// Process incoming `STOP_SENDING` frame
    #[allow(unreachable_pub)] // fuzzing only
    pub fn received_stop_sending(&mut self, id: StreamId, error_code: VarInt) {
        // Create state for this stream if the remote peer created it.
        self.ensure_remote(id);

        let max_send_data = self.max_send_data(id);
        let Some(stream) = self
            .send
            .get_mut(&id)
            .map(get_or_insert_send(
                max_send_data,
                self.default_incremental,
                self.transmit.clone(),
            ))
        else {
            return;
        };

        if stream.try_stop(error_code) {
            self.events
                .push_back(StreamEvent::Stopped { id, error_code });
        }
    }

    pub(crate) fn reset_acked(&mut self, id: StreamId) {
        match self.send.entry(id) {
            btree_map::Entry::Vacant(_) => {}
            btree_map::Entry::Occupied(e) => {
                if e.get().as_ref().is_some_and(|s| s.is_reset()) {
                    e.remove_entry();
                    self.stream_freed(id, StreamHalf::Send);
                }
            }
        }
    }

    /// Process acknowledgement of a RESET_STREAM_AT frame carrying `reliable_size`.
    ///
    /// If this completes the reliable reset (the frame and all data up to the reliable size are
    /// acknowledged), the send half is freed and a [`StreamEvent::Finished`] is emitted, just as
    /// for a FIN-based finish. The completion may instead be observed via the stream-data ack path
    /// ([`Self::received_ack_of`]); whichever arrives last frees the stream.
    ///
    /// Acknowledgements of a frame whose reliable size has since been reduced are ignored, so that
    /// the smallest reliable size is retransmitted until it is itself acknowledged.
    pub(crate) fn reset_at_acked(&mut self, id: StreamId, reliable_size: VarInt) {
        let btree_map::Entry::Occupied(mut e) = self.send.entry(id) else {
            return;
        };
        let Some(stream) = e.get_mut().as_mut() else {
            return;
        };
        // The current (smallest) reliable size equals the truncated send-buffer end. A larger value
        // belongs to a superseded frame whose acknowledgement must not complete the reset.
        if reliable_size.into_inner() != stream.pending.offset() {
            return;
        }
        if stream.reset_at_acked() {
            e.remove_entry();
            self.stream_freed(id, StreamHalf::Send);
            self.events.push_back(StreamEvent::Finished { id });
        } else {
            self.send_control.remove(&id);
        }
    }

    /// Whether sticky-to-this-path stream data is pending, excluding control frames.
    pub(crate) fn can_send_sticky_stream_data(&self, path: PathId) -> bool {
        self.pending
            .sticky
            .get(&PathIdKey(path))
            .is_some_and(|heap| {
                heap.iter().any(|pending| {
                    // Empty writes and late ACKs can leave entries without pending
                    // work; loss recovery can requeue reset streams.
                    self.send
                        .get(&pending.id)
                        .and_then(|s| s.as_ref())
                        .is_some_and(|stream| !stream.is_reset() && stream.is_pending())
                })
            })
    }

    /// Whether non-path-sticky stream data is pending, excluding control frames.
    pub(crate) fn can_send_any_stream_data(&self) -> bool {
        self.pending.any.iter().any(|pending| {
            // Empty writes and late ACKs can leave entries without pending work; loss
            // recovery can requeue reset streams.
            self.send
                .get(&pending.id)
                .and_then(|s| s.as_ref())
                .is_some_and(|stream| !stream.is_reset() && stream.is_pending())
        })
    }

    /// Whether MAX_STREAM_DATA frames could be sent for stream `id`
    pub(crate) fn can_send_flow_control(&self, id: StreamId) -> bool {
        self.recv
            .get(&id)
            .and_then(|s| s.as_ref())
            .and_then(|s| s.as_open_recv())
            .is_some_and(|s| s.can_send_flow_control())
    }

    fn recv_needs_control(&self, id: StreamId) -> bool {
        self.recv
            .get(&id)
            .and_then(|s| s.as_ref())
            .and_then(|s| s.as_open_recv())
            .is_some_and(|s| s.needs_control())
    }

    pub(in crate::connection) fn queue_recv_control(&mut self, id: StreamId) {
        if self.recv_needs_control(id) {
            self.recv_control.insert(id);
        }
    }

    pub(in crate::connection) fn queue_send_control(&mut self, id: StreamId) {
        let needs_reset = self
            .send
            .get(&id)
            .and_then(|s| s.as_ref())
            .is_some_and(|s| s.is_reset() || s.reset_at.as_ref().is_some_and(|r| !r.frame_acked));
        if needs_reset {
            self.send_control.insert(id);
        }
    }

    pub(crate) fn can_send_control(&self) -> bool {
        !self.send_control.is_empty()
            || self
                .recv_control
                .iter()
                .any(|&id| self.recv_needs_control(id))
    }

    pub(crate) fn stop_sending_acked(&mut self, id: StreamId) {
        let Some(rs) = self
            .recv
            .get_mut(&id)
            .and_then(|s| s.as_mut())
            .and_then(|s| s.as_open_recv_mut())
        else {
            return;
        };
        rs.stop_sending = None;
        if rs.stop_complete() {
            let rs = self.recv.remove(&id).flatten().unwrap();
            self.stream_recv_freed(id, rs);
        }
    }

    pub(in crate::connection) fn write_control_frames<'a, 'b>(
        &mut self,
        builder: &mut PacketBuilder<'a, 'b>,
        pending: &mut Retransmits,
        stats: &mut FrameStats,
    ) {
        // RESET_STREAM and RESET_STREAM_AT, rebuilt from the stream's current state
        while builder.frame_space_remaining() > frame::ResetStreamAt::SIZE_BOUND
            && let Some(&id) = self.send_control.first()
        {
            let Some(stream) = self.send.get(&id).and_then(|s| s.as_ref()) else {
                self.send_control.pop_first();
                continue;
            };
            let (kind, frame): (_, frame::EncodableFrame<'_>) =
                match (stream.state, &stream.reset_at) {
                    (SendState::ResetSent { error_code }, _) => (
                        ControlKind::ResetStream,
                        frame::ResetStream {
                            id,
                            error_code,
                            final_offset: VarInt::try_from(stream.offset())
                                .expect("impossibly large offset"),
                        }
                        .into(),
                    ),
                    (_, Some(reset_at)) if !reset_at.frame_acked => (
                        ControlKind::ResetStreamAt,
                        frame::ResetStreamAt {
                            id,
                            error_code: reset_at.error_code,
                            final_offset: VarInt::try_from(reset_at.final_size)
                                .expect("impossibly large offset"),
                            // The send buffer was truncated to the current reliable size
                            reliable_size: VarInt::try_from(stream.pending.offset())
                                .expect("impossibly large offset"),
                        }
                        .into(),
                    ),
                    _ => {
                        self.send_control.pop_first();
                        continue;
                    }
                };
            if !builder.reserve_control(kind) {
                break;
            }
            self.send_control.pop_first();
            builder.write_frame(frame, stats);
        }

        // MAX_DATA
        if pending.max_data
            && builder.frame_space_remaining() > 9
            && builder.reserve_control(ControlKind::Inline)
        {
            pending.max_data = false;

            // `local_max_data` can grow bigger than `VarInt`.
            // For transmission inside QUIC frames we need to clamp it to the
            // maximum allowed `VarInt` size.
            let max = VarInt::try_from(self.local_max_data).unwrap_or(VarInt::MAX);

            if max > self.sent_max_data {
                // Record that a `MAX_DATA` announcing a certain window was sent. This will
                // suppress enqueuing further `MAX_DATA` frames unless either the previous
                // transmission was not acknowledged or the window further increased.
                self.sent_max_data = max;
            }

            builder.write_frame(frame::MaxData(max), stats);
        }

        // STOP_SENDING and MAX_STREAM_DATA
        while builder.frame_space_remaining() > frame::StopSending::SIZE_BOUND
            && let Some(&id) = self.recv_control.first()
        {
            let Some(rs) = self
                .recv
                .get_mut(&id)
                .and_then(|s| s.as_mut())
                .and_then(|s| s.as_open_recv_mut())
            else {
                self.recv_control.pop_first();
                continue;
            };
            if let Some(error_code) = rs.stop_sending {
                if !builder.reserve_control(ControlKind::StopSending) {
                    break;
                }
                self.recv_control.pop_first();
                builder.write_frame(frame::StopSending { id, error_code }, stats);
            } else if rs.can_send_flow_control() {
                if !builder.reserve_control(ControlKind::MaxStreamData) {
                    break;
                }
                self.recv_control.pop_first();
                let (max, _) = rs.max_stream_data(self.stream_receive_window);
                rs.record_sent_max_stream_data(max);
                builder.write_frame(frame::MaxStreamData { id, offset: max }, stats);
            } else {
                self.recv_control.pop_first();
            }
        }

        // MAX_STREAMS
        for dir in Dir::iter() {
            if !pending.max_stream_id[dir as usize]
                || builder.frame_space_remaining() <= 9
                || !builder.reserve_control(ControlKind::Inline)
            {
                continue;
            }

            pending.max_stream_id[dir as usize] = false;
            self.sent_max_remote[dir as usize] = self.max_remote[dir as usize];
            let count = self.max_remote[dir as usize];
            builder.write_frame(frame::MaxStreams { dir, count }, stats);
        }

        // STREAMS_BLOCKED
        for dir in Dir::iter() {
            if self.streams_blocked[dir as usize] == StreamsBlocked::Unreported {
                pending.streams_blocked[dir as usize] = true;
                self.streams_blocked[dir as usize] = StreamsBlocked::Reported;
            }

            if !pending.streams_blocked[dir as usize]
                || builder.frame_space_remaining() <= 9
                || !builder.reserve_control(ControlKind::Inline)
            {
                continue;
            }

            pending.streams_blocked[dir as usize] = false;
            let limit = self.max[dir as usize];
            builder.write_frame(frame::StreamsBlocked { dir, limit }, stats);
        }
    }

    pub(in crate::connection) fn write_stream_frames<'a, 'b>(
        &mut self,
        builder: &mut PacketBuilder<'a, 'b>,
        stats: &mut FrameStats,
        path: PathId,
        include_affinity_any: bool,
    ) {
        while builder.frame_space_remaining() > frame::Stream::SIZE_BOUND
            && (self
                .pending
                .sticky
                .get(&PathIdKey(path))
                .is_some_and(|heap| !heap.is_empty())
                || (include_affinity_any && !self.pending.any.is_empty()))
            && builder.reserve_stream_metadata()
        {
            // Pop the stream of the highest priority that currently has pending data. If
            // the stream still has some pending data left after writing, it will be
            // reinserted, otherwise not
            let Some(pending) = self.pending.pop(path, include_affinity_any) else {
                break;
            };

            let id = pending.id;

            let Some(stream) = self.send.get_mut(&id).and_then(|s| s.as_mut()) else {
                // Stream was reset with pending data and the reset was acknowledged
                continue;
            };

            // Loss recovery can requeue reset streams. Empty writes or late ACKs can leave
            // queued streams with no pending data or FIN.
            if stream.is_reset() || !stream.is_pending() {
                continue;
            }

            // Now that we know the `StreamId`, we can better account for how many bytes
            // are required to encode it.
            let max_buf_size = builder.frame_space_remaining() - 1 - VarInt::size(id.into());
            let (offsets, encode_length) = stream.pending.poll_transmit(max_buf_size);
            // A reliable reset (RESET_STREAM_AT) signals the end of the stream itself, so its data
            // frames must not also carry a FIN, which would imply a (smaller) clean final size.
            let fin = offsets.end == stream.pending.offset()
                && matches!(stream.state, SendState::DataSent { .. })
                && stream.reset_at.is_none();
            if fin {
                stream.fin_pending = false;
            }

            if stream.is_pending() {
                // If the stream still has pending data, reinsert it, possibly with an updated
                // priority value. Fairness with other streams in the incremental case is achieved
                // with round-robin scheduling, so that the other streams will have a chance to
                // write data before we touch this stream again.
                self.pending
                    .push_pending(id, stream.priority, stream.incremental, stream.affinity);
            }

            let range = offsets.clone();
            let meta = frame::StreamMeta { id, offsets, fin };
            builder.write_frame(meta.encoder(encode_length), stats);
            stream.pending.get_into(range, builder.buf);
        }
    }

    #[cfg(test)]
    fn write_frames_for_test(&mut self, capacity: usize) -> frame::StreamMetaVec {
        let buf = &mut Vec::with_capacity(capacity);
        let mut tbuf =
            crate::connection::TransmitBuf::new(buf, core::num::NonZeroUsize::MIN, 1_200);
        tbuf.start_new_datagram_with_size(capacity);
        let builder = &mut PacketBuilder::simple_data_buf(&mut tbuf);
        let stats = &mut FrameStats::default();
        self.write_stream_frames(builder, stats, PathId::ZERO, true);
        builder.sent_frames().stream_frames.clone()
    }

    pub(crate) fn received_ack_of(
        &mut self,
        mut frame: frame::StreamMeta,
    ) -> Result<(), TransportError> {
        let mut entry = match self.send.entry(frame.id) {
            btree_map::Entry::Vacant(_) => return Ok(()),
            btree_map::Entry::Occupied(e) => e,
        };

        let Some(stream) = entry.get_mut().as_mut() else {
            // Because we only call this after sending data on this stream,
            // this closure should be unreachable. If we did somehow screw that up,
            // then we might hit an underflow below with unpredictable effects down
            // the line. Best to short-circuit.
            return Ok(());
        };

        if stream.is_reset() {
            // We account for outstanding data on reset streams at time of reset
            return Ok(());
        }
        let id = frame.id;
        if stream.reset_at.is_some() {
            // A reliable reset truncated the send buffer to the reliable size and restored the
            // window credit for the abandoned tail at reset time. Acknowledgements of that tail's
            // in-flight data must therefore be ignored here, both for window accounting and to
            // avoid feeding the send buffer a range it no longer holds.
            let reliable_size = stream.pending.offset();
            frame.offsets.end = frame.offsets.end.min(reliable_size);
            frame.offsets.start = frame.offsets.start.min(frame.offsets.end);
        }
        let was_pending = stream.is_pending();
        let Ok((finished, acknowledged)) = stream.ack(frame.clone()) else {
            // No storage to record this ACK gap: resend the range so a later ACK records it
            return self.retransmit(frame);
        };
        self.unacked_data -= acknowledged;
        if !finished {
            // The stream is unfinished or may still need retransmits
            return Ok(());
        }

        if was_pending {
            self.pending.remove(id);
        }
        entry.remove_entry();
        self.stream_freed(id, StreamHalf::Send);
        self.events.push_back(StreamEvent::Finished { id });
        Ok(())
    }

    pub(crate) fn retransmit(&mut self, frame: frame::StreamMeta) -> Result<(), TransportError> {
        let Some(stream) = self.send.get_mut(&frame.id).and_then(|s| s.as_mut()) else {
            // Loss of data on a closed stream is a noop
            return Ok(());
        };
        let mut offsets = frame.offsets;
        if stream.reset_at.is_some() {
            // Data beyond a reliable reset's reliable size was abandoned (the send buffer was
            // truncated to it) and must not be retransmitted.
            offsets.end = offsets.end.min(stream.pending.offset());
        }
        if offsets.start >= offsets.end && !frame.fin {
            return Ok(());
        }
        if !stream.is_pending() {
            self.pending.push_pending(
                frame.id,
                stream.priority,
                stream.incremental,
                stream.affinity,
            );
        }
        stream.fin_pending |= frame.fin;
        stream
            .pending
            .retransmit(offsets)
            .map_err(|_| TransportError::INTERNAL_ERROR("send buffer allocation limit"))
    }

    pub(crate) fn retransmit_all_for_0rtt(&mut self) {
        for dir in Dir::iter() {
            for index in 0..self.next[dir as usize] {
                let id = StreamId::new(Side::Client, dir, index);
                let Some(stream) = self.send.get_mut(&id).and_then(|s| s.as_mut()) else {
                    continue;
                };
                if stream.pending.is_fully_acked() && !stream.fin_pending {
                    // Stream data can't be acked in 0-RTT, so we must not have sent anything on
                    // this stream
                    continue;
                }
                if !stream.is_pending() {
                    self.pending.push_pending(
                        id,
                        stream.priority,
                        stream.incremental,
                        stream.affinity,
                    );
                }
                stream.pending.retransmit_all_for_0rtt();
            }
        }
    }

    pub(crate) fn received_max_streams(
        &mut self,
        dir: Dir,
        count: u64,
    ) -> Result<(), TransportError> {
        if count > MAX_STREAM_COUNT {
            return Err(TransportError::FRAME_ENCODING_ERROR(
                "unrepresentable stream limit",
            ));
        }

        let current = &mut self.max[dir as usize];
        if count > *current {
            *current = count;
            self.streams_available(dir);
        }

        Ok(())
    }

    fn streams_available(&mut self, dir: Dir) {
        self.streams_blocked[dir as usize] = StreamsBlocked::No;
        self.events.push_back(StreamEvent::Available { dir });
    }

    /// Handle increase to connection-level flow control limit
    pub(crate) fn received_max_data(&mut self, n: VarInt) {
        self.max_data = self.max_data.max(n.into());
    }

    pub(crate) fn received_max_stream_data(
        &mut self,
        id: StreamId,
        offset: u64,
    ) -> Result<(), TransportError> {
        if id.initiator() != self.side {
            if id.dir() == Dir::Uni {
                debug!("got MAX_STREAM_DATA on recv-only {}", id);
                return Err(TransportError::STREAM_STATE_ERROR(
                    "MAX_STREAM_DATA on recv-only stream",
                ));
            }
            self.validate_receive_id(id)?;
        }

        // Create state for this stream if the remote peer created it.
        self.ensure_remote(id);

        let write_limit = self.write_limit();
        let max_send_data = self.max_send_data(id);
        if let Some(ss) = self
            .send
            .get_mut(&id)
            .map(get_or_insert_send(
                max_send_data,
                self.default_incremental,
                self.transmit.clone(),
            ))
        {
            if ss.increase_max_data(offset) {
                if write_limit > 0 {
                    self.events.push_back(StreamEvent::Writable { id });
                } else if !ss.connection_blocked {
                    // The stream is still blocked on the connection flow control
                    // window. In order to get unblocked when the window relaxes
                    // it needs to be in the connection blocked list.
                    ss.connection_blocked = true;
                    if reserve_control_vec(
                        &mut self.connection_blocked,
                        Some(&mut self.blocked_allocation),
                        1,
                    )
                    .is_ok()
                    {
                        self.connection_blocked.push(id);
                    } else {
                        self.allocation_failed = true;
                    }
                }
            }
        } else if id.initiator() == self.side && self.is_local_unopened(id) {
            debug!("got MAX_STREAM_DATA on unopened {}", id);
            return Err(TransportError::STREAM_STATE_ERROR(
                "MAX_STREAM_DATA on unopened stream",
            ));
        }

        Ok(())
    }

    /// Returns the maximum amount of data this is allowed to be written on the connection
    pub(crate) fn write_limit(&self) -> u64 {
        (self.max_data - self.data_sent)
            // `send_window` can be set after construction to something *less* than `unacked_data`
            .min(self.send_window.saturating_sub(self.unacked_data))
    }

    /// Yield stream events
    pub(crate) fn poll(&mut self) -> Option<StreamEvent> {
        if let Some(dir) = Dir::iter().find(|&i| mem::replace(&mut self.opened[i as usize], false))
        {
            return Some(StreamEvent::Opened { dir });
        }

        if self.write_limit() > 0 {
            // Longest waiting first. A woken stream keeps its place until it writes, so a stream
            // that takes every grant it is woken for cannot starve the streams behind it, as long
            // as woken tasks run in wake order, as a current-thread runtime runs them.
            let mut index = 0;
            while let Some(&id) = self.connection_blocked.get(index) {
                let Some(stream) = self.send.get_mut(&id).and_then(|s| s.as_mut()) else {
                    self.connection_blocked.remove(index);
                    continue;
                };
                if !(stream.is_writable() && stream.max_data > stream.offset()) {
                    stream.connection_blocked = false;
                    self.connection_blocked.remove(index);
                    continue;
                }
                index += 1;
                if !stream.woken && stream.pending.can_write() {
                    stream.woken = true;
                    return Some(StreamEvent::Writable { id });
                }
            }
        }

        self.events.pop_front()
    }

    /// Queues MAX_STREAM_ID frames in `pending` if needed
    ///
    /// Returns whether any frames were queued.
    pub(crate) fn queue_max_stream_id(&mut self, pending: &mut Retransmits) -> bool {
        let mut queued = false;
        for dir in Dir::iter() {
            let diff = self.max_remote[dir as usize] - self.sent_max_remote[dir as usize];
            // To reduce traffic, only announce updates if at least 1/8 of the flow control window
            // has been consumed.
            if diff > self.max_concurrent_remote_count[dir as usize] / 8 {
                pending.max_stream_id[dir as usize] = true;
                queued = true;
            }
        }
        queued
    }

    /// Check for errors entailed by the peer's use of `id` as a send stream
    fn validate_receive_id(&mut self, id: StreamId) -> Result<(), TransportError> {
        if self.side == id.initiator() {
            match id.dir() {
                Dir::Uni => {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        "illegal operation on send-only stream",
                    ));
                }
                Dir::Bi if id.index() >= self.next[Dir::Bi as usize] => {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        "operation on unopened stream",
                    ));
                }
                Dir::Bi => {}
            };
        } else {
            let limit = self.max_remote[id.dir() as usize];
            if id.index() >= limit {
                return Err(TransportError::STREAM_LIMIT_ERROR(""));
            }
        }
        Ok(())
    }

    /// Whether a locally initiated stream has never been open
    pub(crate) fn is_local_unopened(&self, id: StreamId) -> bool {
        id.index() >= self.next[id.dir() as usize]
    }

    pub(crate) fn set_max_concurrent(&mut self, dir: Dir, count: VarInt) {
        self.flow_control_adjusted = true;
        let previous = mem::replace(
            &mut self.max_concurrent_remote_count[dir as usize],
            count.into(),
        );
        if self.charge_streams(0, 0).is_err() {
            debug!(
                ?dir,
                "stream limit kept: no memory for the state of more streams"
            );
            self.max_concurrent_remote_count[dir as usize] = previous;
            self.refund_streams();
            return;
        }
        self.ensure_remote_streams(dir);
    }

    pub(crate) fn max_concurrent(&self, dir: Dir) -> u64 {
        self.allocated_remote_count[dir as usize]
    }

    pub(in crate::connection) fn receive_budget(&self) -> Arc<BufferBudget> {
        self.reassembly.clone()
    }

    pub(in crate::connection) fn send_budget(&self) -> Arc<BufferBudget> {
        self.transmit.clone()
    }

    pub(crate) fn set_send_window(&mut self, send_window: u64) {
        self.transmit.set_limit(send_window);
        self.send_window = send_window;
    }

    /// Set the receive window, or its autotuning limit, returning whether the peer was granted
    /// more credit
    pub(crate) fn set_receive_window(&mut self, receive_window: VarInt) -> bool {
        let limit = u64::from(receive_window);
        self.receive_window_limit = limit;
        let window = match self.initial_receive_window {
            Some(initial) => self.receive_window.max(initial).min(limit),
            None => limit,
        };
        self.resize_receive_window(window)
    }

    pub(crate) fn note_arrival(&mut self, now: Instant, rtt: Duration) {
        self.clock = Some((now, rtt));
    }

    /// Doubles the window when the application read more than half of it within two round trips
    /// of the epoch's start, which then restarts.
    fn tune_receive_window(&mut self) {
        let Some((now, rtt)) = self.clock else { return };
        if self.receive_window >= self.receive_window_limit {
            return;
        }
        let Some((start, offset)) = self.tuning_epoch else {
            self.tuning_epoch = Some((now, self.bytes_read));
            return;
        };
        let read = self.bytes_read - offset;
        if read <= self.receive_window / 2 {
            return;
        }
        let elapsed = now.saturating_duration_since(start).as_nanos();
        if elapsed * u128::from(self.receive_window) < 4 * rtt.as_nanos() * u128::from(read) {
            let window = self
                .receive_window
                .saturating_mul(2)
                .min(self.receive_window_limit);
            self.resize_receive_window(window);
        }
        self.tuning_epoch = Some((now, self.bytes_read));
    }

    fn resize_receive_window(&mut self, receive_window: u64) -> bool {
        let mut expanded = false;
        if receive_window > self.receive_window {
            let diff = receive_window - self.receive_window;
            let paid = diff.min(self.receive_window_shrink_debt);
            self.receive_window_shrink_debt -= paid;
            self.local_max_data = self.local_max_data.saturating_add(diff - paid);
            expanded = diff > paid;
        } else {
            let diff = self.receive_window - receive_window;
            self.receive_window_shrink_debt = self.receive_window_shrink_debt.saturating_add(diff);
        }
        self.receive_window = receive_window;
        self.limit_reassembly();
        expanded
    }

    fn limit_reassembly(&self) {
        self.reassembly.set_limit(
            self.receive_window
                .saturating_add(self.receive_window_shrink_debt)
                .saturating_mul(3),
        );
    }

    pub(in crate::connection) fn allocation_failed(&self) -> bool {
        self.allocation_failed
            || self.pending.allocation_failed
            || self.events.allocation_failed
            || self.reassembly.floorless()
            || self.transmit.floorless()
            || self.slots.floorless()
    }

    fn charge_streams(&mut self, send: usize, recv: usize) -> Result<(), AllocationError> {
        let (send, recv) = self.slot_counts(send, recv);
        self.pending.reserve(send)?;
        let blocked = send.saturating_sub(self.connection_blocked.len());
        reserve_control_vec(
            &mut self.connection_blocked,
            Some(&mut self.blocked_allocation),
            blocked,
        )?;
        self.events.reserve(event_slots(send, recv))?;
        self.resize_leases(send, recv)
    }

    fn refund_streams(&mut self) {
        if self.send.is_empty() {
            self.send = BTreeMap::new();
        }
        if self.recv.is_empty() {
            self.recv = BTreeMap::new();
        }
        let (send, recv) = self.slot_counts(0, 0);
        self.resize_leases(send, recv)
            .expect("releasing stream states");
    }

    fn slot_counts(&self, send: usize, recv: usize) -> (usize, usize) {
        let local = |id: &&StreamId| id.initiator() == self.side;
        let bi = self.remote_slots(Dir::Bi);
        (
            (self.send.keys().filter(local).count() + send).saturating_add(bi),
            (self.recv.keys().filter(local).count() + recv)
                .saturating_add(bi)
                .saturating_add(self.remote_slots(Dir::Uni)),
        )
    }

    fn remote_slots(&self, dir: Dir) -> usize {
        let slots = self.allocated_remote_count[dir as usize]
            .max(self.max_concurrent_remote_count[dir as usize]);
        usize::try_from(slots).unwrap_or(usize::MAX)
    }

    fn resize_leases(&mut self, send: usize, recv: usize) -> Result<(), AllocationError> {
        self.send_allocation.resize(
            send.checked_mul(send_stream_lease())
                .ok_or(AllocationError)?,
        )?;
        self.recv_allocation.resize(
            recv.checked_mul(recv_stream_lease())
                .ok_or(AllocationError)?,
        )
    }

    /// Insert `(id, None)` placeholders for a locally-initiated stream into `send` (and `recv`
    /// for bidi). Called from `Streams::open`; the caller guarantees the id is fresh.
    pub(super) fn insert_local(&mut self, id: StreamId) -> Result<(), AllocationError> {
        debug_assert_eq!(id.initiator(), self.side);
        if let Err(error) = self.charge_streams(1, usize::from(id.dir() == Dir::Bi)) {
            self.refund_streams();
            return Err(error);
        }
        assert!(self.send.insert(id, None).is_none());
        if id.dir() == Dir::Bi {
            assert!(self.recv.insert(id, None).is_none());
        }
        Ok(())
    }

    /// Creates remote streams up to `id` when the peer first uses it, with `None` placeholders for
    /// gaps; their state was charged when the peer was allowed them. Returns whether `id` is new.
    fn ensure_remote(&mut self, id: StreamId) -> bool {
        let dir = id.dir();
        let dir_idx = dir as usize;

        // If we initiated this stream, nothing to do
        if id.initiator() == self.side
            // If this stream is larger than the max allowed, return.
            // STOP_SENDING does not validate the limit.
            || id.index() >= self.max_remote[dir_idx]
            // If this stream has already been opened, nothing to do
            || id.index() < self.next_remote[dir_idx]
        {
            return false;
        }

        // Create all of the streams between the largest opened and this stream.
        for i in self.next_remote[dir_idx]..=id.index() {
            let id = StreamId::new(!self.side, dir, i);
            assert!(self.recv.insert(id, None).is_none());
            if dir == Dir::Bi {
                assert!(self.send.insert(id, None).is_none());
            }
        }
        self.next_remote[dir_idx] = id.index() + 1;
        self.opened[dir_idx] = true;
        true
    }

    /// Adds credits to the connection flow control window
    ///
    /// Returns whether a `MAX_DATA` frame should be enqueued as soon as possible.
    /// This will only be the case if the window update would is significant
    /// enough. As soon as a window update with a `MAX_DATA` frame has been
    /// queued, the [`Recv::record_sent_max_stream_data`] function should be called to
    /// suppress sending further updates until the window increases significantly
    /// again.
    /// Issues credit for bytes the application read; only reads tune the receive window
    pub(super) fn add_bytes_read(&mut self, bytes: u64) -> ShouldTransmit {
        self.bytes_read = self.bytes_read.saturating_add(bytes);
        self.tune_receive_window();
        self.add_read_credits(bytes)
    }

    pub(super) fn add_read_credits(&mut self, credits: u64) -> ShouldTransmit {
        let paid = credits.min(self.receive_window_shrink_debt);
        if paid != 0 {
            self.receive_window_shrink_debt -= paid;
            self.limit_reassembly();
        }
        self.local_max_data = self.local_max_data.saturating_add(credits - paid);

        if self.local_max_data > VarInt::MAX.into_inner() {
            return ShouldTransmit(false);
        }

        // Only announce a window update if it's significant enough
        // to make it worthwhile sending a MAX_DATA frame.
        // We use a fraction of the configured connection receive window to make
        // the decision, to accommodate for connection using bigger windows requiring
        // less updates.
        let diff = self.local_max_data - self.sent_max_data.into_inner();
        ShouldTransmit(diff >= (self.receive_window / 8))
    }

    /// Update counters for removal of a stream
    pub(super) fn stream_freed(&mut self, id: StreamId, half: StreamHalf) {
        if id.initiator() != self.side {
            let fully_free = id.dir() == Dir::Uni
                || match half {
                    StreamHalf::Send => !self.recv.contains_key(&id),
                    StreamHalf::Recv => !self.send.contains_key(&id),
                };
            if fully_free {
                self.allocated_remote_count[id.dir() as usize] -= 1;
                self.ensure_remote_streams(id.dir());
            }
        }
        match half {
            StreamHalf::Send => {
                self.send_streams -= 1;
                self.send_control.remove(&id);
            }
            StreamHalf::Recv => {
                self.recv_control.remove(&id);
            }
        }
        self.refund_streams();
    }

    pub(super) fn stream_recv_freed(&mut self, id: StreamId, recv: StreamRecv) {
        drop(recv);
        self.stream_freed(id, StreamHalf::Recv);
    }

    pub(super) fn max_send_data(&self, id: StreamId) -> VarInt {
        let remote = self.side != id.initiator();
        match id.dir() {
            Dir::Uni => self.initial_max_stream_data_uni,
            // Remote/local appear reversed here because the transport parameters are named from
            // the perspective of the peer.
            Dir::Bi if remote => self.initial_max_stream_data_bidi_local,
            Dir::Bi => self.initial_max_stream_data_bidi_remote,
        }
    }
}

/// Upper bound of the state charged for `send` and `recv` streams; queues hold at least 4
fn slot_bytes(send: usize, recv: usize) -> usize {
    let affinity_slots = send.max(4).saturating_mul(2).next_power_of_two();
    let queues = send
        .max(4)
        .saturating_mul(mem::size_of::<PendingStream>() + mem::size_of::<StreamId>())
        .saturating_add(
            affinity_slots.saturating_mul(mem::size_of::<(crate::StreamIdKey, Option<PathId>)>()),
        )
        .saturating_add(
            event_slots(send, recv)
                .max(4)
                .saturating_mul(mem::size_of::<StreamEvent>()),
        );
    send.saturating_mul(send_stream_lease())
        .saturating_add(recv.saturating_mul(recv_stream_lease()))
        .saturating_add(queues)
}

/// `Readable` per receive stream, `Writable`, `Stopped`, `Finished` per send stream, `Available`
fn event_slots(send: usize, recv: usize) -> usize {
    recv.saturating_add(send.saturating_mul(3))
        .saturating_add(2)
}

fn send_stream_lease() -> usize {
    btree_entry_lease::<StreamId, Option<Box<Send>>>()
        + mem::size_of::<Send>()
        + btree_entry_lease::<StreamId, ()>()
}

fn recv_stream_lease() -> usize {
    btree_entry_lease::<StreamId, Option<StreamRecv>>()
        + mem::size_of::<Recv>()
        + btree_entry_lease::<StreamId, ()>()
}

#[inline]
pub(super) fn get_or_insert_send(
    max_data: VarInt,
    incremental: bool,
    budget: Arc<BufferBudget>,
) -> impl Fn(&mut Option<Box<Send>>) -> &mut Box<Send> {
    move |opt| opt.get_or_insert_with(|| Send::new(max_data, incremental, budget.clone()))
}

#[inline]
pub(super) fn get_or_insert_recv(
    initial_max_data: u64,
    reassembly: Arc<BufferBudget>,
) -> impl FnMut(&mut Option<StreamRecv>) -> &mut Recv {
    move |opt| {
        opt.get_or_insert_with(|| StreamRecv(Recv::new(initial_max_data, reassembly.clone())))
            .as_open_recv_mut()
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::{
        ReadError, ReadableError, RecvStream, ResetStreamAtError, SendStream, TransportErrorCode,
        WriteError, connection::State as ConnState, connection::Streams,
    };
    use bytes::Bytes;

    fn make(side: Side) -> StreamsState {
        StreamsState::new(
            side,
            128u32.into(),
            128u32.into(),
            1024 * 1024,
            (1024 * 1024u32).into(),
            None,
            (1024 * 1024u32).into(),
            true,
            None,
        )
    }

    #[test]
    fn discarded_stream_data_does_not_tune_the_receive_window() {
        let mut state = StreamsState::new(
            Side::Server,
            64u32.into(),
            64u32.into(),
            1 << 20,
            (16u32 << 20).into(),
            Some((64 * 1024u32).into()),
            (1u32 << 20).into(),
            true,
            None,
        );
        let (start, rtt) = (Instant::now(), Duration::from_millis(50));
        for i in 0..40 {
            state.note_arrival(start + Duration::from_millis(i), rtt);
            let _ = state
                .received_reset(frame::ResetStream {
                    id: StreamId::new(Side::Client, Dir::Uni, i),
                    error_code: 0u32.into(),
                    final_offset: VarInt::from_u64(state.receive_window / 2 + 1).unwrap(),
                })
                .unwrap();
        }
        assert_eq!(state.receive_window, 64 * 1024);
    }

    #[test]
    fn receive_window_doubles_while_half_is_read_within_two_round_trips() {
        let mut state = StreamsState::new(
            Side::Server,
            2u32.into(),
            2u32.into(),
            65536,
            (256 * 1024u32).into(),
            Some((64 * 1024u32).into()),
            65536u32.into(),
            true,
            None,
        );
        assert_eq!(state.local_max_data, 64 * 1024);
        let (start, rtt) = (Instant::now(), Duration::from_millis(10));
        state.note_arrival(start, rtt);
        let _ = state.add_bytes_read(1);
        state.note_arrival(start + Duration::from_millis(15), rtt);
        let _ = state.add_bytes_read(40 * 1024);
        assert_eq!(state.receive_window, 128 * 1024);
        assert_eq!(state.local_max_data, 128 * 1024 + 40 * 1024 + 1);
        // Half the window in more than two round trips keeps it.
        state.note_arrival(start + Duration::from_millis(100), rtt);
        let _ = state.add_bytes_read(80 * 1024);
        assert_eq!(state.receive_window, 128 * 1024);
        state.note_arrival(start + Duration::from_millis(101), rtt);
        let _ = state.add_bytes_read(80 * 1024);
        assert_eq!(state.receive_window, 256 * 1024);
        state.note_arrival(start + Duration::from_millis(102), rtt);
        let _ = state.add_bytes_read(160 * 1024);
        assert_eq!(state.receive_window, 256 * 1024, "the limit caps growth");
        // A higher limit leaves the window to autotuning; a lower one shrinks it.
        state.set_receive_window((1024 * 1024u32).into());
        assert_eq!(state.receive_window, 256 * 1024);
        state.set_receive_window((32 * 1024u32).into());
        assert_eq!(state.receive_window, 32 * 1024);
    }

    #[test]
    fn sparse_receive_frames_exhaust_reassembly_before_flow_control() {
        let mut receiver = StreamsState::new(
            Side::Server,
            2u32.into(),
            2u32.into(),
            65536,
            65536u32.into(),
            None,
            65536u32.into(),
            true,
            None,
        );
        let mut rejected = false;
        for offset in (1..65536).step_by(2) {
            let result = receiver.received(
                frame::Stream {
                    id: StreamId::new(Side::Client, Dir::Uni, 0),
                    offset,
                    fin: false,
                    data: Bytes::from_static(b"x"),
                },
                16,
            );
            if let Err(error) = result {
                assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
                rejected = true;
                break;
            }
        }
        assert!(
            rejected,
            "sparse frames exceeded the connection's metadata allowance"
        );
        assert!(receiver.data_recvd < 65536);
    }

    #[test]
    fn receive_reassembly_is_shared_and_reset_releases_capacity() {
        let mut receiver = StreamsState::new(
            Side::Server,
            2u32.into(),
            2u32.into(),
            65536,
            65536u32.into(),
            None,
            65536u32.into(),
            true,
            None,
        );
        let first = StreamId::new(Side::Client, Dir::Uni, 0);
        let second = StreamId::new(Side::Client, Dir::Uni, 1);
        let mut rejected = false;
        for offset in (1..65536).step_by(2) {
            for id in [first, second] {
                if receiver
                    .received(
                        frame::Stream {
                            id,
                            offset,
                            fin: false,
                            data: Bytes::from_static(b"x"),
                        },
                        16,
                    )
                    .is_err()
                {
                    rejected = true;
                    break;
                }
            }
            if rejected {
                break;
            }
        }
        assert!(rejected);
        assert!(
            receiver.recv[&first]
                .as_ref()
                .unwrap()
                .as_open_recv()
                .unwrap()
                .end
                > 0
        );
        assert!(
            receiver.recv[&second]
                .as_ref()
                .unwrap()
                .as_open_recv()
                .unwrap()
                .end
                > 0
        );
        assert!(receiver.reassembly.used() <= 196608);
        for id in [first, second] {
            let final_offset = receiver.recv[&id]
                .as_ref()
                .unwrap()
                .as_open_recv()
                .unwrap()
                .end;
            let _ = receiver
                .received_reset(frame::ResetStream {
                    id,
                    error_code: 0u32.into(),
                    final_offset: VarInt::from_u64(final_offset).unwrap(),
                })
                .unwrap();
        }
        assert_eq!(receiver.reassembly.used(), 0);
        let mut pending = Retransmits::default();
        for id in [first, second] {
            let mut recv = RecvStream {
                id,
                state: &mut receiver,
                pending: &mut pending,
            };
            assert!(matches!(
                recv.read(true).unwrap().next(1),
                Err(ReadError::Reset(_))
            ));
        }
        let next = StreamId::new(Side::Client, Dir::Uni, 2);
        let _ = receiver
            .received(
                frame::Stream {
                    id: next,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(b"live"),
                },
                16,
            )
            .unwrap();
    }

    #[test]
    fn duplicate_receive_frames_compact_without_spending_flow_credit() {
        let mut receiver = StreamsState::new(
            Side::Server,
            1u32.into(),
            1u32.into(),
            1024,
            1024u32.into(),
            None,
            1024u32.into(),
            true,
            None,
        );
        let id = StreamId::new(Side::Client, Dir::Uni, 0);
        for _ in 0..1000 {
            let _ = receiver
                .received(
                    frame::Stream {
                        id,
                        offset: 1,
                        fin: false,
                        data: Bytes::from_static(b"x"),
                    },
                    16,
                )
                .unwrap();
        }
        assert_eq!(receiver.data_recvd, 2);
        assert!(receiver.reassembly.used() <= 65536);
    }

    #[test]
    fn unordered_receive_history_is_charged_before_delivery() {
        let mut receiver = StreamsState::new(
            Side::Server,
            1u32.into(),
            1u32.into(),
            4096,
            4096u32.into(),
            None,
            4096u32.into(),
            true,
            None,
        );
        let id = StreamId::new(Side::Client, Dir::Uni, 0);
        for offset in (1..32).step_by(2) {
            let _ = receiver
                .received(
                    frame::Stream {
                        id,
                        offset,
                        fin: false,
                        data: Bytes::from_static(b"x"),
                    },
                    16,
                )
                .unwrap();
        }
        let ordered_capacity = receiver.reassembly.used();
        let budget = receiver.reassembly.clone();
        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut receiver,
            pending: &mut pending,
        };
        let mut chunks = recv.read(false).unwrap();
        let unordered_capacity = budget.used();
        assert!(unordered_capacity > ordered_capacity);
        let mut count = 0;
        while let Ok(Some(chunk)) = chunks.next(1) {
            assert_eq!(chunk.bytes.as_ref(), b"x");
            count += 1;
            assert!(budget.used() <= unordered_capacity);
        }
        assert_eq!(count, 16);
        drop(chunks);
        let final_offset = receiver.recv[&id]
            .as_ref()
            .unwrap()
            .as_open_recv()
            .unwrap()
            .end;
        let _ = receiver
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: VarInt::from_u64(final_offset).unwrap(),
            })
            .unwrap();
        let mut recv = RecvStream {
            id,
            state: &mut receiver,
            pending: &mut pending,
        };
        assert!(matches!(
            recv.read(false).unwrap().next(1),
            Err(ReadError::Reset(_))
        ));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn unordered_allocation_failure_preserves_stream_ownership() {
        let mut receiver = StreamsState::new(
            Side::Server,
            2u32.into(),
            2u32.into(),
            4096,
            65536u32.into(),
            None,
            4096u32.into(),
            true,
            None,
        );
        let ids = [
            StreamId::new(Side::Client, Dir::Uni, 0),
            StreamId::new(Side::Client, Dir::Uni, 1),
        ];
        for id in ids {
            for offset in (1..512).step_by(2) {
                let _ = receiver
                    .received(
                        frame::Stream {
                            id,
                            offset,
                            fin: false,
                            data: Bytes::from_static(b"x"),
                        },
                        16,
                    )
                    .unwrap();
            }
        }
        let budget = receiver.reassembly.clone();
        let _exhausted = budget.acquire(budget.available()).unwrap();
        let before = budget.used();
        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id: ids[0],
            state: &mut receiver,
            pending: &mut pending,
        };
        assert!(matches!(
            recv.read(false),
            Err(super::super::ReadableError::ReassemblyLimit)
        ));
        assert!(budget.used() <= before);
        let mut chunks = recv.read(true).unwrap();
        assert!(matches!(chunks.next(1), Err(ReadError::Blocked)));
    }

    #[test]
    fn trivial_flow_control() {
        let mut client = StreamsState::new(
            Side::Client,
            1u32.into(),
            1u32.into(),
            1024 * 1024,
            (1024 * 1024u32).into(),
            None,
            (1024 * 1024u32).into(),
            true,
            None,
        );
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        const MESSAGE_SIZE: usize = 2048;
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id,
                        offset: 0,
                        fin: true,
                        data: Bytes::from_static(&[0; MESSAGE_SIZE]),
                    },
                    2048
                )
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.data_recvd, 2048);
        assert_eq!(client.local_max_data - initial_max, 0);

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };

        let mut chunks = recv.read(true).unwrap();
        assert_eq!(
            chunks.next(MESSAGE_SIZE).unwrap().unwrap().bytes.len(),
            MESSAGE_SIZE
        );
        assert!(chunks.next(0).unwrap().is_none());
        let should_transmit = chunks.finalize();
        assert!(should_transmit.0);
        assert!(pending.max_stream_id[Dir::Uni as usize]);
        assert_eq!(client.local_max_data - initial_max, MESSAGE_SIZE as u64);
    }

    #[test]
    fn reset_flow_control() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id,
                        offset: 0,
                        fin: false,
                        data: Bytes::from_static(&[0; 2048]),
                    },
                    2048
                )
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.data_recvd, 2048);
        assert_eq!(client.local_max_data - initial_max, 0);

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };

        let mut chunks = recv.read(true).unwrap();
        chunks.next(1024).unwrap();
        let _ = chunks.finalize();
        assert_eq!(client.local_max_data - initial_max, 1024);
        assert_eq!(
            client
                .received_reset(frame::ResetStream {
                    id,
                    error_code: 0u32.into(),
                    final_offset: 4096u32.into(),
                })
                .unwrap(),
            ShouldTransmit(false)
        );

        assert_eq!(client.data_recvd, 4096);
        assert_eq!(client.local_max_data - initial_max, 4096);

        // Ensure reading after a reset doesn't issue redundant credit
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };
        let mut chunks = recv.read(true).unwrap();
        assert_eq!(
            chunks.next(1024).unwrap_err(),
            crate::ReadError::Reset(0u32.into())
        );
        let _ = chunks.finalize();
        assert_eq!(client.data_recvd, 4096);
        assert_eq!(client.local_max_data - initial_max, 4096);
    }

    #[test]
    fn reset_after_empty_frame_flow_control() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id,
                        offset: 4096,
                        fin: false,
                        data: Bytes::from_static(&[0; 0]),
                    },
                    0
                )
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.data_recvd, 4096);
        assert_eq!(client.local_max_data - initial_max, 0);
        assert_eq!(
            client
                .received_reset(frame::ResetStream {
                    id,
                    error_code: 0u32.into(),
                    final_offset: 4096u32.into(),
                })
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.data_recvd, 4096);
        assert_eq!(client.local_max_data - initial_max, 4096);
    }

    #[test]
    fn duplicate_reset_flow_control() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        assert_eq!(
            client
                .received_reset(frame::ResetStream {
                    id,
                    error_code: 0u32.into(),
                    final_offset: 4096u32.into(),
                })
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.data_recvd, 4096);
        assert_eq!(
            client
                .received_reset(frame::ResetStream {
                    id,
                    error_code: 0u32.into(),
                    final_offset: 4096u32.into(),
                })
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.data_recvd, 4096);
    }

    #[test]
    fn recv_stopped() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id,
                        offset: 0,
                        fin: false,
                        data: Bytes::from_static(&[0; 32]),
                    },
                    32
                )
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.local_max_data, initial_max);

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };

        recv.stop(0u32.into()).unwrap();
        assert!(recv.state.recv_control.contains(&id));
        assert!(!recv.pending.max_data);

        assert!(recv.stop(0u32.into()).is_err());
        assert_eq!(recv.read(true).err(), Some(ReadableError::ClosedStream));
        assert_eq!(recv.read(false).err(), Some(ReadableError::ClosedStream));
        assert!(recv.is_ordered().is_err());

        assert_eq!(client.local_max_data - initial_max, 32);
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id,
                        offset: 32,
                        fin: true,
                        data: Bytes::from_static(&[0; 16]),
                    },
                    16
                )
                .unwrap(),
            ShouldTransmit(false)
        );
        assert_eq!(client.local_max_data - initial_max, 48);
        assert!(
            client.recv.contains_key(&id),
            "STOP_SENDING is unacknowledged"
        );
        client.stop_sending_acked(id);
        assert!(!client.recv.contains_key(&id));
    }

    #[test]
    fn recv_stream_ordering_mode() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(b"hello"),
                },
                5,
            )
            .unwrap();

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };
        assert_eq!(recv.is_ordered(), Ok(true));
        let _ = recv.read(false).unwrap().finalize();
        assert_eq!(recv.is_ordered(), Ok(false));
    }

    #[test]
    fn stopped_reset() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        // Server opens stream
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id,
                        offset: 0,
                        fin: false,
                        data: Bytes::from_static(&[0; 32])
                    },
                    32
                )
                .unwrap(),
            ShouldTransmit(false)
        );

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };

        recv.stop(0u32.into()).unwrap();
        assert!(client.recv_control.contains(&id));
        assert!(!pending.max_data);

        // Server complies
        let prev_max = client.max_remote[Dir::Uni as usize];
        assert_eq!(
            client
                .received_reset(frame::ResetStream {
                    id,
                    error_code: 0u32.into(),
                    final_offset: 32u32.into(),
                })
                .unwrap(),
            ShouldTransmit(false)
        );
        assert!(!client.recv.contains_key(&id), "stream state is freed");
        assert_eq!(client.max_remote[Dir::Uni as usize], prev_max + 1);
    }

    /// Connection-level credit for a stream that is both stopped and reset must be issued once
    #[test]
    fn stopped_reset_flow_control() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 32]),
                },
                32,
            )
            .unwrap();

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };
        recv.stop(0u32.into()).unwrap();
        assert_eq!(client.local_max_data - initial_max, 32);

        let _ = client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 64u32.into(),
            })
            .unwrap();
        assert_eq!(client.data_recvd, 64);
        assert_eq!(client.local_max_data - initial_max, 64);
    }

    /// Connection-level credit for a stream that is both reset and stopped must be issued once
    #[test]
    fn reset_stopped_flow_control() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 32]),
                },
                32,
            )
            .unwrap();
        let _ = client
            .received_reset(frame::ResetStream {
                id,
                error_code: 0u32.into(),
                final_offset: 64u32.into(),
            })
            .unwrap();
        assert_eq!(client.local_max_data - initial_max, 64);

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };
        recv.stop(0u32.into()).unwrap();
        assert_eq!(client.data_recvd, 64);
        assert_eq!(client.local_max_data - initial_max, 64);
    }

    #[test]
    fn send_stopped() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_uni: 1u32.into(),
            initial_max_data: 42u32.into(),
            initial_max_stream_data_uni: 42u32.into(),
            ..TransportParameters::default()
        });

        let state = ConnState::established();
        let id = Streams {
            state: &mut server,
            conn_state: &state,
        }
        .open(Dir::Uni)
        .unwrap();

        let mut stream = SendStream {
            id,
            state: &mut server,
            conn_state: &state,
        };

        let error_code = 0u32.into();
        stream.state.received_stop_sending(id, error_code);
        assert!(
            stream
                .state
                .events
                .values
                .contains(&StreamEvent::Stopped { id, error_code })
        );
        stream.state.events.clear();

        assert_eq!(stream.write(&[]), Err(WriteError::Stopped(error_code)));

        stream.reset(0u32.into()).unwrap();
        assert_eq!(stream.write(&[]), Err(WriteError::ClosedStream));

        // A duplicate frame is a no-op
        stream.state.received_stop_sending(id, error_code);
        assert!(stream.state.events.is_empty());
    }

    #[test]
    fn send_stopped_while_connection_blocked() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_uni: 1u32.into(),
            initial_max_data: 5u32.into(),
            initial_max_stream_data_uni: 42u32.into(),
            ..TransportParameters::default()
        });

        let state = ConnState::established();
        let id = Streams {
            state: &mut server,
            conn_state: &state,
        }
        .open(Dir::Uni)
        .unwrap();

        let mut stream = SendStream {
            id,
            state: &mut server,
            conn_state: &state,
        };
        assert_eq!(stream.write(b"hello"), Ok(5));
        assert_eq!(stream.write(b"!"), Err(WriteError::Blocked));

        // The peer may grant no connection credit until the reset that this error leads to
        let error_code = 0u32.into();
        stream.state.received_stop_sending(id, error_code);
        assert_eq!(stream.write(b"!"), Err(WriteError::Stopped(error_code)));
    }

    #[test]
    fn final_offset_flow_control() {
        let mut client = make(Side::Client);
        assert_eq!(
            client
                .received_reset(frame::ResetStream {
                    id: StreamId::new(Side::Server, Dir::Uni, 0),
                    error_code: 0u32.into(),
                    final_offset: VarInt::MAX,
                })
                .unwrap_err()
                .code,
            TransportErrorCode::FLOW_CONTROL_ERROR
        );
    }

    #[test]
    fn stream_priority() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_bidi: 3u32.into(),
            initial_max_data: 10u32.into(),
            initial_max_stream_data_bidi_remote: 10u32.into(),
            ..TransportParameters::default()
        });

        let state = ConnState::established();
        let mut streams = Streams {
            state: &mut server,
            conn_state: &state,
        };

        let id_high = streams.open(Dir::Bi).unwrap();
        let id_mid = streams.open(Dir::Bi).unwrap();
        let id_low = streams.open(Dir::Bi).unwrap();

        let mut mid = SendStream {
            id: id_mid,
            state: &mut server,
            conn_state: &state,
        };
        mid.write(b"mid").unwrap();

        let mut low = SendStream {
            id: id_low,
            state: &mut server,
            conn_state: &state,
        };
        low.set_priority(-1).unwrap();
        low.write(b"low").unwrap();

        let mut high = SendStream {
            id: id_high,
            state: &mut server,
            conn_state: &state,
        };
        high.set_priority(1).unwrap();
        high.write(b"high").unwrap();

        let meta = server.write_frames_for_test(40);
        assert_eq!(meta[0].id, id_high);
        assert_eq!(meta[1].id, id_mid);
        assert_eq!(meta[2].id, id_low);

        assert!(!server.can_send_any_stream_data());
        assert_eq!(server.pending.len(), 0);
    }

    #[test]
    fn affinity_queues_share_priority_and_recency() {
        use crate::StreamAffinity::{Any, Sticky};

        let mut queue = PendingStreamsQueue::new(BufferBudget::new(1024 * 1024, None));
        let ids = [0, 1, 2, 3].map(|i| StreamId::new(Side::Client, Dir::Uni, i));
        let path = PathId::ZERO;
        queue.push_pending(ids[0], 0, true, Any);
        queue.push_pending(ids[1], 0, true, Sticky(path));
        queue.push_pending(ids[2], 0, true, Sticky(path));
        queue.push_pending(ids[3], 1, true, Sticky(path));
        assert_eq!(queue.pop(path, true).unwrap().id, ids[3]);

        // One Any stream and two sticky streams get equal turns, not equal bucket shares.
        for _ in 0..2 {
            for (id, affinity) in [
                (ids[0], Any),
                (ids[1], Sticky(path)),
                (ids[2], Sticky(path)),
            ] {
                assert_eq!(queue.pop(path, true).unwrap().id, id);
                queue.push_pending(id, 0, true, affinity);
            }
        }

        // Moving a queued stream keeps its turn relative to streams in the destination bucket.
        queue.move_pending(ids[0], Some(path));
        for id in &ids[..3] {
            assert_eq!(queue.pop(path, true).unwrap().id, *id);
        }
        assert_eq!(queue.len(), 0);
        assert!(queue.sticky.is_empty());
    }

    #[test]
    fn unblocking_requeues_after_eligible_streams() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_bidi: 2u32.into(),
            initial_max_data: 1000u32.into(),
            initial_max_stream_data_bidi_remote: 1000u32.into(),
            ..TransportParameters::default()
        });
        let state = ConnState::established();
        let mut streams = Streams {
            state: &mut server,
            conn_state: &state,
        };
        let first = streams.open(Dir::Bi).unwrap();
        let second = streams.open(Dir::Bi).unwrap();
        for id in [first, second] {
            SendStream {
                id,
                state: &mut server,
                conn_state: &state,
            }
            .write(&[0; 200])
            .unwrap();
        }

        let frames = server.write_frames_for_test(40);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].id, first);

        SendStream {
            id: first,
            state: &mut server,
            conn_state: &state,
        }
        .set_affinity(crate::StreamAffinity::Block)
        .unwrap();
        assert_eq!(server.pending.len(), 1);
        let frames = server.write_frames_for_test(40);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].id, second);
        assert_eq!(server.pending.len(), 1);

        SendStream {
            id: first,
            state: &mut server,
            conn_state: &state,
        }
        .set_affinity(crate::StreamAffinity::Any)
        .unwrap();
        let frames = server.write_frames_for_test(1000);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].id, second);
        assert_eq!(frames[1].id, first);
        assert_eq!(server.pending.len(), 0);
    }

    #[test]
    fn requeue_stream_priority() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_bidi: 3u32.into(),
            initial_max_data: 1000u32.into(),
            initial_max_stream_data_bidi_remote: 1000u32.into(),
            ..TransportParameters::default()
        });

        let state = ConnState::established();
        let mut streams = Streams {
            state: &mut server,
            conn_state: &state,
        };

        let id_high = streams.open(Dir::Bi).unwrap();
        let id_mid = streams.open(Dir::Bi).unwrap();

        let mut mid = SendStream {
            id: id_mid,
            state: &mut server,
            conn_state: &state,
        };
        assert_eq!(mid.write(b"mid").unwrap(), 3);
        assert_eq!(server.pending.len(), 1);

        let mut high = SendStream {
            id: id_high,
            state: &mut server,
            conn_state: &state,
        };
        high.set_priority(1).unwrap();
        assert_eq!(high.write(&[0; 200]).unwrap(), 200);
        assert_eq!(server.pending.len(), 2);

        // Requeue the high priority stream to lowest priority. The initial send
        // still uses high priority since it's queued that way. After that it will
        // switch to low priority
        let mut high = SendStream {
            id: id_high,
            state: &mut server,
            conn_state: &state,
        };
        high.set_priority(-1).unwrap();

        let meta = server.write_frames_for_test(40);
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].id, id_high);

        // After requeuing we should end up with 2 priorities - not 3
        assert_eq!(server.pending.len(), 2);

        // Send the remaining data. The initial mid priority one should go first now
        let meta = server.write_frames_for_test(1000 - 40);
        assert_eq!(meta.len(), 2);
        assert_eq!(meta[0].id, id_mid);
        assert_eq!(meta[1].id, id_high);

        assert!(!server.can_send_any_stream_data());
        assert_eq!(server.pending.len(), 0);
    }

    #[test]
    fn same_stream_priority() {
        for fair in [true, false] {
            for incremental in [None, Some(true), Some(false)] {
                let mut server = make(Side::Server);
                server.set_params(&TransportParameters {
                    initial_max_streams_bidi: 3u32.into(),
                    initial_max_data: 300u32.into(),
                    initial_max_stream_data_bidi_remote: 300u32.into(),
                    ..TransportParameters::default()
                });
                server.default_incremental = fair;
                let expected_incremental = incremental.unwrap_or(fair);

                let state = ConnState::established();
                let mut streams = Streams {
                    state: &mut server,
                    conn_state: &state,
                };

                // a, b and c all have the same priority
                let id_a = streams.open(Dir::Bi).unwrap();
                let id_b = streams.open(Dir::Bi).unwrap();
                let id_c = streams.open(Dir::Bi).unwrap();

                let mut stream_a = SendStream {
                    id: id_a,
                    state: &mut server,
                    conn_state: &state,
                };

                // Verify the stream's default incremental value before and after setting it
                assert_eq!(stream_a.incremental().unwrap(), fair);

                if let Some(i) = incremental {
                    stream_a.set_incremental(i).unwrap();
                }

                assert_eq!(stream_a.incremental().unwrap(), expected_incremental);
                stream_a.write(&[b'a'; 100]).unwrap();

                let mut stream_b = SendStream {
                    id: id_b,
                    state: &mut server,
                    conn_state: &state,
                };

                // Allocate the stream using the default
                stream_b.set_priority(0).unwrap();
                if let Some(i) = incremental {
                    stream_b.set_incremental(i).unwrap();
                }

                assert_eq!(stream_b.incremental().unwrap(), expected_incremental);
                stream_b.write(&[b'b'; 100]).unwrap();

                let mut stream_c = SendStream {
                    id: id_c,
                    state: &mut server,
                    conn_state: &state,
                };

                if let Some(i) = incremental {
                    stream_c.set_incremental(i).unwrap();
                }

                stream_c.write(&[b'c'; 100]).unwrap();

                let mut metas = vec![];

                // loop until all the streams are written
                loop {
                    let meta = server.write_frames_for_test(40);
                    if meta.is_empty() {
                        break;
                    }
                    metas.extend(meta);
                }

                assert!(!server.can_send_any_stream_data());
                assert_eq!(server.pending.len(), 0);

                let stream_ids = metas.iter().map(|m| m.id).collect::<Vec<_>>();

                if expected_incremental {
                    // When fairness is enabled, if we run out of buffer space to write out a
                    // stream, the stream is re-queued after all the streams
                    // with the same priority.
                    assert_eq!(
                        stream_ids,
                        vec![id_a, id_b, id_c, id_a, id_b, id_c, id_a, id_b, id_c]
                    );
                } else {
                    // When fairness is disabled the stream is re-queued before all the other
                    // streams with the same priority.
                    assert_eq!(
                        stream_ids,
                        vec![id_a, id_a, id_a, id_b, id_b, id_b, id_c, id_c, id_c]
                    );
                }
            }
        }
    }

    #[test]
    fn fair_scheduling_with_strict_priority() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_bidi: 7u32.into(),
            initial_max_data: 700u32.into(),
            initial_max_stream_data_bidi_remote: 700u32.into(),
            ..TransportParameters::default()
        });

        let state = ConnState::established();
        let mut streams = Streams {
            state: &mut server,
            conn_state: &state,
        };

        // a, b, c, and d have the default urgency
        // e, f have the highest urgency; g the lowest
        // c, d, and e are non-incremental
        let id_a = streams.open(Dir::Bi).unwrap();
        let id_b = streams.open(Dir::Bi).unwrap();
        let id_c = streams.open(Dir::Bi).unwrap();
        let id_d = streams.open(Dir::Bi).unwrap();
        let id_e = streams.open(Dir::Bi).unwrap();
        let id_f = streams.open(Dir::Bi).unwrap();
        let id_g = streams.open(Dir::Bi).unwrap();

        let mut stream_a = SendStream {
            id: id_a,
            state: &mut server,
            conn_state: &state,
        };
        stream_a.set_priority(0).unwrap();
        stream_a.set_incremental(true).unwrap();
        stream_a.write(&[b'a'; 100]).unwrap();

        let mut stream_b = SendStream {
            id: id_b,
            state: &mut server,
            conn_state: &state,
        };
        stream_b.set_priority(0).unwrap();
        stream_b.set_incremental(true).unwrap();
        stream_b.write(&[b'b'; 100]).unwrap();

        let mut stream_d = SendStream {
            id: id_d,
            state: &mut server,
            conn_state: &state,
        };
        stream_d.set_priority(0).unwrap();
        stream_d.set_incremental(false).unwrap();
        stream_d.write(&[b'd'; 100]).unwrap();

        // Write to C *after* D to test stream ID order rather than write order.
        let mut stream_c = SendStream {
            id: id_c,
            state: &mut server,
            conn_state: &state,
        };
        stream_c.set_priority(0).unwrap();
        stream_c.set_incremental(false).unwrap();
        stream_c.write(&[b'c'; 100]).unwrap();

        let mut stream_e = SendStream {
            id: id_e,
            state: &mut server,
            conn_state: &state,
        };
        // Mark stream e as non-incremental with the highest priority
        stream_e.set_priority(i32::MAX).unwrap();
        stream_e.set_incremental(false).unwrap();
        stream_e.write(&[b'e'; 100]).unwrap();

        let mut stream_f = SendStream {
            id: id_f,
            state: &mut server,
            conn_state: &state,
        };
        stream_f.set_priority(i32::MAX).unwrap();
        stream_f.set_incremental(true).unwrap();
        stream_f.write(&[b'f'; 100]).unwrap();

        let mut stream_g = SendStream {
            id: id_g,
            state: &mut server,
            conn_state: &state,
        };
        stream_g.set_priority(i32::MIN).unwrap();
        stream_g.set_incremental(true).unwrap();
        stream_g.write(&[b'g'; 100]).unwrap();

        let mut metas = vec![];

        // loop until all the streams are written
        loop {
            let meta = server.write_frames_for_test(40);
            if meta.is_empty() {
                break;
            }
            metas.extend(meta);
        }

        assert!(!server.can_send_any_stream_data());
        assert_eq!(server.pending.len(), 0);

        let stream_ids = metas.iter().map(|m| m.id).collect::<Vec<_>>();
        assert_eq!(
            stream_ids,
            vec![
                id_e, id_e, id_e, // non-incremental before incremental, highest urgency
                id_f, id_f, id_f, // high-prio i=true sends before low-prio i=false
                id_c, id_c, id_c, id_d, id_d, id_d, // non-incremental tie sorts by stream ID
                id_a, id_b, id_a, id_b, id_a, id_b, // incremental, round-robin scheduling
                id_g, id_g, id_g // incremental, scheduled alone due to lowest priority
            ]
        );
    }

    #[test]
    fn priority_bump() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_bidi: 3u32.into(),
            initial_max_data: 300u32.into(),
            initial_max_stream_data_bidi_remote: 300u32.into(),
            ..TransportParameters::default()
        });

        let state = ConnState::established();
        let mut streams = Streams {
            state: &mut server,
            conn_state: &state,
        };

        // a, and b have the same priority, c has higher priority
        let id_a = streams.open(Dir::Bi).unwrap();
        let id_b = streams.open(Dir::Bi).unwrap();
        let id_c = streams.open(Dir::Bi).unwrap();

        let mut stream_a = SendStream {
            id: id_a,
            state: &mut server,
            conn_state: &state,
        };
        stream_a.set_incremental(false).unwrap();
        stream_a.write(&[b'a'; 100]).unwrap();

        let mut stream_b = SendStream {
            id: id_b,
            state: &mut server,
            conn_state: &state,
        };
        stream_b.set_incremental(false).unwrap();
        stream_b.write(&[b'b'; 100]).unwrap();

        let mut metas = vec![];

        // Write the first chunk of stream_a
        let meta = server.write_frames_for_test(40);
        assert!(!meta.is_empty());
        metas.extend(meta);

        // Queue stream_c which has higher priority
        let mut stream_c = SendStream {
            id: id_c,
            state: &mut server,
            conn_state: &state,
        };
        stream_c.set_priority(1).unwrap();
        stream_c.set_incremental(false).unwrap();
        stream_c.write(&[b'b'; 100]).unwrap();

        // loop until all the streams are written
        loop {
            let meta = server.write_frames_for_test(40);
            if meta.is_empty() {
                break;
            }
            metas.extend(meta);
        }

        assert!(!server.can_send_any_stream_data());
        assert_eq!(server.pending.len(), 0);

        let stream_ids = metas.iter().map(|m| m.id).collect::<Vec<_>>();
        assert_eq!(
            stream_ids,
            // stream_c bumps stream_a which had already been partly written out
            // when stream_c completes, resume stream_a since its stream_id is lower
            vec![id_a, id_c, id_c, id_c, id_a, id_a, id_b, id_b, id_b]
        );
    }

    #[test]
    fn stop_finished() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        // Server finishes stream
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(&[0; 32]),
                },
                32,
            )
            .unwrap();
        let mut pending = Retransmits::default();
        let mut stream = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };
        stream.stop(0u32.into()).unwrap();
        assert!(
            client.recv.contains_key(&id),
            "STOP_SENDING is unacknowledged"
        );
        client.stop_sending_acked(id);
        assert!(!client.recv.contains_key(&id), "stream is freed");
    }

    // Verify that a stream that's been reset doesn't cause the appearance of pending data
    #[test]
    fn reset_stream_cannot_send() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_uni: 1u32.into(),
            initial_max_data: 42u32.into(),
            initial_max_stream_data_uni: 42u32.into(),
            ..TransportParameters::default()
        });
        let state = ConnState::established();
        let mut streams = Streams {
            state: &mut server,
            conn_state: &state,
        };

        let id = streams.open(Dir::Uni).unwrap();
        let mut stream = SendStream {
            id,
            state: &mut server,
            conn_state: &state,
        };
        stream.write(b"hello").unwrap();
        stream.reset(0u32.into()).unwrap();

        assert!(server.send_control.contains(&id));
        assert!(!server.can_send_any_stream_data());
    }

    #[test]
    fn reset_streams_hold_at_most_one_send_window() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_uni: 2u32.into(),
            initial_max_data: VarInt::MAX,
            initial_max_stream_data_uni: VarInt::MAX,
            ..TransportParameters::default()
        });
        let state = ConnState::established();
        let window: alloc::sync::Arc<[u8]> = vec![0xFF; server.send_window as usize].into();

        for _ in 0..2 {
            let id = Streams {
                state: &mut server,
                conn_state: &state,
            }
            .open(Dir::Uni)
            .unwrap();
            let mut stream = SendStream {
                id,
                state: &mut server,
                conn_state: &state,
            };
            let _ = stream.write_chunks(&mut &mut [Bytes::from_owner(window.clone())][..]);
            stream.reset(0u32.into()).unwrap();
        }

        let windows_held = alloc::sync::Arc::strong_count(&window) - 1;
        assert!(windows_held <= 1, "{windows_held} send windows held");
    }

    #[test]
    fn stream_limit_fixed() {
        let mut client = make(Side::Client);
        // Open streams 0-127
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 127),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(&[]),
                },
                0
            ),
            Ok(ShouldTransmit(false))
        );
        // Try to open stream 128, exceeding limit
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id: StreamId::new(Side::Server, Dir::Uni, 128),
                        offset: 0,
                        fin: true,
                        data: Bytes::from_static(&[]),
                    },
                    0
                )
                .unwrap_err()
                .code,
            TransportErrorCode::STREAM_LIMIT_ERROR
        );

        // Free stream 127
        let mut pending = Retransmits::default();
        let mut stream = RecvStream {
            id: StreamId::new(Side::Server, Dir::Uni, 127),
            state: &mut client,
            pending: &mut pending,
        };
        stream.stop(0u32.into()).unwrap();
        client.stop_sending_acked(StreamId::new(Side::Server, Dir::Uni, 127));

        // Open stream 128
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 128),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(&[]),
                },
                0
            ),
            Ok(ShouldTransmit(false))
        );
    }

    #[test]
    fn stream_limit_grows() {
        let mut client = make(Side::Client);
        // Open streams 0-127
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 127),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(&[]),
                },
                0
            ),
            Ok(ShouldTransmit(false))
        );
        // Try to open stream 128, exceeding limit
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id: StreamId::new(Side::Server, Dir::Uni, 128),
                        offset: 0,
                        fin: true,
                        data: Bytes::from_static(&[]),
                    },
                    0
                )
                .unwrap_err()
                .code,
            TransportErrorCode::STREAM_LIMIT_ERROR
        );

        // Relax limit by one
        client.set_max_concurrent(Dir::Uni, 129u32.into());

        // Open stream 128
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 128),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(&[]),
                },
                0
            ),
            Ok(ShouldTransmit(false))
        );
    }

    #[test]
    fn stream_limit_shrinks() {
        let mut client = make(Side::Client);
        // Open streams 0-127
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 127),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(&[]),
                },
                0
            ),
            Ok(ShouldTransmit(false))
        );

        // Tighten limit by one
        client.set_max_concurrent(Dir::Uni, 127u32.into());

        // Free stream 127
        let mut pending = Retransmits::default();
        let mut stream = RecvStream {
            id: StreamId::new(Side::Server, Dir::Uni, 127),
            state: &mut client,
            pending: &mut pending,
        };
        stream.stop(0u32.into()).unwrap();
        client.stop_sending_acked(StreamId::new(Side::Server, Dir::Uni, 127));

        // Try to open stream 128, still exceeding limit
        assert_eq!(
            client
                .received(
                    frame::Stream {
                        id: StreamId::new(Side::Server, Dir::Uni, 128),
                        offset: 0,
                        fin: true,
                        data: Bytes::from_static(&[]),
                    },
                    0
                )
                .unwrap_err()
                .code,
            TransportErrorCode::STREAM_LIMIT_ERROR
        );

        // Free stream 126
        assert_eq!(
            client.received_reset(frame::ResetStream {
                id: StreamId::new(Side::Server, Dir::Uni, 126),
                error_code: 0u32.into(),
                final_offset: 0u32.into(),
            }),
            Ok(ShouldTransmit(false))
        );
        let mut pending = Retransmits::default();
        let mut stream = RecvStream {
            id: StreamId::new(Side::Server, Dir::Uni, 126),
            state: &mut client,
            pending: &mut pending,
        };
        stream.stop(0u32.into()).unwrap();

        // Open stream 128
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 128),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(&[]),
                },
                0
            ),
            Ok(ShouldTransmit(false))
        );
    }

    #[test]
    fn remote_stream_capacity() {
        let mut client = make(Side::Client);
        for _ in 0..2 {
            client.set_max_concurrent(Dir::Uni, 200u32.into());
            client.set_max_concurrent(Dir::Bi, 201u32.into());
            assert_eq!(client.max_remote[Dir::Uni as usize], 200);
            assert_eq!(client.max_remote[Dir::Bi as usize], 201);
            assert_eq!(client.allocated_remote_count[Dir::Uni as usize], 200);
            assert_eq!(client.allocated_remote_count[Dir::Bi as usize], 201);
            // Slots are materialized lazily: no remote stream has been touched yet.
            assert!(client.recv.is_empty());
            assert!(client.send.is_empty());
        }
    }

    #[test]
    fn lazy_remote_allocation_starts_empty() {
        // `StreamsState::new` must not pre-populate `send`/`recv` with placeholder slots.
        let client = StreamsState::new(
            Side::Client,
            10_000u32.into(),
            10_000u32.into(),
            1024 * 1024,
            (1024 * 1024u32).into(),
            None,
            (1024 * 1024u32).into(),
            true,
            None,
        );
        assert!(client.recv.is_empty());
        assert!(client.send.is_empty());
    }

    #[test]
    fn out_of_order_implicit_open() {
        // Receiving idx=5 implicitly opens idx 0..=4. A later frame for idx=3 must be
        // processed normally, not dropped as "closed".
        const STREAM_5_PAYLOAD: &[u8] = &[0xAA; 8];
        const STREAM_3_PAYLOAD: &[u8] = &[0xBB; 4];

        let mut client = make(Side::Client);
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 5),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(STREAM_5_PAYLOAD),
                },
                STREAM_5_PAYLOAD.len(),
            ),
            Ok(ShouldTransmit(false))
        );
        assert_eq!(client.next_remote[Dir::Uni as usize], 6);
        assert_eq!(
            client.received(
                frame::Stream {
                    id: StreamId::new(Side::Server, Dir::Uni, 3),
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(STREAM_3_PAYLOAD),
                },
                STREAM_3_PAYLOAD.len(),
            ),
            Ok(ShouldTransmit(false))
        );

        let id = StreamId::new(Side::Server, Dir::Uni, 3);
        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };
        let mut chunks = recv.read(true).unwrap();
        assert_eq!(
            chunks.next(STREAM_3_PAYLOAD.len()).unwrap().unwrap().bytes,
            STREAM_3_PAYLOAD
        );
        let _ = chunks.finalize();
    }

    #[test]
    fn frame_for_closed_stream_is_dropped() {
        // After a remote stream is fully freed, a subsequent frame for the same id must be
        // dropped — absence from the map unambiguously means "closed" for ids below the
        // frontier.
        const PAYLOAD: &[u8] = &[0; 4];

        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        assert_eq!(
            client.received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(PAYLOAD),
                },
                PAYLOAD.len(),
            ),
            Ok(ShouldTransmit(false))
        );
        // Stop the stream so it's fully freed.
        let mut pending = Retransmits::default();
        RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        }
        .stop(0u32.into())
        .unwrap();
        client.stop_sending_acked(id);
        assert!(!client.recv.contains_key(&id));

        // A stray retransmit for the freed stream must be dropped without resurrecting state.
        assert_eq!(
            client.received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(PAYLOAD),
                },
                PAYLOAD.len(),
            ),
            Ok(ShouldTransmit(false))
        );
        assert!(!client.recv.contains_key(&id));
    }

    #[test]
    fn churn_keeps_maps_bounded() {
        // Rapidly open + fully close a long sequence of remote streams. The maps must stay
        // bounded (only active streams are materialized) even though thousands of ids have
        // been used over the connection's lifetime.
        const N: u64 = 5_000;

        let mut client = make(Side::Client);
        for i in 0..N {
            let id = StreamId::new(Side::Server, Dir::Uni, i);
            assert_eq!(
                client.received(
                    frame::Stream {
                        id,
                        offset: 0,
                        fin: true,
                        data: Bytes::from_static(&[0; 1]),
                    },
                    1,
                ),
                Ok(ShouldTransmit(false))
            );
            let mut pending = Retransmits::default();
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(true).unwrap();
            let _ = chunks.next(1).unwrap();
            assert!(chunks.next(1).unwrap().is_none());
            let _ = chunks.finalize();
        }
        // Every stream was fully drained; the map must be empty.
        assert_eq!(client.recv.len(), 0);
        assert_eq!(client.send.len(), 0);
    }

    #[test]
    fn expand_receive_window() {
        let mut server = make(Side::Server);
        let new_receive_window = 2 * server.receive_window as u32;
        let expanded = server.set_receive_window(new_receive_window.into());
        assert!(expanded);
        assert_eq!(server.receive_window, new_receive_window as u64);
        assert_eq!(server.local_max_data, new_receive_window as u64);
        assert_eq!(server.receive_window_shrink_debt, 0);
        let prev_local_max_data = server.local_max_data;

        // credit, expecting all of them added to local_max_data
        let credits = 1024u64;
        let should_transmit = server.add_read_credits(credits);
        assert_eq!(server.receive_window_shrink_debt, 0);
        assert_eq!(server.local_max_data, prev_local_max_data + credits);
        assert!(should_transmit.should_transmit());
    }

    #[test]
    fn shrink_receive_window() {
        let mut server = make(Side::Server);
        let new_receive_window = server.receive_window as u32 / 2;
        let prev_local_max_data = server.local_max_data;

        // shrink the receive_winbow, local_max_data is not expected to be changed
        let shrink_diff = server.receive_window - new_receive_window as u64;
        let expanded = server.set_receive_window(new_receive_window.into());
        assert!(!expanded);
        assert_eq!(server.receive_window, new_receive_window as u64);
        assert_eq!(server.local_max_data, prev_local_max_data);
        assert_eq!(server.receive_window_shrink_debt, shrink_diff);
        let prev_local_max_data = server.local_max_data;

        // credit twice, local_max_data does not change as it is absorbed by
        // receive_window_shrink_debt
        let credits = 1024u64;
        for _ in 0..2 {
            let expected_receive_window_shrink_debt = server.receive_window_shrink_debt - credits;
            let should_transmit = server.add_read_credits(credits);
            assert_eq!(
                server.receive_window_shrink_debt,
                expected_receive_window_shrink_debt
            );
            assert_eq!(server.local_max_data, prev_local_max_data);
            assert!(!should_transmit.should_transmit());
        }

        // credit again which exceeds all remaining expected_receive_window_shrink_debt
        let credits = 1024 * 512;
        let prev_local_max_data = server.local_max_data;
        let expected_local_max_data =
            server.local_max_data + (credits - server.receive_window_shrink_debt);
        let _should_transmit = server.add_read_credits(credits);
        assert_eq!(server.receive_window_shrink_debt, 0);
        assert_eq!(server.local_max_data, expected_local_max_data);
        assert!(server.local_max_data > prev_local_max_data);

        // credit again, all should be added to local_max_data
        let credits = 1024 * 512;
        let expected_local_max_data = server.local_max_data + credits;
        let should_transmit = server.add_read_credits(credits);
        assert_eq!(server.receive_window_shrink_debt, 0);
        assert_eq!(server.local_max_data, expected_local_max_data);
        assert!(should_transmit.should_transmit());
    }

    #[test]
    fn shrinking_receive_window_keeps_room_for_granted_credit() {
        let mut receiver = make(Side::Server);
        receiver.set_receive_window((64 * 1024u32).into());
        let data = Bytes::from(vec![7; 16 * 1024]);
        for offset in (0..1024 * 1024).step_by(data.len()) {
            let _ = receiver
                .received(
                    frame::Stream {
                        id: StreamId::new(Side::Client, Dir::Uni, 0),
                        offset,
                        fin: false,
                        data: data.clone(),
                    },
                    data.len(),
                )
                .unwrap();
        }
    }

    fn uni_sender(send_window: u64) -> (StreamsState, StreamId) {
        let mut sender = make(Side::Server);
        sender.set_send_window(send_window);
        sender.set_params(&TransportParameters {
            initial_max_data: VarInt::MAX,
            initial_max_stream_data_uni: VarInt::MAX,
            initial_max_streams_uni: 1u32.into(),
            ..TransportParameters::default()
        });
        let id = Streams {
            state: &mut sender,
            conn_state: &ConnState::established(),
        }
        .open(Dir::Uni)
        .unwrap();
        (sender, id)
    }

    #[test]
    fn ack_gap_cannot_reopen_retained_send_storage() {
        let (mut sender, id) = uni_sender(64 * 1024);
        let conn_state = ConnState::established();
        let data = vec![7; 64 * 1024];
        let mut stream = SendStream {
            id,
            state: &mut sender,
            conn_state: &conn_state,
        };
        while stream.write(&data).is_ok() {}
        while !stream.state.write_frames_for_test(1200).is_empty() {}
        let end = stream.state.send[&id].as_ref().unwrap().pending.offset();
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id,
                offsets: end / 2..end,
                fin: false,
            })
            .unwrap();
        assert_eq!(stream.state.unacked_data, end / 2);
        for offsets in [0..10, 20..30, 40..50] {
            stream
                .state
                .retransmit(frame::StreamMeta {
                    id,
                    offsets,
                    fin: false,
                })
                .unwrap();
        }
        let retransmitted = stream.state.write_frames_for_test(100_000);
        assert_eq!(
            retransmitted
                .iter()
                .map(|frame| frame.offsets.clone())
                .collect::<Vec<_>>(),
            [0..10, 20..30, 40..50]
        );
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id,
                offsets: 50..end,
                fin: false,
            })
            .unwrap();
        assert_eq!(stream.state.unacked_data, 50);
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id,
                offsets: 50..end,
                fin: false,
            })
            .unwrap();
        assert_eq!(stream.state.unacked_data, 50);
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id,
                offsets: 1..end,
                fin: false,
            })
            .unwrap();
        assert_eq!(stream.state.unacked_data, 1);
        assert_eq!(stream.write(&data), Err(WriteError::Blocked));
        stream
            .state
            .retransmit(frame::StreamMeta {
                id,
                offsets: 0..1,
                fin: false,
            })
            .unwrap();
        let frames = stream.state.write_frames_for_test(1200);
        assert!(
            frames
                .iter()
                .any(|frame| frame.id == id && frame.offsets == (0..1))
        );
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id,
                offsets: 0..1,
                fin: false,
            })
            .unwrap();
        assert!(stream.write(&data).is_ok());
    }

    #[test]
    fn unrecorded_ack_gaps_are_resent() {
        let (mut sender, id) = uni_sender(64 * 1024);
        let mut stream = SendStream {
            id,
            state: &mut sender,
            conn_state: &ConnState::established(),
        };
        while stream.write(&[7; 1024]).is_ok() {}
        let budget = sender.send_budget();
        let exhausted = budget.acquire(budget.available()).unwrap();
        let used = budget.used();
        let mut sent = Vec::new();
        loop {
            let frames = sender.write_frames_for_test(1200);
            if frames.is_empty() {
                break;
            }
            sent.extend(frames);
        }
        for frame in sent.into_iter().skip(1).step_by(2) {
            sender.received_ack_of(frame).unwrap();
        }
        assert_eq!(budget.used(), used);
        loop {
            let frames = sender.write_frames_for_test(1200);
            if frames.is_empty() {
                break;
            }
            for frame in frames {
                sender.received_ack_of(frame).unwrap();
            }
        }
        assert_eq!(sender.unacked_data, 0);
        assert_eq!(budget.used(), exhausted.bytes);
    }

    #[test]
    fn connection_credit_reaches_the_longest_waiting_stream() {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_data: VarInt::from_u32(1000),
            initial_max_stream_data_uni: VarInt::MAX,
            initial_max_streams_uni: VarInt::from_u32(100),
            ..TransportParameters::default()
        });
        let conn_state = ConnState::established();
        let open = |state: &mut StreamsState| {
            Streams {
                state,
                conn_state: &conn_state,
            }
            .open(Dir::Uni)
            .unwrap()
        };
        let (bulk, head) = (open(&mut server), open(&mut server));
        let write = |state: &mut StreamsState, id| {
            SendStream {
                id,
                state,
                conn_state: &conn_state,
            }
            .write(&[0; 4000])
        };

        // The bulk stream takes all credit and the head stream waits behind it
        assert_eq!(write(&mut server, bulk), Ok(1000));
        assert_eq!(write(&mut server, bulk), Err(WriteError::Blocked));
        assert_eq!(write(&mut server, head), Err(WriteError::Blocked));

        // Both are woken, longest waiting first, and the bulk stream takes the grant
        server.received_max_data(VarInt::from_u32(2000));
        assert_eq!(server.poll(), Some(StreamEvent::Writable { id: bulk }));
        assert_eq!(server.poll(), Some(StreamEvent::Writable { id: head }));
        assert_eq!(server.poll(), None);
        assert_eq!(write(&mut server, bulk), Ok(1000));
        assert_eq!(write(&mut server, bulk), Err(WriteError::Blocked));
        assert_eq!(write(&mut server, head), Err(WriteError::Blocked));

        // The head stream kept its place, so the next grant wakes it first
        server.received_max_data(VarInt::from_u32(3000));
        assert_eq!(server.poll(), Some(StreamEvent::Writable { id: head }));
        assert_eq!(server.poll(), Some(StreamEvent::Writable { id: bulk }));
        assert_eq!(write(&mut server, head), Ok(1000));
    }

    #[test]
    fn expand_send_window() {
        let mut server = make(Side::Server);

        let initial_send_window = server.send_window;
        let larger_send_window = initial_send_window * 2;

        // Set `initial_max_data` larger than `send_window` so we're limited by local flow control
        server.set_params(&TransportParameters {
            initial_max_data: VarInt::MAX,
            initial_max_stream_data_uni: VarInt::MAX,
            initial_max_streams_uni: VarInt::from_u32(100),
            ..TransportParameters::default()
        });

        assert_eq!(server.write_limit(), initial_send_window);
        assert_eq!(server.poll(), None);

        let conn_state = ConnState::established();

        let stream_id = Streams {
            state: &mut server,
            conn_state: &conn_state,
        }
        .open(Dir::Uni)
        .expect("should be able to open a stream");

        let mut stream = SendStream {
            id: stream_id,
            state: &mut server,
            conn_state: &conn_state,
        };

        // Check that the stream accepts `initial_send_window` bytes
        let initial_send_len = initial_send_window as usize;
        let data = vec![0xFFu8; initial_send_len];

        let accepted = stream.write(&data).unwrap();
        assert!(accepted > 0 && accepted <= initial_send_len);

        // Try to write the same data again, observe that it's blocked
        assert_eq!(stream.write(&data), Err(WriteError::Blocked));

        // Check that we get a `Writable` event after increasing the send window
        stream.state.set_send_window(larger_send_window);
        assert_eq!(
            stream.state.poll(),
            Some(StreamEvent::Writable { id: stream_id })
        );

        // Check that the stream accepts the exact same amount of data again
        let additional = stream.write(&data).unwrap();
        assert!(additional > 0 && additional <= initial_send_len);
        assert_eq!(stream.write(&data), Err(WriteError::Blocked));

        assert_eq!(stream.state.poll(), None);

        // Ack the data
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id: stream_id,
                offsets: 0..(accepted + additional) as u64,
                fin: false,
            })
            .unwrap();

        assert_eq!(
            stream.state.poll(),
            Some(StreamEvent::Writable { id: stream_id })
        );

        // Check that our full send window is available again
        assert!(stream.write(&data).unwrap() > 0);
        assert!(stream.write(&data).unwrap() > 0);
        assert_eq!(stream.write(&data), Err(WriteError::Blocked));
    }

    #[test]
    fn shrink_send_window() {
        let mut server = make(Side::Server);

        let initial_send_window = server.send_window;
        let smaller_send_window = server.send_window / 2;

        // Set `initial_max_data` larger than `send_window` so we're limited by local flow control
        server.set_params(&TransportParameters {
            initial_max_data: VarInt::MAX,
            initial_max_stream_data_uni: VarInt::MAX,
            initial_max_streams_uni: VarInt::from_u32(100),
            ..TransportParameters::default()
        });

        assert_eq!(server.write_limit(), initial_send_window);
        assert_eq!(server.poll(), None);

        let conn_state = ConnState::established();

        let stream_id = Streams {
            state: &mut server,
            conn_state: &conn_state,
        }
        .open(Dir::Uni)
        .expect("should be able to open a stream");

        let mut stream = SendStream {
            id: stream_id,
            state: &mut server,
            conn_state: &conn_state,
        };

        let initial_send_len = initial_send_window as usize;

        let data = vec![0xFFu8; initial_send_len];

        // Assert that the full send window is accepted
        let accepted = stream.write(&data).unwrap();
        assert!(accepted > 0 && accepted <= initial_send_len);
        assert_eq!(stream.write(&data), Err(WriteError::Blocked));

        assert_eq!(
            stream.state.write_limit(),
            initial_send_window - accepted as u64
        );
        assert_eq!(stream.state.poll(), None);

        // Shrink our send window, assert that it's still not writable
        stream.state.set_send_window(smaller_send_window);
        assert_eq!(stream.state.write_limit(), 0);
        assert_eq!(stream.state.poll(), None);

        // Assert that data is still not accepted
        assert_eq!(stream.write(&data), Err(WriteError::Blocked));

        // Ack some data, assert that writes are still not accepted due to outstanding sends
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id: stream_id,
                offsets: 0..smaller_send_window / 2,
                fin: false,
            })
            .unwrap();

        assert_eq!(stream.write(&data), Err(WriteError::Blocked));

        // Ack the rest of the data
        stream
            .state
            .received_ack_of(frame::StreamMeta {
                id: stream_id,
                offsets: smaller_send_window / 2..accepted as u64,
                fin: false,
            })
            .unwrap();

        // This should generate a `Writable` event
        assert_eq!(
            stream.state.poll(),
            Some(StreamEvent::Writable { id: stream_id })
        );
        assert_eq!(stream.state.write_limit(), smaller_send_window);

        // Assert that only `smaller_send_window` bytes are accepted
        let accepted = stream.write(&data).unwrap();
        assert!(accepted > 0 && accepted <= smaller_send_window as usize);
        assert!(stream.state.transmit.used() <= smaller_send_window as usize);
        assert_eq!(stream.write(&data), Err(WriteError::Blocked));
    }

    /// Reads a reliably-reset stream to completion, returning the delivered byte count and the
    /// surfaced reset error code.
    fn drain_reliable_reset(client: &mut StreamsState, id: StreamId) -> (usize, VarInt) {
        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: client,
            pending: &mut pending,
        };
        let mut chunks = recv.read(true).unwrap();
        let mut delivered = 0;
        let code = loop {
            match chunks.next(4096) {
                Ok(Some(chunk)) => delivered += chunk.bytes.len(),
                Ok(None) => panic!("a reliable reset must surface a reset, not a clean finish"),
                Err(ReadError::Reset(code)) => break code,
                Err(ReadError::Blocked) => panic!("unexpected block while draining"),
            }
        };
        let _ = chunks.finalize();
        (delivered, code)
    }

    #[test]
    fn reliable_reset_delivers_prefix_then_reset() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;

        // Receive 100 bytes, none read yet.
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 100]),
                },
                100,
            )
            .unwrap();
        assert_eq!(client.data_recvd, 100);
        assert_eq!(client.local_max_data - initial_max, 0);

        // Reliable reset: final size 100, deliver up to 40, error code 7.
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 7u32.into(),
                final_offset: 100u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();
        // The never-delivered tail [40, 100) releases its connection credit immediately.
        assert_eq!(client.data_recvd, 100);
        assert_eq!(client.local_max_data - initial_max, 60);

        // The application reads exactly the reliable prefix, then observes the reset.
        let (delivered, code) = drain_reliable_reset(&mut client, id);
        assert_eq!(delivered, 40);
        assert_eq!(code, VarInt::from_u32(7));

        // Reading the delivered prefix releases the remaining credit: in total, the full final
        // size of connection flow control credit is returned.
        assert_eq!(client.local_max_data - initial_max, 100);
    }

    #[test]
    fn reliable_reset_waits_for_retransmit_of_reliable_data() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);

        // Receive [10, 100) first, leaving a gap at [0, 10).
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 10,
                    fin: false,
                    data: Bytes::from_static(&[0; 90]),
                },
                90,
            )
            .unwrap();
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 5u32.into(),
                final_offset: 100u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();

        // Reading blocks: the reliable prefix has a hole that must be retransmitted.
        let mut pending = Retransmits::default();
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(true).unwrap();
            assert_eq!(chunks.next(4096), Err(ReadError::Blocked));
            let _ = chunks.finalize();
        }

        // The sender retransmits the missing reliable data; the stream must still accept it.
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 10]),
                },
                10,
            )
            .unwrap();

        let (delivered, code) = drain_reliable_reset(&mut client, id);
        assert_eq!(delivered, 40);
        assert_eq!(code, VarInt::from_u32(5));
    }

    #[test]
    fn reliable_reset_on_stopped_stream_is_a_plain_reset() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;

        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 50]),
                },
                50,
            )
            .unwrap();

        // Stop the stream: it discards data, so partial delivery is moot.
        let mut pending = Retransmits::default();
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            recv.stop(0u32.into()).unwrap();
        }
        assert_eq!(client.local_max_data - initial_max, 50);

        // A reliable reset on a stopped stream is handled exactly like an ordinary RESET_STREAM:
        // the final size is accounted for connection flow control and the stream is freed
        // immediately, with no partial delivery.
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 1u32.into(),
                final_offset: 80u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();
        assert_eq!(
            client.data_recvd, 80,
            "final size accounted for flow control"
        );
        assert_eq!(client.local_max_data - initial_max, 80);
        assert!(
            !client.recv.contains_key(&id),
            "stopped stream is freed on reset"
        );
    }

    #[test]
    fn plain_reset_on_stopped_stream_releases_only_unseen_tail() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 50]),
                },
                50,
            )
            .unwrap();
        let mut pending = Retransmits::default();
        RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        }
        .stop(0u32.into())
        .unwrap();
        assert_eq!(client.local_max_data - initial_max, 50);
        let _ = client
            .received_reset(frame::ResetStream {
                id,
                error_code: 7u32.into(),
                final_offset: 80u32.into(),
            })
            .unwrap();
        assert_eq!(client.local_max_data - initial_max, 80);
        assert_eq!(client.data_recvd, 80);
    }

    #[test]
    fn reset_stream_after_reliable_reset_does_not_over_issue_credit() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;

        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 100]),
                },
                100,
            )
            .unwrap();

        // Reliable reset (final 100, reliable 40) releases the [40, 100) tail credit immediately.
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 7u32.into(),
                final_offset: 100u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();
        assert_eq!(client.local_max_data - initial_max, 60);

        // A plain RESET_STREAM follows (the peer reduces the reliable size to 0). It must release
        // only the still-deliverable [0, 40) credit, not re-issue the tail already released above;
        // total credit over the stream lifetime must equal the final size, never exceed it.
        let _ = client
            .received_reset(frame::ResetStream {
                id,
                error_code: 7u32.into(),
                final_offset: 100u32.into(),
            })
            .unwrap();
        assert_eq!(
            client.local_max_data - initial_max,
            100,
            "total credit must not exceed the final size"
        );
    }

    #[test]
    fn reliable_reset_ordered_stop_after_read_beyond_reliable_size() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 100]),
                },
                100,
            )
            .unwrap();
        let mut pending = Retransmits::default();
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(true).unwrap();
            assert_eq!(chunks.next(80).unwrap().unwrap().bytes.len(), 80);
            let _ = chunks.finalize();
        }
        assert_eq!(client.local_max_data - initial_max, 80);
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 7u32.into(),
                final_offset: 100u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();
        assert_eq!(client.local_max_data - initial_max, 100);
        assert_eq!(
            client
                .recv
                .get(&id)
                .unwrap()
                .as_ref()
                .unwrap()
                .as_open_recv()
                .unwrap()
                .reliable_reset_deliver_cap(),
            Some(80)
        );
        RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        }
        .stop(0u32.into())
        .unwrap();
        assert_eq!(
            client.local_max_data - initial_max,
            100,
            "already-read prefix must not grant extra credit on stop"
        );
    }

    #[test]
    fn reliable_reset_ordered_stop_does_not_over_issue_credit() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 100]),
                },
                100,
            )
            .unwrap();
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 7u32.into(),
                final_offset: 100u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();
        assert_eq!(client.local_max_data - initial_max, 60);
        let mut pending = Retransmits::default();
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(true).unwrap();
            assert_eq!(chunks.next(10).unwrap().unwrap().bytes.len(), 10);
            let _ = chunks.finalize();
        }
        assert_eq!(client.local_max_data - initial_max, 70);
        RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        }
        .stop(0u32.into())
        .unwrap();
        assert_eq!(
            client.local_max_data - initial_max,
            100,
            "stop must release only the remaining reliable prefix"
        );
    }

    #[test]
    fn reliable_reset_unordered_read_delivers_prefix() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);

        // Receive [60, 100) (beyond the reliable size) while [0, 40) is still missing.
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 60,
                    fin: false,
                    data: Bytes::from_static(&[0; 40]),
                },
                40,
            )
            .unwrap();
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 9u32.into(),
                final_offset: 100u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();

        // An unordered read must not hand out the buffered post-reliable-size data, nor surface the
        // reset early: it blocks waiting for the reliable prefix.
        let mut pending = Retransmits::default();
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(false).unwrap();
            assert_eq!(chunks.next(4096), Err(ReadError::Blocked));
            let _ = chunks.finalize();
        }

        // The reliable prefix arrives; an unordered read now delivers exactly [0, 40), then the
        // reset. The buffered [60, 100) is never delivered.
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 40]),
                },
                40,
            )
            .unwrap();

        let mut pending = Retransmits::default();
        let mut recv = RecvStream {
            id,
            state: &mut client,
            pending: &mut pending,
        };
        let mut chunks = recv.read(false).unwrap();
        let mut delivered = 0;
        let code = loop {
            match chunks.next(4096) {
                Ok(Some(chunk)) => delivered += chunk.bytes.len(),
                Ok(None) => panic!("a reliable reset must surface a reset"),
                Err(ReadError::Reset(code)) => break code,
                Err(ReadError::Blocked) => panic!("unexpected block after reliable prefix arrived"),
            }
        };
        let _ = chunks.finalize();
        assert_eq!(
            delivered, 40,
            "delivers the reliable prefix, not the buffered tail"
        );
        assert_eq!(code, VarInt::from_u32(9));
    }

    #[test]
    fn reliable_reset_after_unordered_tail_read_waits_for_prefix_without_extra_credit() {
        let mut client = make(Side::Client);
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        let initial_max = client.local_max_data;
        let mut pending = Retransmits::default();
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 60,
                    fin: false,
                    data: Bytes::from_static(&[0; 20]),
                },
                20,
            )
            .unwrap();
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(false).unwrap();
            assert_eq!(chunks.next(100).unwrap().unwrap().offset, 60);
            let _ = chunks.finalize();
        }
        assert_eq!(client.local_max_data - initial_max, 20);
        let _ = client
            .received_reset_at(frame::ResetStreamAt {
                id,
                error_code: 9u32.into(),
                final_offset: 100u32.into(),
                reliable_size: 40u32.into(),
            })
            .unwrap();
        // The consumed tail [60, 80) has already returned credit. The reset
        // returns only the other 40 bytes beyond the reliable prefix.
        assert_eq!(client.local_max_data - initial_max, 60);
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(false).unwrap();
            assert_eq!(chunks.next(100), Err(ReadError::Blocked));
            let _ = chunks.finalize();
        }
        let _ = client
            .received(
                frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; 40]),
                },
                40,
            )
            .unwrap();
        {
            let mut recv = RecvStream {
                id,
                state: &mut client,
                pending: &mut pending,
            };
            let mut chunks = recv.read(false).unwrap();
            assert_eq!(chunks.next(100).unwrap().unwrap().offset, 0);
            assert_eq!(chunks.next(100), Err(ReadError::Reset(9u32.into())));
            let _ = chunks.finalize();
        }
        assert_eq!(client.local_max_data - initial_max, 100);
    }

    /// Opens a server-initiated uni send stream with the peer advertising `reset_stream_at`.
    fn send_stream_setup(peer_supports_reliable_reset: bool) -> (StreamsState, StreamId) {
        let mut server = make(Side::Server);
        server.set_params(&TransportParameters {
            initial_max_streams_uni: 1u32.into(),
            initial_max_data: 1024u32.into(),
            initial_max_stream_data_uni: 1024u32.into(),
            reset_stream_at: peer_supports_reliable_reset,
            ..TransportParameters::default()
        });
        let id = {
            let state = ConnState::established();
            let mut streams = Streams {
                state: &mut server,
                conn_state: &state,
            };
            streams.open(Dir::Uni).unwrap()
        };
        (server, id)
    }

    #[test]
    fn reliable_reset_send_emits_prefix_without_fin_and_queues_frame() {
        let (mut server, id) = send_stream_setup(true);
        let state = ConnState::established();
        {
            let mut stream = SendStream {
                id,
                state: &mut server,
                conn_state: &state,
            };
            stream.write(b"0123456789").unwrap(); // 10 bytes
            stream.reset_at(4u32.into(), 7u32.into()).unwrap();
        }

        // The stream is queued for a RESET_STREAM_AT frame carrying the reliable size, and still
        // has reliable data to send.
        assert!(server.send_control.contains(&id));
        assert!(server.can_send_any_stream_data());

        // Only the reliable prefix [0, 4) is sent, and never with a FIN (the frame ends the stream).
        let metas = server.write_frames_for_test(1200);
        let sent: u64 = metas.iter().map(|m| m.offsets.end - m.offsets.start).sum();
        assert_eq!(sent, 4, "only the reliable prefix is transmitted");
        assert!(
            metas.iter().all(|m| !m.fin),
            "RESET_STREAM_AT replaces the FIN bit"
        );
    }

    #[test]
    fn reset_at_requires_peer_support() {
        let (mut server, id) = send_stream_setup(false);
        let state = ConnState::established();
        let mut stream = SendStream {
            id,
            state: &mut server,
            conn_state: &state,
        };
        stream.write(b"hello").unwrap();
        assert_eq!(
            stream.reset_at(2u32.into(), 0u32.into()),
            Err(ResetStreamAtError::Unsupported),
        );
    }

    #[test]
    fn reduced_reliable_reset_ignores_stale_frame_ack() {
        let (mut server, id) = send_stream_setup(true);
        let state = ConnState::established();
        {
            let mut stream = SendStream {
                id,
                state: &mut server,
                conn_state: &state,
            };
            stream.write(b"0123456789").unwrap();
            stream.reset_at(8u32.into(), 7u32.into()).unwrap(); // reliable size 8
            stream.reset_at(4u32.into(), 7u32.into()).unwrap(); // reduced to 4
        }

        // All data up to the (reduced) reliable size is acknowledged.
        server
            .received_ack_of(frame::StreamMeta {
                id,
                offsets: 0..4,
                fin: false,
            })
            .unwrap();
        assert!(server.send.contains_key(&id), "frame not yet acknowledged");

        // An acknowledgement of the superseded frame (reliable size 8) must not complete the reset:
        // the smallest reliable size must keep being retransmitted until it is itself acknowledged.
        server.reset_at_acked(id, VarInt::from_u32(8));
        assert!(
            server.send.contains_key(&id),
            "stale frame ack must not free the stream"
        );

        // Acknowledging the current frame completes the reliable reset.
        server.reset_at_acked(id, VarInt::from_u32(4));
        assert!(
            !server.send.contains_key(&id),
            "current frame ack completes the reliable reset"
        );
    }

    #[test]
    fn requeued_reliable_reset_owes_no_frame_once_acknowledged() {
        let (mut server, id) = send_stream_setup(true);
        let state = ConnState::established();
        let mut stream = SendStream {
            id,
            state: &mut server,
            conn_state: &state,
        };
        stream.write(b"0123456789").unwrap();
        stream.reset_at(4u32.into(), 7u32.into()).unwrap();
        server.queue_send_control(id);
        server.reset_at_acked(id, VarInt::from_u32(4));
        assert!(server.send.contains_key(&id));
        assert!(!server.can_send_control());
    }
}
