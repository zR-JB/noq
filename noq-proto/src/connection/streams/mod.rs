use alloc::vec::Vec;
use alloc::{
    collections::{BinaryHeap, btree_map},
    sync::Arc,
};
use core::cmp::Ordering;
use core::mem;
use core::ops::{Deref, DerefMut};
use std::io;

use bytes::Bytes;
use thiserror::Error;
use tracing::trace;

use super::buffer_budget::{Allocation, AllocationError, BufferBudget};
use super::spaces::{Retransmits, reserve_control_vec};
use crate::{
    Dir, IntMap, PathId, StreamId, StreamIdKey, VarInt,
    connection::{
        paths::PathIdKey,
        streams::state::{StreamRecv, get_or_insert_recv, get_or_insert_send},
    },
    hash_map,
};

mod recv;
pub use recv::{Chunks, ReadError, ReadableError};
use recv::{Recv, ResetAtOutcome};

mod send;
pub(crate) use send::{ByteSlice, BytesArray, Written};
use send::{BytesSource, LeasedArray, Send, SendState};
pub use send::{FinishError, WriteError};

mod state;
#[allow(unreachable_pub)] // fuzzing only
pub use state::StreamsState;

/// Access to streams
pub struct Streams<'a> {
    pub(super) state: &'a mut StreamsState,
    pub(super) conn_state: &'a super::State,
}

#[allow(clippy::needless_lifetimes)] // Needed for cfg(fuzzing)
impl<'a> Streams<'a> {
    #[cfg(fuzzing)]
    pub fn new(state: &'a mut StreamsState, conn_state: &'a super::State) -> Self {
        Self { state, conn_state }
    }

    /// Open a single stream if possible
    ///
    /// Returns `None` if the streams in the given direction are currently exhausted.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        if self.conn_state.is_closed() {
            return None;
        }

        if self.state.next[dir as usize] >= self.state.max[dir as usize] {
            self.state.streams_blocked[dir as usize] = true;
            return None;
        }

        let id = StreamId::new(self.state.side, dir, self.state.next[dir as usize]);
        self.state.insert_local(id).ok()?;
        self.state.next[dir as usize] += 1;
        self.state.send_streams += 1;
        Some(id)
    }

    /// Accept a remotely initiated stream of a certain directionality, if possible
    ///
    /// Returns `None` if there are no new incoming streams for this connection.
    /// Has no impact on the data flow-control or stream concurrency limits.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        if self.state.next_remote[dir as usize] == self.state.next_reported_remote[dir as usize] {
            return None;
        }

        let x = self.state.next_reported_remote[dir as usize];
        self.state.next_reported_remote[dir as usize] = x + 1;
        if dir == Dir::Bi {
            self.state.send_streams += 1;
        }

        Some(StreamId::new(!self.state.side, dir, x))
    }

    #[cfg(fuzzing)]
    pub fn state(&mut self) -> &mut StreamsState {
        self.state
    }

    /// The number of streams that may have unacknowledged data.
    pub fn send_streams(&self) -> usize {
        self.state.send_streams
    }

    /// The number of remotely initiated open streams of a certain directionality.
    ///
    /// Includes remotely initiated streams, which have not been accepted via
    /// [`accept`](Self::accept). These streams count against the respective concurrency limit
    /// reported by
    /// [`Connection::max_concurrent_streams`](super::Connection::max_concurrent_streams).
    pub fn remote_open_streams(&self, dir: Dir) -> u64 {
        // total opened - total closed = total opened - (total permitted - total permitted unclosed)
        self.state.next_remote[dir as usize]
            - (self.state.max_remote[dir as usize]
                - self.state.allocated_remote_count[dir as usize])
    }
}

/// Access to streams
pub struct RecvStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) pending: &'a mut Retransmits,
}

impl RecvStream<'_> {
    /// Whether this stream is still in ordered read mode.
    ///
    /// A stream switches permanently to unordered mode when [`Self::read`] is called with
    /// `ordered` set to `false`.
    pub fn is_ordered(&self) -> Result<bool, ClosedStream> {
        let Some(stream) = self.state.recv.get(&self.id) else {
            return Err(ClosedStream { _private: () });
        };
        let Some(stream) = stream.as_ref().and_then(StreamRecv::as_open_recv) else {
            return Ok(true);
        };
        if stream.stopped {
            return Err(ClosedStream { _private: () });
        }
        Ok(stream.assembler.is_ordered())
    }

    /// Read from the given recv stream
    ///
    /// `max_length` limits the maximum size of the returned `Bytes` value; passing `usize::MAX`
    /// will yield the best performance. `ordered` will make sure the returned chunk's offset will
    /// have an offset exactly equal to the previously returned offset plus the previously returned
    /// bytes' length.
    ///
    /// Yields `Ok(None)` if the stream was finished. Otherwise, yields a segment of data and its
    /// offset in the stream. If `ordered` is `false`, segments may be received in any order, and
    /// the `Chunk`'s `offset` field can be used to determine ordering in the caller.
    ///
    /// While most applications will prefer to consume stream data in order, unordered reads can
    /// improve performance when packet loss occurs and data cannot be retransmitted before the flow
    /// control window is filled. On any given stream, you can switch from ordered to unordered
    /// reads, but ordered reads on streams that have seen previous unordered reads will return
    /// `ReadError::IllegalOrderedRead`.
    pub fn read(&mut self, ordered: bool) -> Result<Chunks<'_>, ReadableError> {
        Chunks::new(self.id, ordered, self.state, self.pending)
    }

    /// Stop accepting data on the given receive stream
    ///
    /// Discards unread data and notifies the peer to stop transmitting. Once stopped, further
    /// attempts to operate on a stream will yield `ClosedStream` errors.
    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let mut entry = match self.state.recv.entry(self.id) {
            btree_map::Entry::Occupied(s) => s,
            btree_map::Entry::Vacant(_) => return Err(ClosedStream { _private: () }),
        };
        let stream = get_or_insert_recv(
            self.state.stream_receive_window,
            self.state.reassembly.clone(),
        )(entry.get_mut());

        let (read_credits, stop_sending) = stream.stop()?;
        if stop_sending.should_transmit() {
            stream.stop_sending = Some(error_code);
        }

        // Stopped streams stay until finished or reset, so connection-level flow control accounts
        // for discarded data, and until STOP_SENDING is acknowledged, so its retransmission is
        // bounded by the stream limit.
        if stream.stop_complete() {
            let recv = entry.remove().expect("must have recv when stopping");
            self.state.stream_recv_freed(self.id, recv);
        } else {
            self.state.queue_recv_control(self.id);
        }

        if self.state.add_read_credits(read_credits).should_transmit() {
            self.pending.max_data = true;
        }

        Ok(())
    }

    /// Returns the number of bytes read from this stream.
    ///
    /// This is the offset of the next byte to be read, i.e. the length of the contiguous
    /// prefix of the stream consumed by the application.
    pub fn bytes_read(&self) -> Result<u64, ClosedStream> {
        let recv = self
            .state
            .recv
            .get(&self.id)
            .and_then(|s| s.as_ref())
            .and_then(|s| s.as_open_recv())
            .ok_or(ClosedStream { _private: () })?;
        Ok(recv.assembler.bytes_read())
    }

    /// Check whether this stream has been reset by the peer, returning the reset error code if so
    ///
    /// After returning `Ok(Some(_))` once, stream state will be discarded and all future calls will
    /// return `Err(ClosedStream)`.
    pub fn received_reset(&mut self) -> Result<Option<VarInt>, ClosedStream> {
        let btree_map::Entry::Occupied(entry) = self.state.recv.entry(self.id) else {
            return Err(ClosedStream { _private: () });
        };
        let Some(s) = entry.get().as_ref().and_then(|s| s.as_open_recv()) else {
            return Ok(None);
        };
        if s.stopped {
            return Err(ClosedStream { _private: () });
        }
        let Some(code) = s.reset_code() else {
            return Ok(None);
        };

        // Clean up state after application observes the reset, since there's no reason for the
        // application to attempt to read or stop the stream once it knows it's reset
        let (_, recv) = entry.remove_entry();
        self.state
            .stream_recv_freed(self.id, recv.expect("must have recv on reset"));
        self.state.queue_max_stream_id(self.pending);

        Ok(Some(code))
    }
}

/// Access to streams
pub struct SendStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) conn_state: &'a super::State,
}

#[allow(clippy::needless_lifetimes)] // Needed for cfg(fuzzing)
impl<'a> SendStream<'a> {
    #[cfg(fuzzing)]
    pub fn new(id: StreamId, state: &'a mut StreamsState, conn_state: &'a super::State) -> Self {
        Self {
            id,
            state,
            conn_state,
        }
    }

    /// Send data on the given stream
    ///
    /// Returns the number of bytes successfully written.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        Ok(self.write_source(&mut ByteSlice::from_slice(data))?.bytes)
    }

    /// Send data on the given stream
    ///
    /// Returns the number of bytes written and advances the provided `Bytes`
    /// slice, removing all completely written chunks.
    ///
    /// Note that this method might also write a partial chunk. In this case
    /// the chunk will be advanced and contain only non-written data after the call.
    pub fn write_chunks(&mut self, data: &mut &mut [Bytes]) -> Result<usize, WriteError> {
        let written = self.write_source(&mut BytesArray::from_chunks(data))?;
        *data = &mut core::mem::take(data)[written.chunks..];
        Ok(written.bytes)
    }

    /// Send data on the given stream without copying it
    ///
    /// Like [`Self::write_chunks`], but the send buffer keeps each chunk until it is acknowledged
    /// and charges its length, so the caller must already account for the chunk's backing.
    pub fn write_leased_chunks(&mut self, data: &mut &mut [Bytes]) -> Result<usize, WriteError> {
        let written = self.write_source(&mut LeasedArray(BytesArray::from_chunks(data)))?;
        *data = &mut std::mem::take(data)[written.chunks..];
        Ok(written.bytes)
    }

    fn write_source<'b, B: BytesSource<'b>>(
        &mut self,
        source: &'b mut B,
    ) -> Result<Written, WriteError> {
        if self.conn_state.is_closed() {
            trace!(%self.id, "write blocked; connection draining");
            return Err(WriteError::Blocked);
        }

        let limit = self.state.write_limit();

        let max_send_data = self.state.max_send_data(self.id);
        let default_incremental = self.state.default_incremental;

        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(
                max_send_data,
                default_incremental,
                self.state.transmit.clone(),
            ))
            .ok_or(WriteError::ClosedStream)?;
        stream.woken = false;

        if limit == 0 {
            trace!(
                stream = %self.id, max_data = self.state.max_data, data_sent = self.state.data_sent,
                "write blocked by connection-level flow control or send window"
            );
            if !stream.connection_blocked {
                stream.connection_blocked = true;
                if reserve_control_vec(
                    &mut self.state.connection_blocked,
                    Some(&mut self.state.blocked_allocation),
                    1,
                )
                .is_ok()
                {
                    self.state.connection_blocked.push(self.id);
                } else {
                    self.state.allocation_failed = true;
                }
            }
            return Err(WriteError::Blocked);
        }

        let was_pending = stream.is_pending();
        let written = match stream.write(source, limit) {
            Err(WriteError::Blocked) => {
                if !stream.connection_blocked {
                    stream.connection_blocked = true;
                    if reserve_control_vec(
                        &mut self.state.connection_blocked,
                        Some(&mut self.state.blocked_allocation),
                        1,
                    )
                    .is_ok()
                    {
                        self.state.connection_blocked.push(self.id);
                    } else {
                        self.state.allocation_failed = true;
                    }
                }
                return Err(WriteError::Blocked);
            }
            result => result?,
        };
        self.state.data_sent += written.bytes as u64;
        self.state.unacked_data += written.bytes as u64;
        trace!(stream = %self.id, "wrote {} bytes", written.bytes);
        // A stream that took credit waits behind the others the next time it is blocked
        if stream.connection_blocked && written.bytes > 0 {
            stream.connection_blocked = false;
            let blocked = &mut self.state.connection_blocked;
            if let Some(index) = blocked.iter().position(|&id| id == self.id) {
                blocked.remove(index);
            }
        }
        if !was_pending {
            self.state.pending.push_pending(
                self.id,
                stream.priority,
                stream.incremental,
                stream.affinity,
            );
        }
        Ok(written)
    }

    /// Check if this stream was stopped, get the reason if it was
    pub fn stopped(&self) -> Result<Option<VarInt>, ClosedStream> {
        match self.state.send.get(&self.id).as_ref() {
            Some(Some(s)) => Ok(s.stop_reason),
            Some(None) => Ok(None),
            None => Err(ClosedStream { _private: () }),
        }
    }

    /// Finish a send stream, signalling that no more data will be sent.
    ///
    /// If this fails, no [`StreamEvent::Finished`] will be generated.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    pub fn finish(&mut self) -> Result<(), FinishError> {
        let max_send_data = self.state.max_send_data(self.id);
        let default_incremental = self.state.default_incremental;
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(
                max_send_data,
                default_incremental,
                self.state.transmit.clone(),
            ))
            .ok_or(FinishError::ClosedStream)?;

        let was_pending = stream.is_pending();
        stream.finish()?;
        if !was_pending {
            self.state.pending.push_pending(
                self.id,
                stream.priority,
                stream.incremental,
                stream.affinity,
            );
        }

        Ok(())
    }

    /// Abandon transmitting data on a stream
    ///
    /// # Panics
    /// - when applied to a receive stream
    pub fn reset(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let default_incremental = self.state.default_incremental;
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(
                max_send_data,
                default_incremental,
                self.state.transmit.clone(),
            ))
            .ok_or(ClosedStream { _private: () })?;

        if stream.is_reset() || stream.reset_at.is_some() {
            // Redundant reset call, or a reliable reset (RESET_STREAM_AT) is already in progress.
            return Err(ClosedStream { _private: () });
        }

        // Restore the portion of the send window consumed by the data that we aren't about to
        // send. We leave flow control alone because the peer's responsible for issuing additional
        // credit based on the final offset communicated in the RESET_STREAM frame we send.
        self.state.unacked_data -= stream.pending.unacked();
        stream.reset(error_code);
        self.state.pending.remove(self.id);
        self.state.queue_send_control(self.id);

        // Don't reopen an already-closed stream we haven't forgotten yet
        Ok(())
    }

    /// Abandon transmitting data on a stream, reliably delivering data up to `reliable_size` first.
    ///
    /// Sends a RESET_STREAM_AT frame ([draft-ietf-quic-reliable-stream-reset]): the peer is
    /// delivered all stream data up to `reliable_size` and only then observes the reset carrying
    /// `error_code`. Unlike [`Self::reset`], data up to the reliable size is retransmitted on loss.
    ///
    /// May be called repeatedly to *reduce* the reliable size (the error code must stay the same).
    /// `reliable_size` may not exceed the number of bytes written to the stream.
    ///
    /// Returns [`ResetStreamAtError::Unsupported`] if the peer did not advertise support for the
    /// extension, in which case no frame is sent and the stream is left untouched.
    ///
    /// [draft-ietf-quic-reliable-stream-reset]: https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset
    ///
    /// # Panics
    /// - when applied to a receive stream
    pub fn reset_at(
        &mut self,
        reliable_size: VarInt,
        error_code: VarInt,
    ) -> Result<(), ResetStreamAtError> {
        // We may only send RESET_STREAM_AT frames if the peer advertised that it can receive them.
        if !self.state.peer_reset_stream_at {
            return Err(ResetStreamAtError::Unsupported);
        }

        let max_send_data = self.state.max_send_data(self.id);
        let default_incremental = self.state.default_incremental;
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(
                max_send_data,
                default_incremental,
                self.state.transmit.clone(),
            ))
            .ok_or(ResetStreamAtError::ClosedStream)?;

        // Restore the send window consumed by data beyond the reliable size, which we are about to
        // discard. Connection-level flow control is left to the peer, which reissues credit based
        // on the final size communicated in the RESET_STREAM_AT frame.
        let unacked_before = stream.pending.unacked();
        let queue_frame = stream.reset_at(reliable_size, error_code)?;
        let unacked_after = stream.pending.unacked();
        self.state.unacked_data -= unacked_before - unacked_after;

        if queue_frame {
            self.state.queue_send_control(self.id);
        }
        Ok(())
    }

    /// Set the priority of a stream
    ///
    /// # Panics
    /// - when applied to a receive stream
    pub fn set_priority(&mut self, priority: i32) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let default_incremental = self.state.default_incremental;
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(
                max_send_data,
                default_incremental,
                self.state.transmit.clone(),
            ))
            .ok_or(ClosedStream { _private: () })?;

        stream.priority = priority;
        Ok(())
    }

    /// Sets the path affinity of a stream.
    ///
    /// Applies to pending and future STREAM data, including retransmissions and FINs.
    /// Does not affect stream control frames.
    /// Unblocking requeues the stream in its priority group.
    ///
    /// # Errors
    ///
    /// Returns [`ClosedStream`] if the stream no longer exists.
    ///
    /// # Panics
    ///
    /// Panics when applied to a receive-only stream.
    pub fn set_affinity(&mut self, new_affinity: StreamAffinity) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let default_incremental = self.state.default_incremental;

        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(
                max_send_data,
                default_incremental,
                self.state.transmit.clone(),
            ))
            .ok_or(ClosedStream { _private: () })?;

        if stream.affinity == new_affinity {
            return Ok(());
        }
        if stream.affinity == StreamAffinity::Block {
            if !stream.is_reset() && stream.is_pending() {
                self.state.pending.push_pending(
                    self.id,
                    stream.priority,
                    stream.incremental,
                    new_affinity,
                );
            }
        } else {
            match new_affinity {
                StreamAffinity::Any => self.state.pending.move_pending(self.id, None),
                StreamAffinity::Sticky(path) => {
                    self.state.pending.move_pending(self.id, Some(path))
                }
                StreamAffinity::Block => self.state.pending.remove(self.id),
            }
        }
        stream.affinity = new_affinity;
        Ok(())
    }

    /// Sets the send stream's incremental flag (see [RFC 9218 §4.2]).
    ///
    /// Incremental streams with the same priority are fairly multiplexed in a round-robin manner,
    /// while non-incremental streams are scheduled without interleaving. Non-incremental streams
    /// are sent before incremental ones when the priority is tied. Among non-incremental streams,
    /// lower stream IDs are favored. The default incremental value (`true`) can be changed with
    /// [`TransportConfig::send_fairness`]. Changing the incrementality of a stream with pending
    /// data may only take effect after that data has been transmitted.
    ///
    /// # Panics
    ///
    /// This call will panic when applied to a receive stream.
    ///
    /// [RFC 9218 §4.2]: https://www.rfc-editor.org/rfc/rfc9218.html#section-4.2
    /// [`TransportConfig::send_fairness`]: crate::TransportConfig::send_fairness
    pub fn set_incremental(&mut self, incremental: bool) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(
                max_send_data,
                incremental,
                self.state.transmit.clone(),
            ))
            .ok_or(ClosedStream { _private: () })?;

        stream.incremental = incremental;
        Ok(())
    }

    /// Get the priority of a stream
    ///
    /// # Panics
    /// - when applied to a receive stream
    pub fn priority(&self) -> Result<i32, ClosedStream> {
        let stream = self
            .state
            .send
            .get(&self.id)
            .ok_or(ClosedStream { _private: () })?;

        Ok(stream.as_ref().map(|s| s.priority).unwrap_or_default())
    }

    /// Returns whether the send stream is incremental.
    ///
    /// See [`set_incremental`] for how this flag affects stream scheduling.
    ///
    /// # Panics
    ///
    /// This call will panic when applied to a receive stream.
    ///
    /// [`set_incremental`]: Self::set_incremental
    pub fn incremental(&self) -> Result<bool, ClosedStream> {
        let stream = self
            .state
            .send
            .get(&self.id)
            .ok_or(ClosedStream { _private: () })?;

        Ok(stream
            .as_ref()
            .map(|s| s.incremental)
            .unwrap_or(self.state.default_incremental))
    }
}

/// Restricts which paths may carry a stream's STREAM frames.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum StreamAffinity {
    /// Uses the connection's available/backup scheduling policy.
    #[default]
    Any,
    /// Uses only this path, overriding available/backup preference but not transport limits.
    Sticky(PathId),
    /// Prevents transmission of STREAM frames for this stream.
    Block,
}

/// Pending streams partitioned by affinity, with shared priority and fairness ordering.
struct PendingStreamsQueue {
    any: BinaryHeap<PendingStream>,
    sticky: IntMap<PathIdKey, BinaryHeap<PendingStream>>,
    /// Used as a sort of "reverse index" to find in which queue a stream is currently pending.
    affinities: IntMap<StreamIdKey, Option<PathId>>,
    allocation: Allocation,
    allocation_failed: bool,
    /// A monotonically decreasing counter, used to implement round-robin scheduling for streams of
    /// the same priority. Underflowing is not a practical concern, as it is initialized to
    /// u64::MAX and only decremented by 1 in `push_pending`
    recency: u64,
}

impl PendingStreamsQueue {
    fn new(budget: Arc<BufferBudget>) -> Self {
        Self {
            any: BinaryHeap::new(),
            sticky: IntMap::default(),
            affinities: IntMap::default(),
            allocation: Allocation { budget, bytes: 0 },
            allocation_failed: false,
            recency: u64::MAX,
        }
    }

    fn allocated_bytes(&self) -> Result<usize, AllocationError> {
        let sticky_elems: usize = self
            .sticky
            .values()
            .try_fold(0usize, |acc, heap| acc.checked_add(heap.capacity()))
            .ok_or(AllocationError)?;
        let heap_elems = self
            .any
            .capacity()
            .checked_add(sticky_elems)
            .ok_or(AllocationError)?;
        let heap_bytes = heap_elems
            .checked_mul(mem::size_of::<PendingStream>())
            .ok_or(AllocationError)?;
        let affinity_bytes = self
            .affinities
            .capacity()
            .checked_mul(mem::size_of::<(StreamIdKey, Option<PathId>)>())
            .ok_or(AllocationError)?;
        let sticky_map_bytes = self
            .sticky
            .capacity()
            .checked_mul(mem::size_of::<(PathIdKey, BinaryHeap<PendingStream>)>())
            .ok_or(AllocationError)?;
        heap_bytes
            .checked_add(affinity_bytes)
            .and_then(|b| b.checked_add(sticky_map_bytes))
            .ok_or(AllocationError)
    }

    fn reserve(&mut self, total: usize) -> Result<(), AllocationError> {
        if self.allocation_failed {
            return Err(AllocationError);
        }
        if total > self.any.capacity() {
            let capacity = total.max(self.any.capacity().saturating_mul(2)).max(4);
            let mut values = Vec::new();
            values
                .try_reserve_exact(capacity)
                .map_err(|_| AllocationError)?;
            let extra_bytes = values
                .capacity()
                .checked_mul(mem::size_of::<PendingStream>())
                .ok_or(AllocationError)?;
            let allocation = self.allocation.budget.acquire(extra_bytes)?;
            values.extend(mem::take(&mut self.any).into_vec());
            self.any = BinaryHeap::from(values);
            self.allocation.absorb(allocation);
        }
        if total > self.affinities.capacity() {
            let additional_aff = total.saturating_sub(self.affinities.len());
            self.affinities
                .try_reserve(additional_aff)
                .map_err(|_| AllocationError)?;
        }
        let bytes = self.allocated_bytes()?;
        self.allocation.resize(bytes)
    }

    /// Enqueues a stream in its affinity bucket after queued streams of the same priority.
    ///
    /// Ignores blocked streams and preserves any existing queued entry and its turn.
    fn push_pending(
        &mut self,
        id: StreamId,
        priority: i32,
        incremental: bool,
        affinity: StreamAffinity,
    ) {
        let sticky = match affinity {
            StreamAffinity::Any => None,
            StreamAffinity::Sticky(path) => Some(path),
            StreamAffinity::Block => return,
        };
        if self.allocation_failed {
            return;
        }
        if self.affinities.contains_key(&StreamIdKey(id)) {
            return;
        }
        if self.reserve(self.affinities.len() + 1).is_err() {
            self.allocation_failed = true;
            return;
        }
        self.affinities.insert(StreamIdKey(id), sticky);
        // As the recency counter is monotonically decreasing, we know that using its value to sort
        // this stream will queue it after all other queued streams of the same priority.
        // This is enough to implement round-robin scheduling for streams that are still pending
        // even after being handled, as in that case they are removed from the `BinaryHeap`,
        // handled, and then immediately reinserted.
        if incremental {
            self.recency -= 1;
        }

        let pending = PendingStream {
            priority,
            incremental,
            recency: if incremental { self.recency } else { u64::MAX },
            id,
        };
        self.queue_mut(sticky).push(pending);
        if let Ok(bytes) = self.allocated_bytes() {
            if self.allocation.resize(bytes).is_err() {
                self.allocation_failed = true;
            }
        } else {
            self.allocation_failed = true;
        }
    }

    /// Removes the highest-ranked entry eligible for this path.
    ///
    /// Includes the [`StreamAffinity::Any`] queue only when `include_affinity_any` is true.
    fn pop(&mut self, path: PathId, include_affinity_any: bool) -> Option<PendingStream> {
        let any = include_affinity_any.then(|| self.any.peek()).flatten();
        let sticky = self.sticky.get(&PathIdKey(path)).and_then(|q| q.peek());
        let pending = if any > sticky {
            self.queue_mut(None).pop()
        } else {
            sticky?; // skip looking at the sticky map, if none exists.
            self.queue_mut(Some(path)).pop()
        }?;
        self.affinities.remove(&StreamIdKey(pending.id));
        Some(pending)
    }

    /// Moves a queued stream to the destination queue, preserving priority and recency.
    ///
    /// Does nothing if the stream is not queued.
    fn move_pending(&mut self, id: StreamId, new_affinity: Option<PathId>) {
        let Some(affinity) = self.affinities.get_mut(&StreamIdKey(id)) else {
            return;
        };
        let old_affinity = core::mem::replace(affinity, new_affinity);
        let mut moved = None;
        self.queue_mut(old_affinity).retain(|pending| {
            if pending.id == id {
                moved = Some(pending.clone());
                false
            } else {
                true
            }
        });
        self.queue_mut(new_affinity).extend(moved);
    }

    fn queue_mut(&mut self, sticky: Option<PathId>) -> PendingQueueMut<'_> {
        match sticky {
            None => PendingQueueMut::Any(&mut self.any),
            Some(path) => {
                let entry = match self.sticky.entry(PathIdKey(path)) {
                    hash_map::Entry::Occupied(entry) => entry,
                    hash_map::Entry::Vacant(entry) => entry.insert_entry(BinaryHeap::new()),
                };
                PendingQueueMut::Sticky(Some(entry))
            }
        }
    }

    fn remove(&mut self, id: StreamId) {
        let Some(sticky) = self.affinities.remove(&StreamIdKey(id)) else {
            return;
        };
        // Abandoned-path queues might never be selected again.
        self.queue_mut(sticky).retain(|pending| pending.id != id);
    }

    fn clear(&mut self) {
        self.any.clear();
        self.sticky.clear();
        self.affinities.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.any.len() + self.sticky.values().map(|q| q.len()).sum::<usize>()
    }
}

/// Helper enum for a mutable reference to a specific queue in the [`PendingStreamsQueue`].
///
/// This helper ensures proper cleanup of empty sticky queues in its drop implementation.
enum PendingQueueMut<'a> {
    Any(&'a mut BinaryHeap<PendingStream>),
    // The entry is present until Drop takes ownership to remove an empty bucket.
    Sticky(Option<hash_map::OccupiedEntry<'a, PathIdKey, BinaryHeap<PendingStream>>>),
}

impl Deref for PendingQueueMut<'_> {
    type Target = BinaryHeap<PendingStream>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Any(queue) => queue,
            Self::Sticky(entry) => entry.as_ref().expect("entry is present until drop").get(),
        }
    }
}

impl DerefMut for PendingQueueMut<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Any(queue) => queue,
            Self::Sticky(entry) => entry
                .as_mut()
                .expect("entry is present until drop")
                .get_mut(),
        }
    }
}

impl Drop for PendingQueueMut<'_> {
    fn drop(&mut self) {
        if let Self::Sticky(entry) = self {
            let entry = entry.take().expect("entry is present until drop");
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }
}

/// The [`StreamId`] of a stream with pending data queued, ordered by its priority and recency
#[derive(Clone, PartialEq, Eq)]
struct PendingStream {
    /// The priority of the stream
    priority: i32,
    /// Controls whether the stream is fairly multiplexed with others at the same urgency level.
    /// See [RFC 9218 §4.2].
    ///
    /// [RFC 9218 §4.2]: https://www.rfc-editor.org/rfc/rfc9218.html#section-4.2
    incremental: bool,
    /// A tie-breaker for streams of the same priority, used to improve fairness by implementing
    /// round-robin scheduling: Larger values are prioritized, so it is initialised to
    /// `u64::MAX`, and when a stream writes data, we know that it currently has the highest
    /// recency value, so it is deprioritized by setting its recency to 1 less than the
    /// previous lowest recency value, such that all other streams of this priority will get
    /// processed once before we get back round to this one
    recency: u64,
    /// The ID of the stream. Lower non-incremental IDs are scheduled first.
    id: StreamId,
}

impl Ord for PendingStream {
    fn cmp(&self, other: &Self) -> Ordering {
        let Self {
            priority,
            incremental,
            recency,
            id,
        } = self;

        priority
            .cmp(&other.priority) // Higher urgency first
            .then_with(|| other.incremental.cmp(incremental)) // i=false first
            .then_with(|| recency.cmp(&other.recency)) // higher recency first
            .then_with(|| other.id.cmp(id)) // lower stream ID first, when non-incremental
    }
}

impl PartialOrd for PendingStream {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Application events about streams
#[derive(Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// One or more new streams has been opened and might be readable
    Opened {
        /// Directionality for which streams have been opened
        dir: Dir,
    },
    /// A currently open stream likely has data or errors waiting to be read
    Readable {
        /// Which stream is now readable
        id: StreamId,
    },
    /// A formerly write-blocked stream might be ready for a write or have been stopped
    ///
    /// Only generated for streams that are currently open.
    Writable {
        /// Which stream is now writable
        id: StreamId,
    },
    /// A finished stream has been fully acknowledged or stopped
    Finished {
        /// Which stream has been finished
        id: StreamId,
    },
    /// The peer asked us to stop sending on an outgoing stream
    Stopped {
        /// Which stream has been stopped
        id: StreamId,
        /// Error code supplied by the peer
        error_code: VarInt,
    },
    /// At least one new stream of a certain directionality may be opened
    Available {
        /// Directionality for which streams are newly available
        dir: Dir,
    },
}

/// Indicates whether a frame needs to be transmitted
///
/// This type wraps around bool and uses the `#[must_use]` attribute in order
/// to prevent accidental loss of the frame transmission requirement.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[must_use = "A frame might need to be enqueued"]
pub struct ShouldTransmit(bool);

impl ShouldTransmit {
    /// Returns whether a frame should be transmitted
    pub fn should_transmit(self) -> bool {
        self.0
    }
}

/// Error indicating that a stream has not been opened or has already been finished or reset
#[derive(Debug, Default, Error, Clone, PartialEq, Eq)]
#[error("closed stream")]
pub struct ClosedStream {
    _private: (),
}

impl From<ClosedStream> for io::Error {
    fn from(x: ClosedStream) -> Self {
        Self::new(io::ErrorKind::NotConnected, x)
    }
}

/// Errors for resetting a stream with partial delivery.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResetStreamAtError {
    /// The stream has already been stopped.
    ///
    /// The peer is no longer accepting data on this stream.
    ///
    /// Carries an application-defined error code.
    #[error("stopped by peer: code {0}")]
    Stopped(VarInt),
    /// The stream has already been finished or reset.
    #[error("closed stream")]
    ClosedStream,
    /// The requested reliable reset is invalid given the stream's state: the reliable size exceeds
    /// the bytes written, exceeds a previously committed reliable size, or the error code differs
    /// from an earlier RESET_STREAM_AT for the same stream.
    #[error("invalid reliable size")]
    InvalidReliableSize,
    /// The peer did not advertise support for receiving RESET_STREAM_AT frames, so a reliable reset
    /// cannot be performed.
    #[error("peer does not support reliable reset")]
    Unsupported,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum StreamHalf {
    Send,
    Recv,
}

/// A helper trait to unify Bytes, `Vec<u8>` and `&[u8]` as sources of bytes
pub(super) trait BytesOrSlice<'a>: AsRef<[u8]> + 'a {
    fn len(&self) -> usize {
        self.as_ref().len()
    }
    fn is_empty(&self) -> bool {
        self.as_ref().is_empty()
    }
    /// The chunk itself, if it is to be kept without a copy
    fn leased(self) -> Result<Bytes, Self>
    where
        Self: Sized,
    {
        Err(self)
    }
}

impl BytesOrSlice<'_> for Bytes {}

impl<'a> BytesOrSlice<'a> for &'a [u8] {}
