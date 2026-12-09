#![forbid(unsafe_code)]

//! HTTP/2-style per-stream lifecycle FSM (`StreamTable`) and graceful server draining (`GOAWAY`).
//!
//! Enforces:
//! - Deterministic per-stream state transitions: `Idle -> Open -> HalfClosedLocal | HalfClosedRemote -> Closed`
//! - Hard concurrent stream cap (`MAX_CONCURRENT_STREAMS = 1024`) to bound per-session RAM
//! - Idempotent `CANCEL` semantics (cancelling an already-closed or already-cancelled stream never errors or hangs)
//! - Graceful `DRAIN` (`GOAWAY`): stops accepting new streams above `last_accepted_stream_id` while
//!   allowing all in-flight streams to complete cleanly.

use std::collections::HashMap;
use zep_wire::ErrorCode;

pub const MAX_CONCURRENT_STREAMS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    Idle,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Stream was active and has now been transitioned to `Closed` (caller should terminate job).
    CancelledNow,
    /// Stream was already closed or never existed (idempotent no-op).
    AlreadyClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainInfo {
    pub last_accepted_stream_id: u32,
    pub active_streams: usize,
}

#[derive(Debug)]
pub struct StreamTable {
    max_concurrent: usize,
    streams: HashMap<u32, StreamState>,
    highest_stream_id: u32,
    draining_cutoff: Option<u32>,
}

impl Default for StreamTable {
    fn default() -> Self {
        Self::new(MAX_CONCURRENT_STREAMS)
    }
}

impl StreamTable {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            max_concurrent: max_concurrent.max(1),
            streams: HashMap::new(),
            highest_stream_id: 0,
            draining_cutoff: None,
        }
    }

    pub fn active_count(&self) -> usize {
        self.streams.len()
    }

    pub fn is_draining(&self) -> bool {
        self.draining_cutoff.is_some()
    }

    pub fn state(&self, stream_id: u32) -> StreamState {
        self.streams
            .get(&stream_id)
            .copied()
            .unwrap_or(StreamState::Idle)
    }

    /// Initiates graceful server drain (`GOAWAY`), returning `last_accepted_stream_id`.
    /// Existing streams `<= last_accepted_stream_id` continue to completion; new streams above it
    /// are rejected with `ErrorCode::InvalidState`.
    pub fn begin_drain(&mut self) -> DrainInfo {
        let cutoff = *self.draining_cutoff.get_or_insert(self.highest_stream_id);
        DrainInfo {
            last_accepted_stream_id: cutoff,
            active_streams: self.streams.len(),
        }
    }

    /// Records an inbound frame from the remote peer on `stream_id`.
    pub fn on_recv(&mut self, stream_id: u32, end_stream: bool) -> Result<StreamState, ErrorCode> {
        if stream_id == 0 {
            return Err(ErrorCode::InvalidState);
        }
        let cur = self.state(stream_id);
        match cur {
            StreamState::Idle => {
                if stream_id <= self.highest_stream_id {
                    return Err(ErrorCode::InvalidState);
                }
                if let Some(cutoff) = self.draining_cutoff {
                    if stream_id > cutoff {
                        return Err(ErrorCode::InvalidState);
                    }
                }
                if self.streams.len() >= self.max_concurrent {
                    return Err(ErrorCode::FlowControlViolation);
                }
                self.highest_stream_id = stream_id;
                let next = if end_stream {
                    StreamState::HalfClosedRemote
                } else {
                    StreamState::Open
                };
                self.streams.insert(stream_id, next);
                Ok(next)
            }
            StreamState::Open => {
                let next = if end_stream {
                    StreamState::HalfClosedRemote
                } else {
                    StreamState::Open
                };
                self.streams.insert(stream_id, next);
                Ok(next)
            }
            StreamState::HalfClosedLocal => {
                if end_stream {
                    self.streams.remove(&stream_id);
                    Ok(StreamState::Closed)
                } else {
                    Ok(StreamState::HalfClosedLocal)
                }
            }
            StreamState::HalfClosedRemote | StreamState::Closed => Err(ErrorCode::InvalidState),
        }
    }

    /// Records an outbound frame sent by the local endpoint on `stream_id`.
    pub fn on_send(&mut self, stream_id: u32, end_stream: bool) -> Result<StreamState, ErrorCode> {
        if stream_id == 0 {
            return Err(ErrorCode::InvalidState);
        }
        let cur = self.state(stream_id);
        match cur {
            StreamState::Idle => {
                if self.streams.len() >= self.max_concurrent {
                    return Err(ErrorCode::FlowControlViolation);
                }
                self.highest_stream_id = self.highest_stream_id.max(stream_id);
                let next = if end_stream {
                    StreamState::HalfClosedLocal
                } else {
                    StreamState::Open
                };
                self.streams.insert(stream_id, next);
                Ok(next)
            }
            StreamState::Open => {
                let next = if end_stream {
                    StreamState::HalfClosedLocal
                } else {
                    StreamState::Open
                };
                self.streams.insert(stream_id, next);
                Ok(next)
            }
            StreamState::HalfClosedRemote => {
                if end_stream {
                    self.streams.remove(&stream_id);
                    Ok(StreamState::Closed)
                } else {
                    Ok(StreamState::HalfClosedRemote)
                }
            }
            StreamState::HalfClosedLocal | StreamState::Closed => Err(ErrorCode::InvalidState),
        }
    }

    /// Idempotent `CANCEL` transition: closes `stream_id` if active, or returns `AlreadyClosed`.
    pub fn cancel(&mut self, stream_id: u32) -> CancelOutcome {
        if self.streams.remove(&stream_id).is_some() {
            CancelOutcome::CancelledNow
        } else {
            CancelOutcome::AlreadyClosed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_lifecycle_open_half_closed_and_closed() {
        let mut st = StreamTable::new(4);
        assert_eq!(st.on_recv(1, false), Ok(StreamState::Open));
        assert_eq!(st.on_recv(1, true), Ok(StreamState::HalfClosedRemote));
        // Further recv on HalfClosedRemote is rejected
        assert_eq!(st.on_recv(1, false), Err(ErrorCode::InvalidState));
        // Local reply with END_STREAM closes and evicts stream
        assert_eq!(st.on_send(1, true), Ok(StreamState::Closed));
        assert_eq!(st.active_count(), 0);
    }

    #[test]
    fn idempotent_cancel_and_drain_goaway() {
        let mut st = StreamTable::new(4);
        assert_eq!(st.on_recv(5, false), Ok(StreamState::Open));
        let drain = st.begin_drain();
        assert_eq!(drain.last_accepted_stream_id, 5);
        assert_eq!(drain.active_streams, 1);

        // New stream above cutoff rejected during drain
        assert_eq!(st.on_recv(6, true), Err(ErrorCode::InvalidState));
        // Existing stream 5 can still complete or cancel idempotently
        assert_eq!(st.cancel(5), CancelOutcome::CancelledNow);
        assert_eq!(st.cancel(5), CancelOutcome::AlreadyClosed);
        assert_eq!(st.active_count(), 0);
    }

    #[test]
    fn enforces_max_concurrent_streams_cap() {
        let mut st = StreamTable::new(2);
        assert!(st.on_recv(1, false).is_ok());
        assert!(st.on_recv(2, false).is_ok());
        assert_eq!(st.on_recv(3, false), Err(ErrorCode::FlowControlViolation));
    }
}
