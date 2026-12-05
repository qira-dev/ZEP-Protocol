#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use zep_wire::{ErrorCode, Lane, WindowUpdatePayload};

pub const DEFAULT_CONN_WINDOW: u32 = 8 * 1024 * 1024; // 8 MiB
pub const DEFAULT_STREAM_WINDOW: u32 = 1024 * 1024; // 1 MiB

/// Credit-based connection & per-stream flow controller (T4 DoS / OOM protection).
#[derive(Debug)]
pub struct FlowController {
    conn_max: u32,
    conn_avail: u32,
    stream_max: u32,
    streams: HashMap<u32, u32>,
}

impl FlowController {
    pub fn new(conn_window: u32, stream_window: u32) -> Self {
        Self {
            conn_max: conn_window,
            conn_avail: conn_window,
            stream_max: stream_window,
            streams: HashMap::new(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_CONN_WINDOW, DEFAULT_STREAM_WINDOW)
    }

    pub fn conn_available(&self) -> u32 {
        self.conn_avail
    }

    pub fn stream_available(&self, stream_id: u32) -> u32 {
        *self.streams.get(&stream_id).unwrap_or(&self.stream_max)
    }

    /// Maximum payload bytes that may currently be sent on `stream_id`.
    pub fn available_to_send(&self, stream_id: u32) -> u32 {
        self.conn_avail.min(self.stream_available(stream_id))
    }

    /// Consumes `bytes` of credit from both the connection window and `stream_id`'s window.
    /// Exceeding either window immediately returns `Err(ErrorCode::FlowControlViolation)`.
    pub fn consume(&mut self, stream_id: u32, bytes: u32) -> Result<(), ErrorCode> {
        if bytes > self.conn_avail {
            return Err(ErrorCode::FlowControlViolation);
        }
        let s_avail = self.streams.entry(stream_id).or_insert(self.stream_max);
        if bytes > *s_avail {
            return Err(ErrorCode::FlowControlViolation);
        }
        self.conn_avail -= bytes;
        *s_avail -= bytes;
        Ok(())
    }

    /// Applies an inbound `WINDOW_UPDATE` credit replenishment.
    /// `stream_id == 0` replenishes the connection window; `stream_id > 0` replenishes that stream.
    pub fn apply_window_update(&mut self, upd: WindowUpdatePayload) -> Result<(), ErrorCode> {
        if upd.credit_delta == 0 {
            return Err(ErrorCode::FlowControlViolation);
        }
        if upd.stream_id == 0 {
            let next = self
                .conn_avail
                .checked_add(upd.credit_delta)
                .ok_or(ErrorCode::FlowControlViolation)?;
            if next > self.conn_max {
                return Err(ErrorCode::FlowControlViolation);
            }
            self.conn_avail = next;
        } else {
            let s_avail = self.streams.entry(upd.stream_id).or_insert(self.stream_max);
            let next = s_avail
                .checked_add(upd.credit_delta)
                .ok_or(ErrorCode::FlowControlViolation)?;
            if next > self.stream_max {
                return Err(ErrorCode::FlowControlViolation);
            }
            *s_avail = next;
        }
        Ok(())
    }

    pub fn close_stream(&mut self, stream_id: u32) {
        self.streams.remove(&stream_id);
    }
}

/// Strict 4-lane priority scheduler:
/// `Control (0)` > `Interactive (1)` > `ToolCall (2)` > `BulkStream (3)`.
/// Guarantees `CANCEL`, `CLOSE`, `WINDOW_UPDATE`, and `HEARTBEAT` always preempt bulk transfers.
#[derive(Debug)]
pub struct PriorityScheduler<T> {
    lanes: [VecDeque<T>; 4],
}

impl<T> Default for PriorityScheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PriorityScheduler<T> {
    pub fn new() -> Self {
        Self {
            lanes: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
        }
    }

    pub fn enqueue(&mut self, lane: Lane, item: T) {
        self.lanes[lane as usize].push_back(item);
    }

    pub fn dequeue(&mut self) -> Option<(Lane, T)> {
        let order = [
            Lane::Control,
            Lane::Interactive,
            Lane::ToolCall,
            Lane::BulkStream,
        ];
        for lane in order {
            if let Some(item) = self.lanes[lane as usize].pop_front() {
                return Some((lane, item));
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.lanes.iter().map(VecDeque::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.lanes.iter().all(VecDeque::is_empty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_controller_blocks_overdraft_and_replenishes() {
        let mut fc = FlowController::new(2048, 1024);
        assert_eq!(fc.available_to_send(1), 1024);
        fc.consume(1, 600).unwrap();
        assert_eq!(fc.available_to_send(1), 424);
        // Overdrawing stream 1 fails with FlowControlViolation
        assert_eq!(fc.consume(1, 500), Err(ErrorCode::FlowControlViolation));

        // Replenish stream 1 and connection
        fc.apply_window_update(WindowUpdatePayload {
            stream_id: 1,
            credit_delta: 600,
        })
        .unwrap();
        fc.apply_window_update(WindowUpdatePayload {
            stream_id: 0,
            credit_delta: 600,
        })
        .unwrap();
        assert_eq!(fc.available_to_send(1), 1024);
    }

    #[test]
    fn control_lane_strictly_preempts_bulk_stream() {
        let mut sched = PriorityScheduler::new();
        for i in 0..1000u32 {
            sched.enqueue(Lane::BulkStream, format!("bulk-{i}"));
        }
        sched.enqueue(Lane::ToolCall, "exec-1".to_owned());
        sched.enqueue(Lane::Interactive, "cap-index".to_owned());
        sched.enqueue(Lane::Control, "CANCEL-NOW".to_owned());

        assert_eq!(
            sched.dequeue(),
            Some((Lane::Control, "CANCEL-NOW".to_owned()))
        );
        assert_eq!(
            sched.dequeue(),
            Some((Lane::Interactive, "cap-index".to_owned()))
        );
        assert_eq!(sched.dequeue(), Some((Lane::ToolCall, "exec-1".to_owned())));
        assert_eq!(
            sched.dequeue(),
            Some((Lane::BulkStream, "bulk-0".to_owned()))
        );
    }
}
