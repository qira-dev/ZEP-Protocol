#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use zep_wire::{ErrorCode, Lane, WindowUpdatePayload};

pub const DEFAULT_CONN_WINDOW: u32 = 8 * 1024 * 1024; // 8 MiB
pub const DEFAULT_STREAM_WINDOW: u32 = 1024 * 1024; // 1 MiB
pub const MAX_ACTIVE_STREAMS: usize = 1024;
pub const MAX_SCHEDULER_QUEUE_LEN: usize = 4096;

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

    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }

    pub fn stream_available(&self, stream_id: u32) -> u32 {
        *self.streams.get(&stream_id).unwrap_or(&self.stream_max)
    }

    /// Maximum payload bytes that may currently be sent on `stream_id`.
    pub fn available_to_send(&self, stream_id: u32) -> u32 {
        self.conn_avail.min(self.stream_available(stream_id))
    }

    /// Consumes `bytes` of credit from both the connection window and `stream_id`'s window.
    /// Exceeding either window or `MAX_ACTIVE_STREAMS` returns `Err(ErrorCode::FlowControlViolation)`.
    pub fn consume(&mut self, stream_id: u32, bytes: u32) -> Result<(), ErrorCode> {
        if stream_id == 0 || bytes > self.conn_avail {
            return Err(ErrorCode::FlowControlViolation);
        }
        if !self.streams.contains_key(&stream_id) && self.streams.len() >= MAX_ACTIVE_STREAMS {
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
    /// `stream_id == 0` replenishes the connection window; `stream_id > 0` replenishes an active stream.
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
            // Never allocate a fresh map entry for an untracked stream_id (prevents DoS).
            let s_avail = self
                .streams
                .get_mut(&upd.stream_id)
                .ok_or(ErrorCode::FlowControlViolation)?;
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

/// Aging threshold (in enqueue ticks) after which a lower-priority frame is promoted so that
/// no lane can be starved indefinitely by a sustained higher-priority flood.
pub const SCHEDULER_AGING_TICKS: u64 = 256;

/// Strict 4-lane priority scheduler:
/// `Control (0)` > `Interactive (1)` > `ToolCall (2)` > `BulkStream (3)`.
/// Guarantees `CANCEL`, `CLOSE`, `WINDOW_UPDATE`, and `HEARTBEAT` always preempt bulk transfers,
/// while age-based promotion guarantees every queued frame is drained within a bounded window.
#[derive(Debug)]
pub struct PriorityScheduler<T> {
    lanes: [VecDeque<(u64, T)>; 4],
    max_len: usize,
    tick: u64,
}

fn lane_from_index(idx: usize) -> Lane {
    match idx {
        0 => Lane::Control,
        1 => Lane::Interactive,
        2 => Lane::ToolCall,
        _ => Lane::BulkStream,
    }
}

impl<T> Default for PriorityScheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PriorityScheduler<T> {
    pub fn new() -> Self {
        Self::with_capacity_limit(MAX_SCHEDULER_QUEUE_LEN)
    }

    pub fn with_capacity_limit(max_len: usize) -> Self {
        Self {
            lanes: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            max_len,
            tick: 0,
        }
    }

    /// Enqueues an item into `lane` while strictly bounding total queue length to `max_len`.
    /// If full, sheds one tail item from the lowest strictly lower-priority lane so a `BulkStream`
    /// flood can never starve `Control` (`CANCEL`/`CLOSE`/`HEARTBEAT`) or `Interactive` frames.
    pub fn try_enqueue(&mut self, lane: Lane, item: T) -> Result<(), ErrorCode> {
        let target = lane as usize;
        if self.len() >= self.max_len {
            let mut shed = false;
            for lower in (target + 1..4).rev() {
                if self.lanes[lower].pop_back().is_some() {
                    shed = true;
                    break;
                }
            }
            if !shed {
                return Err(ErrorCode::FlowControlViolation);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.lanes[target].push_back((self.tick, item));
        Ok(())
    }

    pub fn enqueue(&mut self, lane: Lane, item: T) {
        let _ = self.try_enqueue(lane, item);
    }

    pub fn dequeue(&mut self) -> Option<(Lane, T)> {
        // 1. Control (`CANCEL`/`CLOSE`/`HEARTBEAT`) is always strictly preemptive; it is tiny
        //    and bounded, so it must never sit behind a data backlog.
        if let Some((_, item)) = self.lanes[0].pop_front() {
            return Some((Lane::Control, item));
        }

        // 2. Age-based promotion among the data lanes: drain the oldest frame that has waited
        //    `SCHEDULER_AGING_TICKS`, so Interactive/ToolCall/Bulk cannot starve one another.
        let mut aged: Option<(usize, u64)> = None;
        for idx in 1..4 {
            if let Some(&(queued_at, _)) = self.lanes[idx].front() {
                if self.tick.saturating_sub(queued_at) >= SCHEDULER_AGING_TICKS
                    && aged.is_none_or(|(_, oldest)| queued_at < oldest)
                {
                    aged = Some((idx, queued_at));
                }
            }
        }
        if let Some((idx, _)) = aged {
            return self.lanes[idx]
                .pop_front()
                .map(|(_, item)| (lane_from_index(idx), item));
        }

        // 3. Otherwise strict priority order.
        for (idx, lane) in self.lanes.iter_mut().enumerate() {
            if let Some((_, item)) = lane.pop_front() {
                return Some((lane_from_index(idx), item));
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
        // Stay below SCHEDULER_AGING_TICKS so strict priority is the deciding rule here;
        // age-based promotion is covered by `aging_prevents_lower_lane_starvation`.
        for i in 0..100u32 {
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

    #[test]
    fn audit_regression_flow_controller_bounds_streams_and_rejects_unknown_window_update() {
        let mut fc = FlowController::new(100 * 1024 * 1024, 1024);
        // WINDOW_UPDATE for an untracked stream must fail without inserting into streams map.
        assert_eq!(
            fc.apply_window_update(WindowUpdatePayload {
                stream_id: 9999,
                credit_delta: 100,
            }),
            Err(ErrorCode::FlowControlViolation)
        );
        assert_eq!(fc.active_streams(), 0);

        // Bounding active streams to MAX_ACTIVE_STREAMS blocks HashMap exhaustion.
        for s in 1..=(MAX_ACTIVE_STREAMS as u32) {
            fc.consume(s, 1).unwrap();
        }
        assert_eq!(
            fc.consume(MAX_ACTIVE_STREAMS as u32 + 1, 1),
            Err(ErrorCode::FlowControlViolation)
        );

        // PriorityScheduler stays bounded while allowing Control to preempt a full BulkStream flood.
        let mut sched = PriorityScheduler::with_capacity_limit(8);
        for i in 0..8u32 {
            sched.try_enqueue(Lane::BulkStream, i).unwrap();
        }
        assert_eq!(
            sched.try_enqueue(Lane::BulkStream, 99),
            Err(ErrorCode::FlowControlViolation)
        );
        sched.try_enqueue(Lane::Control, 777).unwrap();
        assert_eq!(sched.len(), 8);
        assert_eq!(sched.dequeue(), Some((Lane::Control, 777)));
    }

    #[test]
    fn aging_prevents_lower_lane_starvation() {
        let mut sched = PriorityScheduler::new();
        sched.enqueue(Lane::BulkStream, "old-bulk".to_owned());
        for i in 0..SCHEDULER_AGING_TICKS {
            sched.enqueue(Lane::Interactive, i.to_string());
        }
        assert_eq!(
            sched.dequeue(),
            Some((Lane::BulkStream, "old-bulk".to_owned())),
            "an aged bulk frame must be promoted ahead of the Interactive backlog"
        );

        // Below the ageing threshold, strict priority still wins.
        let mut sched = PriorityScheduler::new();
        sched.enqueue(Lane::BulkStream, "fresh");
        sched.enqueue(Lane::Control, "ctl");
        assert_eq!(sched.dequeue(), Some((Lane::Control, "ctl")));

        // Control is never aged behind a data backlog (CANCEL/CLOSE must always preempt).
        let mut sched = PriorityScheduler::new();
        for i in 0..SCHEDULER_AGING_TICKS * 2 {
            sched.enqueue(Lane::BulkStream, i.to_string());
        }
        sched.enqueue(Lane::Control, "cancel".to_owned());
        assert_eq!(sched.dequeue(), Some((Lane::Control, "cancel".to_owned())));
    }
}
