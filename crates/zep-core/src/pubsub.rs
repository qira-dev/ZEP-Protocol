#![forbid(unsafe_code)]

//! Resource subscription & push-event broker (`SUBSCRIBE` / `EVENT`).
//!
//! Replaces polling with bounded real-time push notifications carrying monotonic per-URI
//! revision numbers and typed [`MediaType`] payloads.

use std::collections::{HashMap, VecDeque};
use zep_wire::{ErrorCode, EventPayload, MediaType, SubscribePayload};

pub const MAX_SUBSCRIPTIONS_PER_SESSION: usize = 256;
pub const MAX_TRACKED_REVISIONS: usize = 4096;

#[derive(Debug, Default)]
pub struct SubscriptionBroker {
    /// sub_id -> subscribed URI prefix/exact match
    subs: HashMap<u32, String>,
    /// uri -> monotonic revision counter (bounded to MAX_TRACKED_REVISIONS)
    revisions: HashMap<String, u64>,
    revision_order: VecDeque<String>,
}

fn uri_matches_pattern(uri: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        uri.starts_with(prefix)
    } else {
        uri == pattern || (pattern.ends_with('/') && uri.starts_with(pattern))
    }
}

impl SubscriptionBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_count(&self) -> usize {
        self.subs.len()
    }

    pub fn tracked_revisions_count(&self) -> usize {
        self.revisions.len()
    }

    pub fn apply(&mut self, req: &SubscribePayload) -> Result<(), ErrorCode> {
        if req.unsubscribe {
            self.subs.remove(&req.sub_id);
            if self.subs.is_empty() {
                self.revisions.clear();
                self.revision_order.clear();
            }
            return Ok(());
        }
        if req.uri.trim().is_empty() || req.uri.contains('\0') {
            return Err(ErrorCode::DecodeError);
        }
        if !self.subs.contains_key(&req.sub_id) && self.subs.len() >= MAX_SUBSCRIPTIONS_PER_SESSION
        {
            return Err(ErrorCode::FlowControlViolation);
        }
        self.subs.insert(req.sub_id, req.uri.clone());
        Ok(())
    }

    /// Publishes a resource update and returns matching `EVENT` payloads for every active
    /// subscription whose URI matches exactly or as a prefix (e.g. `file:///work/`).
    pub fn publish(
        &mut self,
        uri: &str,
        media_type: MediaType,
        data: Vec<u8>,
    ) -> Vec<EventPayload> {
        let mut matched: Vec<u32> = self
            .subs
            .iter()
            .filter_map(|(&id, pattern)| {
                if uri_matches_pattern(uri, pattern) {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        if matched.is_empty() {
            return Vec::new();
        }
        matched.sort_unstable();

        let revision = if let Some(rev) = self.revisions.get_mut(uri) {
            *rev = rev.saturating_add(1);
            *rev
        } else {
            while self.revisions.len() >= MAX_TRACKED_REVISIONS {
                if let Some(old_uri) = self.revision_order.pop_front() {
                    self.revisions.remove(&old_uri);
                } else {
                    break;
                }
            }
            self.revisions.insert(uri.to_owned(), 1);
            self.revision_order.push_back(uri.to_owned());
            1
        };

        matched
            .into_iter()
            .map(|sub_id| EventPayload {
                sub_id,
                revision,
                media_type,
                uri: uri.to_owned(),
                data: data.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscribe_publish_prefix_and_unsubscribe() {
        let mut broker = SubscriptionBroker::new();
        broker
            .apply(&SubscribePayload {
                sub_id: 1,
                unsubscribe: false,
                uri: "file:///workspace/".into(),
            })
            .unwrap();
        broker
            .apply(&SubscribePayload {
                sub_id: 2,
                unsubscribe: false,
                uri: "job://job_9*".into(),
            })
            .unwrap();

        let ev1 = broker.publish(
            "file:///workspace/a.rs",
            MediaType::Utf8Text,
            b"v1".to_vec(),
        );
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].sub_id, 1);
        assert_eq!(ev1[0].revision, 1);

        let ev2 = broker.publish(
            "file:///workspace/a.rs",
            MediaType::Utf8Text,
            b"v2".to_vec(),
        );
        assert_eq!(ev2[0].revision, 2);

        let ev_job = broker.publish("job://job_99", MediaType::Json, b"{}".to_vec());
        assert_eq!(ev_job.len(), 1);
        assert_eq!(ev_job[0].sub_id, 2);

        broker
            .apply(&SubscribePayload {
                sub_id: 1,
                unsubscribe: true,
                uri: String::new(),
            })
            .unwrap();
        assert!(broker
            .publish(
                "file:///workspace/a.rs",
                MediaType::Utf8Text,
                b"v3".to_vec()
            )
            .is_empty());
    }

    #[test]
    fn audit_regression_pubsub_bounds_revisions_map() {
        let mut broker = SubscriptionBroker::new();
        broker
            .apply(&SubscribePayload {
                sub_id: 1,
                unsubscribe: false,
                uri: "file:///w/*".into(),
            })
            .unwrap();
        for i in 0..(MAX_TRACKED_REVISIONS + 50) {
            let _ = broker.publish(&format!("file:///w/{i}"), MediaType::Utf8Text, vec![]);
        }
        assert!(broker.tracked_revisions_count() <= MAX_TRACKED_REVISIONS);
    }
}
