#![forbid(unsafe_code)]

//! Resource subscription & push-event broker (`SUBSCRIBE` / `EVENT`).
//!
//! Replaces polling with bounded real-time push notifications carrying monotonic per-URI
//! revision numbers and typed [`MediaType`] payloads.

use std::collections::HashMap;
use zep_wire::{ErrorCode, EventPayload, MediaType, SubscribePayload};

pub const MAX_SUBSCRIPTIONS_PER_SESSION: usize = 256;

#[derive(Debug, Default)]
pub struct SubscriptionBroker {
    /// sub_id -> subscribed URI prefix/exact match
    subs: HashMap<u32, String>,
    /// uri -> monotonic revision counter
    revisions: HashMap<String, u64>,
}

impl SubscriptionBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_count(&self) -> usize {
        self.subs.len()
    }

    pub fn apply(&mut self, req: &SubscribePayload) -> Result<(), ErrorCode> {
        if req.unsubscribe {
            self.subs.remove(&req.sub_id);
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
        let rev = self.revisions.entry(uri.to_owned()).or_insert(0);
        *rev += 1;
        let revision = *rev;

        let mut matched: Vec<u32> = self
            .subs
            .iter()
            .filter_map(|(&id, pattern)| {
                let is_match = if let Some(prefix) = pattern.strip_suffix('*') {
                    uri.starts_with(prefix)
                } else {
                    uri == pattern || (pattern.ends_with('/') && uri.starts_with(pattern.as_str()))
                };
                if is_match {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        matched.sort_unstable();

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
}
