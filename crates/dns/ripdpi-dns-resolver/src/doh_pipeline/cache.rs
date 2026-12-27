use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::Message;
use lru::LruCache;

use super::{DohBatchLookup, DohBatchRecordResponse, DohBatchRecordType, DohResolverRole};
use crate::transport::extract_ip_answer_records;
use crate::types::EncryptedDnsError;

pub(super) struct ReceivedRecord {
    record: DohBatchRecordResponse,
    received_at: Instant,
}

impl ReceivedRecord {
    pub(super) fn new(record_type: DohBatchRecordType, response_bytes: Vec<u8>) -> Self {
        let received_at = Instant::now();
        let min_ttl_secs = Message::from_vec(&response_bytes).ok().and_then(|message| {
            message
                .answers
                .iter()
                .chain(&message.authorities)
                .chain(&message.additionals)
                .map(|record| record.ttl)
                .min()
        });
        Self { record: DohBatchRecordResponse { record_type, response_bytes, min_ttl_secs }, received_at }
    }

    fn expires_at(&self) -> Option<Instant> {
        self.record.min_ttl_secs.map(|ttl| self.received_at + Duration::from_secs(u64::from(ttl)))
    }

    pub(super) fn has_address(&self) -> bool {
        matches!(self.record.record_type, DohBatchRecordType::A | DohBatchRecordType::Aaaa)
            && extract_ip_answer_records(&self.record.response_bytes).is_ok_and(|answers| !answers.is_empty())
    }

    fn response_at(&self, now: Instant) -> Result<DohBatchRecordResponse, EncryptedDnsError> {
        let age = u32::try_from(now.saturating_duration_since(self.received_at).as_secs()).unwrap_or(u32::MAX);
        let mut record = self.record.clone();
        if age != 0
            && let Some(ttl) = record.min_ttl_secs
        {
            record.min_ttl_secs = Some(ttl.saturating_sub(age));
            let mut message = Message::from_vec(&record.response_bytes)
                .map_err(|error| EncryptedDnsError::DnsParse(error.to_string()))?;
            for rr in message.answers.iter_mut().chain(&mut message.authorities).chain(&mut message.additionals) {
                rr.ttl = rr.ttl.saturating_sub(age);
            }
            record.response_bytes = message.to_vec().map_err(|error| EncryptedDnsError::DnsParse(error.to_string()))?;
        }
        Ok(record)
    }
}

pub(super) struct ReceivedBatch {
    pub(super) resolver_role: DohResolverRole,
    pub(super) endpoint_label: String,
    pub(super) records: Vec<ReceivedRecord>,
}

impl ReceivedBatch {
    fn expires_at(&self) -> Option<Instant> {
        self.records.iter().filter_map(ReceivedRecord::expires_at).min()
    }

    fn snapshot(&self, domain: &str, now: Instant) -> Result<DohBatchLookup, EncryptedDnsError> {
        let records = self.records.iter().map(|record| record.response_at(now)).collect::<Result<Vec<_>, _>>()?;
        Ok(DohBatchLookup {
            domain: domain.to_string(),
            resolver_role: self.resolver_role,
            endpoint_label: self.endpoint_label.clone(),
            cache_ttl_secs: records.iter().filter_map(|record| record.min_ttl_secs).min(),
            records,
        })
    }
}

pub(super) struct LookupCache {
    entries: Mutex<LruCache<String, Arc<ReceivedBatch>>>,
}

impl LookupCache {
    pub(super) fn new(capacity: NonZeroUsize) -> Self {
        Self { entries: Mutex::new(LruCache::new(capacity)) }
    }

    pub(super) fn fresh_lookup(&self, domain: &str) -> Option<DohBatchLookup> {
        self.fresh_lookup_at(domain, Instant::now())
    }

    fn fresh_lookup_at(&self, domain: &str, now: Instant) -> Option<DohBatchLookup> {
        let mut cache = self.entries.lock().ok()?;
        let cached = Arc::clone(cache.get(domain)?);
        if cached.expires_at()? <= now {
            cache.pop(domain);
            return None;
        }
        drop(cache);
        cached.snapshot(domain, now).ok()
    }

    pub(super) fn complete(&self, domain: &str, mut batch: ReceivedBatch) -> Result<DohBatchLookup, EncryptedDnsError> {
        let now = Instant::now();
        // A zero TTL permits only the original transaction. Drop positive TTLs
        // that elapsed while the other record types were still in flight.
        let cacheable = batch.expires_at().is_some_and(|expiry| expiry > now);
        batch.records.retain(|record| {
            record.record.min_ttl_secs == Some(0) || record.expires_at().is_none_or(|expiry| expiry > now)
        });
        if !batch.records.iter().any(ReceivedRecord::has_address) {
            return Err(EncryptedDnsError::NoAnswer);
        }
        let result = batch.snapshot(domain, now)?;
        if cacheable && let Ok(mut cache) = self.entries.lock() {
            cache.put(domain.to_string(), Arc::new(batch));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::build_dns_query;
    use hickory_proto::rr::RecordType;

    fn address_batch(ttl: u32) -> ReceivedBatch {
        let query = build_dns_query("cache.test", RecordType::A).unwrap();
        let bytes = crate::tests::build_response_with_record(&query, ttl);
        ReceivedBatch {
            resolver_role: DohResolverRole::Primary,
            endpoint_label: "example.test".into(),
            records: vec![ReceivedRecord::new(DohBatchRecordType::A, bytes)],
        }
    }

    #[test]
    fn lookup_hits_age_original_wire_ttls_and_expire_at_the_exact_deadline() {
        let cache = LookupCache::new(NonZeroUsize::new(1).unwrap());
        let batch = address_batch(30);
        let expiry = batch.expires_at().unwrap();
        cache.complete("cache.test", batch).unwrap();
        let last = cache.fresh_lookup_at("cache.test", expiry - Duration::from_millis(1)).unwrap();
        assert_eq!(last.cache_ttl_secs, Some(1));
        assert_eq!(last.records[0].min_ttl_secs, Some(1));
        assert_eq!(Message::from_vec(&last.records[0].response_bytes).unwrap().answers[0].ttl, 1);
        assert!(cache.fresh_lookup_at("cache.test", expiry).is_none());
        assert_eq!(cache.complete("zero.test", address_batch(0)).unwrap().cache_ttl_secs, Some(0));
        assert!(cache.fresh_lookup("zero.test").is_none());
    }

    #[test]
    fn cache_hits_protect_hot_names_from_eviction() {
        let cache = LookupCache::new(NonZeroUsize::new(2).unwrap());
        cache.complete("hot.test", address_batch(300)).unwrap();
        cache.complete("cold.test", address_batch(300)).unwrap();
        assert!(cache.fresh_lookup("hot.test").is_some());
        cache.complete("new.test", address_batch(300)).unwrap();
        assert!(cache.fresh_lookup("hot.test").is_some());
        assert!(cache.fresh_lookup("cold.test").is_none());
        assert!(cache.fresh_lookup("new.test").is_some());
    }
}
