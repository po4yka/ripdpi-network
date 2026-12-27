use crate::resolver::EncryptedDnsResolver;
use crate::transport::build_dns_query;
use crate::types::EncryptedDnsError;

use super::cache::{LookupCache, ReceivedBatch, ReceivedRecord};
use super::{DohBatchLookup, DohBatchRecordType, DohResolverPipeline, DohResolverRole};

impl DohResolverPipeline {
    /// # Cancel safety
    ///
    /// cancel-safe: cancellation drops the current resolver exchange and any
    /// partial batch. The cache is updated only after a complete usable lookup.
    pub async fn resolve(&self, domain: &str) -> Result<DohBatchLookup, EncryptedDnsError> {
        if let Some(cached) = self.inner.cache.fresh_lookup(domain) {
            return Ok(cached);
        }

        if let Ok(lookup) =
            lookup_with_resolver(domain, DohResolverRole::Primary, &self.inner.primary, &self.inner.cache).await
        {
            return Ok(lookup);
        }
        lookup_with_resolver(domain, DohResolverRole::Secondary, &self.inner.secondary, &self.inner.cache).await
    }

    pub fn resolve_blocking(&self, domain: &str) -> Result<DohBatchLookup, EncryptedDnsError> {
        if let Some(cached) = self.inner.cache.fresh_lookup(domain) {
            return Ok(cached);
        }

        lookup_with_resolver_blocking(domain, DohResolverRole::Primary, &self.inner.primary, &self.inner.cache).or_else(
            |_| {
                lookup_with_resolver_blocking(
                    domain,
                    DohResolverRole::Secondary,
                    &self.inner.secondary,
                    &self.inner.cache,
                )
            },
        )
    }
}

/// # Cancel safety
///
/// cancel-safe: partial responses remain local and are discarded when the
/// in-flight exchange future is dropped. Only a complete batch can enter the cache.
async fn lookup_with_resolver(
    domain: &str,
    resolver_role: DohResolverRole,
    resolver: &EncryptedDnsResolver,
    cache: &LookupCache,
) -> Result<DohBatchLookup, EncryptedDnsError> {
    let mut records = Vec::with_capacity(DohBatchRecordType::ALL.len());

    let mut last_address_error = None;
    for record_type in DohBatchRecordType::ADDRESS {
        let result = match build_dns_query(domain, record_type.record_type()) {
            Ok(query) => resolver.exchange_with_metadata(&query).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(success) => {
                records.push(ReceivedRecord::new(record_type, success.response_bytes));
            }
            Err(error) => last_address_error = Some(error),
        }
    }
    require_usable_address(&records, last_address_error)?;

    for record_type in DohBatchRecordType::OPTIONAL {
        let result = match build_dns_query(domain, record_type.record_type()) {
            Ok(query) => resolver.exchange_with_metadata(&query).await,
            Err(error) => Err(error),
        };
        if let Ok(success) = result {
            records.push(ReceivedRecord::new(record_type, success.response_bytes));
        }
    }

    cache.complete(domain, ReceivedBatch { resolver_role, endpoint_label: resolver.endpoint_label(), records })
}

fn lookup_with_resolver_blocking(
    domain: &str,
    resolver_role: DohResolverRole,
    resolver: &EncryptedDnsResolver,
    cache: &LookupCache,
) -> Result<DohBatchLookup, EncryptedDnsError> {
    let mut records = Vec::with_capacity(DohBatchRecordType::ALL.len());

    let mut last_address_error = None;
    for record_type in DohBatchRecordType::ADDRESS {
        let result = build_dns_query(domain, record_type.record_type())
            .and_then(|query| resolver.exchange_blocking_with_metadata(&query));
        match result {
            Ok(success) => {
                records.push(ReceivedRecord::new(record_type, success.response_bytes));
            }
            Err(error) => last_address_error = Some(error),
        }
    }
    require_usable_address(&records, last_address_error)?;

    for record_type in DohBatchRecordType::OPTIONAL {
        let result = build_dns_query(domain, record_type.record_type())
            .and_then(|query| resolver.exchange_blocking_with_metadata(&query));
        if let Ok(success) = result {
            records.push(ReceivedRecord::new(record_type, success.response_bytes));
        }
    }

    cache.complete(domain, ReceivedBatch { resolver_role, endpoint_label: resolver.endpoint_label(), records })
}

fn require_usable_address(
    records: &[ReceivedRecord],
    last_address_error: Option<EncryptedDnsError>,
) -> Result<(), EncryptedDnsError> {
    if records.iter().any(ReceivedRecord::has_address) {
        Ok(())
    } else {
        Err(last_address_error.unwrap_or(EncryptedDnsError::NoAnswer))
    }
}
