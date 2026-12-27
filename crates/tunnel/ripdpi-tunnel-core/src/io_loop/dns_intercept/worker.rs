use std::time::Duration;

use super::{DnsRequest, DnsResponse, direct_dns};
use ripdpi_dns_resolver::{EncryptedDnsError, EncryptedDnsErrorKind, EncryptedDnsResolver};

/// # Cancel safety:
/// cancel-safe: dropping a request releases its share of the exchange and its reply channel.
pub(super) async fn resolve_request(
    request: DnsRequest,
    resolver: &EncryptedDnsResolver,
    direct_exchanges: &direct_dns::DirectExchanges,
    timeout: Duration,
) -> DnsResponse {
    let request_generation = request.direct.as_ref().map(|route| route.generation);
    let (upstream, resolver_error_kind, resolver_endpoint_label) = if let Some(route) = request.direct {
        (direct_dns::exchange(direct_exchanges, &request.query, route, timeout, 53).await, None, None)
    } else {
        // A resolver can use its per-stage budget several times for bootstrap and TLS.
        // Limit this caller's entire exchange without cancelling another caller's lookup.
        let (upstream, kind) = match tokio::time::timeout(timeout, resolver.exchange_with_metadata(&request.query))
            .await
        {
            Ok(result) => {
                let kind = result.as_ref().err().map(EncryptedDnsError::kind);
                (result.map_err(|err| err.to_string()), kind)
            }
            Err(_) => {
                (Err(format!("encrypted DNS query timed out after {timeout:?}")), Some(EncryptedDnsErrorKind::Timeout))
            }
        };
        (upstream, kind, Some(resolver.endpoint_label()))
    };
    DnsResponse {
        src: request.src,
        dst: request.dst,
        query: request.query,
        host: request.host,
        upstream,
        resolver_error_kind,
        resolver_endpoint_label,
        direct_generation: request_generation,
        tcp_reply: request.tcp_reply,
    }
}
