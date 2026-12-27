use crate::runtime::state::UDP_FLOW_IDLE_TIMEOUT;
use ripdpi_proxy_runtime_adapter::udp_desync::{
    QuicClientHello, QuicInitialResponseContext, QuicInitialResponseDisposition,
    classify_quic_initial_response_context, parse_quic_initial_response_context,
};
use std::time::Instant;

use ripdpi_proxy_runtime_adapter::model::session::{OutboundProgress, SessionState};

// Bound the whole replay flight to the previous one-datagram byte budget.
// Once it overflows, never send a suffix to a fresh endpoint.
const MAX_INITIAL_DATAGRAMS: usize = 64;
const MAX_INITIAL_BYTES: usize = u16::MAX as usize;

struct TrackedInitial {
    context: QuicInitialResponseContext,
    unverifiable_offer: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UpstreamResponse {
    Unmatched,
    Retry,
    Progress,
}

pub(super) struct UdpFlowSession {
    state: SessionState,
    quic_contexts: Vec<TrackedInitial>,
    quic_context_overflow: bool,
    quic_confirmed: bool,
    saw_quic_retry: bool,
    pending_context: Option<usize>,
    pending_initial: Option<(Vec<u8>, Option<QuicClientHello>)>,
    initial_prefix: Vec<Vec<u8>>,
    replay_started: Option<Instant>,
    replay_overflow: bool,
    last_hello: Option<QuicClientHello>,
}

impl UdpFlowSession {
    pub(super) fn new() -> Self {
        Self {
            state: SessionState::default(),
            quic_contexts: Vec::new(),
            quic_context_overflow: false,
            quic_confirmed: false,
            saw_quic_retry: false,
            pending_context: None,
            pending_initial: None,
            initial_prefix: Vec::new(),
            replay_started: None,
            replay_overflow: false,
            last_hello: None,
        }
    }

    pub(super) fn classify_upstream_response(&mut self, payload: &[u8]) -> UpstreamResponse {
        use UpstreamResponse::{Progress, Retry, Unmatched};
        if !self.feedback_is_eligible()
            || (self.quic_confirmed
                && payload.first().is_some_and(|byte| byte & 0x80 != 0)
                && payload.get(1..5) == Some([0; 4].as_slice()))
        {
            return Unmatched;
        }
        if self.quic_contexts.is_empty() {
            return if self.pending_initial.is_none() { Progress } else { Unmatched };
        }
        for tracked in &mut self.quic_contexts {
            match classify_quic_initial_response_context(&tracked.context, payload) {
                QuicInitialResponseDisposition::Accepted => return Progress,
                QuicInitialResponseDisposition::AcceptedRetry => {
                    self.saw_quic_retry = true;
                    return Retry;
                }
                QuicInitialResponseDisposition::UnverifiableClientOffer => tracked.unverifiable_offer = true,
                QuicInitialResponseDisposition::Rejected => {}
            }
        }
        Unmatched
    }

    #[cfg(test)]
    pub(super) fn response_matches_outbound(&mut self, payload: &[u8]) -> bool {
        self.classify_upstream_response(payload) != UpstreamResponse::Unmatched
    }

    pub(super) fn has_provisional_retry(&self) -> bool {
        self.saw_quic_retry
    }

    // Initial-response evidence identifies QUIC, but does not confirm its handshake.
    pub(super) fn has_quic_response_context(&self) -> bool {
        self.quic_confirmed
    }

    pub(super) fn has_unverifiable_client_offer(&self) -> bool {
        self.pending_context.is_some_and(|index| self.quic_contexts[index].unverifiable_offer)
    }

    pub(super) fn reset_response_evidence(&mut self) {
        self.quic_contexts.clear();
        self.quic_context_overflow = false;
        self.quic_confirmed = false;
        self.saw_quic_retry = false;
        self.pending_context = None;
        self.pending_initial = None;
        self.replay_started = None;
        self.initial_prefix.clear();
        self.replay_overflow = false;
        self.last_hello = None;
    }

    pub(super) fn reset_for_replay(&mut self) {
        // Correlation belongs to the new endpoint. The replay deadline
        // belongs to the original flight, including all later fallbacks.
        let started = self.replay_started;
        self.reset_response_evidence();
        self.replay_started = started;
    }

    pub(super) fn has_sent_initial(&self) -> bool {
        !self.quic_contexts.is_empty()
    }

    pub(super) fn initial_prefix(&self, now: Instant) -> Option<&[Vec<u8>]> {
        // Allow one idle expiry plus scheduling slack. Unrelated activity
        // must not keep an old flight eligible for replay indefinitely.
        let stale =
            self.replay_started.is_some_and(|start| now.saturating_duration_since(start) >= UDP_FLOW_IDLE_TIMEOUT * 2);
        (!self.replay_overflow && !stale).then_some(&self.initial_prefix)
    }

    pub(super) fn pending_initial(&self) -> Option<&[u8]> {
        self.pending_initial.as_ref().map(|(data, _)| data.as_slice())
    }

    pub(super) fn retry_hello(&self) -> Option<&QuicClientHello> {
        match &self.pending_initial {
            Some((_, hello)) => hello.as_ref(),
            None => self.last_hello.as_ref(),
        }
    }

    pub(super) fn observe_upstream_response(&mut self, payload: &[u8]) {
        let quic_confirmed = self.quic_confirmed || !self.quic_contexts.is_empty();
        self.reset_response_evidence();
        self.quic_confirmed = quic_confirmed;
        self.state.observe_inbound(payload);
    }

    pub(super) fn observe_datagram_outbound(&mut self, payload: &[u8]) -> OutboundProgress {
        self.state.observe_datagram_outbound(payload)
    }

    pub(super) fn prepare_initial(
        &mut self,
        payload: &[u8],
        awaiting_first_response: bool,
        hello: Option<&QuicClientHello>,
        now: Instant,
    ) -> Option<QuicInitialResponseContext> {
        self.last_hello = hello.cloned();
        if !awaiting_first_response {
            return None;
        }
        let context = parse_quic_initial_response_context(payload)?;
        self.replay_started.get_or_insert(now);
        // Retain only verified Initials for the current connection and version.
        // Follow-up application data and concurrent connections must not be replayed.
        if let Some((previous, _)) = self.pending_initial.take() {
            let same_connection = self.pending_context.is_some_and(|index| {
                self.quic_contexts[index].context.matches_connection(&context) && previous[1..5] == payload[1..5]
            });
            if !same_connection {
                self.replay_started = Some(now);
                self.initial_prefix.clear();
                self.replay_overflow = false;
            } else if !self.replay_overflow && previous != payload {
                let bytes = self.initial_prefix.iter().map(Vec::len).sum::<usize>() + previous.len() + payload.len();
                if self.initial_prefix.len() + 2 > MAX_INITIAL_DATAGRAMS || bytes > MAX_INITIAL_BYTES {
                    self.initial_prefix.clear();
                    self.replay_overflow = true;
                } else {
                    self.initial_prefix.push(previous);
                }
            }
        }
        // Keep the attempted Initial for immediate hard-error fallback, even if its write fails.
        self.pending_initial = Some((payload.to_vec(), hello.cloned()));
        Some(context)
    }

    pub(super) fn register_sent_initial(&mut self, context: Option<QuicInitialResponseContext>) {
        let Some(context) = context else {
            return;
        };
        if self.quic_context_overflow {
            return;
        }
        if let Some(index) = self.quic_contexts.iter().position(|tracked| tracked.context.matches_connection(&context))
        {
            self.quic_contexts[index].context = context;
            self.pending_context = Some(index);
        } else if self.quic_contexts.len() == 64 {
            // One UDP socket can carry several connections; never evict an active real context.
            self.quic_context_overflow = true;
            self.pending_context = None;
        } else {
            self.pending_context = Some(self.quic_contexts.len());
            self.quic_contexts.push(TrackedInitial { context, unverifiable_offer: false });
        }
    }

    #[cfg(test)]
    pub(super) fn observe_committed_datagram(&mut self, payload: &[u8], awaiting_first_response: bool) {
        let context = self.prepare_initial(payload, awaiting_first_response, None, Instant::now());
        self.register_sent_initial(context);
    }

    pub(super) fn feedback_is_eligible(&self) -> bool {
        !self.quic_context_overflow
    }
    pub(super) fn round_count(&self) -> u32 {
        self.state.round_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &[u8] = ripdpi_packets::test_support::quic::RFC9001_CLIENT_INITIAL;
    const RESPONSE: &[u8] = ripdpi_packets::test_support::quic::RFC9001_SERVER_INITIAL;

    #[test]
    fn dpi20_late_vn_does_not_count_as_real_response() {
        let mut session = UdpFlowSession::new();
        session.observe_committed_datagram(REQUEST, true);
        assert!(session.response_matches_outbound(RESPONSE));
        session.observe_upstream_response(RESPONSE);
        assert!(session.response_matches_outbound(b"later server datagram"));
        let vn = [0x80, 0, 0, 0, 0, 0, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x6b, 0x33, 0x43, 0xcf];
        assert!(!session.response_matches_outbound(&vn), "late VN must not advance a confirmed QUIC flow");
        session.observe_upstream_response(b"later server datagram");
        assert!(!session.response_matches_outbound(&vn), "retain the guard across later server datagrams");
        session.reset_response_evidence();
        assert!(session.response_matches_outbound(&vn), "target reset must restore generic UDP behavior");
        assert!(UdpFlowSession::new().response_matches_outbound(&vn));
    }

    #[test]
    fn opaque_follow_ups_do_not_extend_the_replay_deadline() {
        let mut session = UdpFlowSession::new();
        let start = Instant::now();
        let context = session.prepare_initial(REQUEST, true, None, start);
        session.register_sent_initial(context);
        session.observe_committed_datagram(b"opaque", true);
        assert!(session.initial_prefix(start + UDP_FLOW_IDLE_TIMEOUT).is_some());
        assert!(session.initial_prefix(start + UDP_FLOW_IDLE_TIMEOUT * 2).is_none());
    }

    #[test]
    fn overflow_suppresses_partial_replay_and_acceptance_releases_the_flight() {
        let mut first = REQUEST.to_vec();
        first.resize(MAX_INITIAL_BYTES, 0);
        let mut session = UdpFlowSession::new();
        session.observe_committed_datagram(&first, true);
        session.observe_committed_datagram(REQUEST, true);
        assert!(session.initial_prefix(Instant::now()).is_none());
        assert!(session.response_matches_outbound(RESPONSE));
        session.observe_upstream_response(RESPONSE);
        assert!(session.initial_prefix(Instant::now()).unwrap().is_empty());
        assert!(session.pending_initial().is_none());
    }

    #[test]
    fn dpi24_retention_is_bounded_and_released_after_acceptance() {
        let mut request = REQUEST.to_vec();
        request.resize(usize::from(u16::MAX), 0);
        let mut session = UdpFlowSession::new();
        session.observe_committed_datagram(&request, true);
        session.observe_committed_datagram(b"follow-up", true);
        assert_eq!(session.pending_initial(), Some(request.as_slice()));
        assert!(session.response_matches_outbound(RESPONSE));
        session.observe_upstream_response(RESPONSE);
        assert!(session.pending_initial().is_none());
        session.observe_committed_datagram(REQUEST, false);
        assert!(session.pending_initial().is_none());
        request.push(0);
        let mut fresh = UdpFlowSession::new();
        fresh.observe_committed_datagram(&request, true);
        assert!(fresh.pending_initial().is_none());
    }

    #[test]
    fn dpi24_neutral_evidence_resets_on_reselection_and_acceptance() {
        let request = ripdpi_packets::test_support::quic::compatible::V1_V2_PARTIAL_CLIENT;
        let response = ripdpi_packets::test_support::quic::compatible::V1_V2_SERVER;
        let mut session = UdpFlowSession::new();
        session.observe_committed_datagram(request, true);
        assert!(!session.response_matches_outbound(response));
        assert!(session.has_unverifiable_client_offer());
        let mut malformed = request.to_vec();
        *malformed.last_mut().unwrap() ^= 1;
        session.observe_committed_datagram(&malformed, true);
        assert_eq!(session.pending_initial(), Some(request.as_slice()));
        assert!(session.has_unverifiable_client_offer(), "bad integrity cannot replace retained evidence");
        session.observe_committed_datagram(request, true);
        assert!(session.has_unverifiable_client_offer(), "same-CID retransmit keeps evidence");
        let compatible = ripdpi_packets::test_support::quic::compatible::V2_V1_CLIENT;
        session.observe_committed_datagram(compatible, true);
        assert!(session.has_unverifiable_client_offer(), "compatible version keeps CID identity");
        session.observe_committed_datagram(request, true);
        session.reset_response_evidence();
        assert!(!session.has_unverifiable_client_offer());
        session.observe_committed_datagram(request, true);
        assert!(!session.response_matches_outbound(response));
        assert!(session.response_matches_outbound(RESPONSE));
        session.observe_upstream_response(RESPONSE);
        assert!(!session.has_unverifiable_client_offer());
        assert!(session.pending_initial().is_none());
        assert!(!UdpFlowSession::new().has_unverifiable_client_offer());
    }
}
