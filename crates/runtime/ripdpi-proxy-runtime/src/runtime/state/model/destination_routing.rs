use ipnet::{IpNet, Ipv4Net};
use std::net::{IpAddr, SocketAddr};

use ripdpi_proxy_runtime_adapter::model::config::{
    DestinationDomainMatcher, DestinationDomainMatcherKind, DestinationIpMatcher, DestinationIpMatcherKind,
    DestinationRoutingAction, DestinationRoutingNetwork, DestinationRoutingPolicy, DestinationRoutingRule, parse_cidr,
};
use ripdpi_proxy_runtime_adapter::model::decision::TransportProtocol;
use ripdpi_proxy_runtime_adapter::model::services::GeoMatcher;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::runtime) enum DestinationEgress {
    Tunneled,
    Direct,
    Block,
    Upstream(SocketAddr),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::runtime) enum AppIdentity {
    #[default]
    NotTunneled,
    Unresolved,
    Scope(String),
}

impl AppIdentity {
    pub(in crate::runtime) fn scope(&self) -> Option<&str> {
        match self {
            Self::Scope(scope) => Some(scope),
            Self::NotTunneled | Self::Unresolved => None,
        }
    }
}

#[derive(Clone)]
pub(in crate::runtime) struct DestinationRoutingEvaluator {
    rules: Box<[CompiledRule]>,
}

#[derive(Clone)]
struct CompiledRule {
    action: DestinationRoutingAction,
    network: DestinationRoutingNetwork,
    domains: Box<[DestinationDomainMatcher]>,
    ip_ranges: Box<[CompiledIpMatcher]>,
    destination_ports: Box<[std::ops::RangeInclusive<u16>]>,
    app_tags: Box<[String]>,
}

#[derive(Clone)]
enum CompiledIpMatcher {
    Cidr(IpNet),
    Private,
    GeoIp(Box<str>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchState {
    Match,
    NoMatch,
    Inconclusive,
}

impl DestinationRoutingEvaluator {
    pub(in crate::runtime) fn compile(policy: &DestinationRoutingPolicy) -> Self {
        let rules = policy.rules.iter().filter_map(CompiledRule::compile).collect::<Vec<_>>().into_boxed_slice();
        Self { rules }
    }

    pub(in crate::runtime) fn is_active(&self) -> bool {
        !self.rules.is_empty()
    }

    pub(in crate::runtime::state) fn may_need_host(&self) -> bool {
        self.rules.iter().any(CompiledRule::matches_domains)
    }

    pub(in crate::runtime::state) fn evaluate(
        &self,
        target: SocketAddr,
        host: Option<&str>,
        transport: TransportProtocol,
        app: &AppIdentity,
        geo: Option<&dyn GeoMatcher>,
    ) -> DestinationEgress {
        self.evaluate_target(Some(target.ip()), target.port(), host, transport, app, geo)
    }

    pub(in crate::runtime::state) fn evaluate_unresolved(
        &self,
        host: &str,
        port: u16,
        app: &AppIdentity,
        geo: Option<&dyn GeoMatcher>,
    ) -> DestinationEgress {
        self.evaluate_target(None, port, Some(host), TransportProtocol::Tcp, app, geo)
    }

    fn evaluate_target(
        &self,
        ip: Option<IpAddr>,
        port: u16,
        host: Option<&str>,
        transport: TransportProtocol,
        app: &AppIdentity,
        geo: Option<&dyn GeoMatcher>,
    ) -> DestinationEgress {
        let canonical_host = host.and_then(canonical_host);
        let mut skipped_app_rule = false;
        let mut uncertain = false;
        for rule in &self.rules {
            let action = DestinationEgress::from_config(rule.action);
            let requires_server = matches!(
                rule.action,
                DestinationRoutingAction::Upstream(_) | DestinationRoutingAction::UnavailableUpstream
            );
            match rule.match_state(ip, port, canonical_host.as_deref(), transport, app, geo) {
                MatchState::Match if skipped_app_rule && action == DestinationEgress::Direct => {
                    return DestinationEgress::Tunneled;
                }
                MatchState::Match if uncertain && !requires_server => return DestinationEgress::Tunneled,
                MatchState::Match => return action,
                MatchState::Inconclusive
                    if ip.is_some()
                        && !action.fails_closed()
                        && !rule.app_tags.is_empty()
                        && *app == AppIdentity::Unresolved =>
                {
                    skipped_app_rule = true;
                }
                MatchState::Inconclusive if uncertain && !requires_server => {}
                MatchState::Inconclusive if ip.is_none() || action.fails_closed() => {
                    return DestinationEgress::Block;
                }
                MatchState::Inconclusive => uncertain = true,
                MatchState::NoMatch => {}
            }
        }
        DestinationEgress::Tunneled
    }
}

impl CompiledRule {
    fn matches_domains(&self) -> bool {
        !self.domains.is_empty()
    }

    fn compile(rule: &DestinationRoutingRule) -> Option<Self> {
        let ip_ranges = rule.ip_ranges.iter().map(CompiledIpMatcher::compile).collect::<Option<Vec<_>>>()?;
        Some(Self {
            action: rule.action,
            network: rule.network,
            domains: rule.domains.clone().into_boxed_slice(),
            ip_ranges: ip_ranges.into_boxed_slice(),
            destination_ports: rule
                .destination_ports
                .iter()
                .map(|range| range.start..=range.end_inclusive)
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            app_tags: rule.app_tags.clone().into_boxed_slice(),
        })
    }

    fn match_state(
        &self,
        ip: Option<IpAddr>,
        port: u16,
        host: Option<&str>,
        transport: TransportProtocol,
        app: &AppIdentity,
        geo: Option<&dyn GeoMatcher>,
    ) -> MatchState {
        if !network_matches(self.network, transport)
            || (!self.destination_ports.is_empty() && !self.destination_ports.iter().any(|range| range.contains(&port)))
        {
            return MatchState::NoMatch;
        }
        let apps = match app {
            _ if self.app_tags.is_empty() => MatchState::Match,
            AppIdentity::Scope(scope) => bool_match(self.app_tags.iter().any(|tag| scope.starts_with(tag.as_str()))),
            AppIdentity::Unresolved => MatchState::Inconclusive,
            AppIdentity::NotTunneled => MatchState::NoMatch,
        };
        let domains = match host {
            Some(host) if !self.domains.is_empty() => {
                any_match(self.domains.iter().map(|m| domain_match_state(m, host, geo)))
            }
            None if !self.domains.is_empty() => MatchState::NoMatch,
            _ => MatchState::Match,
        };
        let ips = if self.ip_ranges.is_empty() {
            MatchState::Match
        } else if let Some(ip) = ip {
            any_match(self.ip_ranges.iter().map(|m| m.match_state(ip, geo)))
        } else {
            MatchState::Inconclusive
        };
        let states = [apps, domains, ips];
        if states.contains(&MatchState::NoMatch) {
            MatchState::NoMatch
        } else if states.contains(&MatchState::Inconclusive) {
            MatchState::Inconclusive
        } else {
            MatchState::Match
        }
    }
}

impl CompiledIpMatcher {
    fn compile(matcher: &DestinationIpMatcher) -> Option<Self> {
        match matcher.kind {
            DestinationIpMatcherKind::Cidr => Some(Self::Cidr(parse_cidr(&matcher.value, None).ok()?.trunc())),
            DestinationIpMatcherKind::GeoIp if matcher.value == "private" => Some(Self::Private),
            DestinationIpMatcherKind::GeoIp => Some(Self::GeoIp(matcher.value.clone().into_boxed_str())),
            _ => None,
        }
    }

    fn match_state(&self, target: IpAddr, geo: Option<&dyn GeoMatcher>) -> MatchState {
        match self {
            Self::Cidr(network) => bool_match(network.contains(&target)),
            Self::Private => bool_match(is_private_destination(target)),
            Self::GeoIp(country) => geo
                .and_then(|matcher| matcher.country_match(country, target))
                .map_or(MatchState::Inconclusive, bool_match),
        }
    }
}

impl DestinationEgress {
    pub(in crate::runtime) fn fails_closed(self) -> bool {
        matches!(self, Self::Block | Self::Upstream(_))
    }

    pub(in crate::runtime::state) fn select_upstream(self, tunneled: Option<SocketAddr>) -> Option<SocketAddr> {
        match self {
            Self::Tunneled => tunneled,
            Self::Direct | Self::Block => None,
            Self::Upstream(addr) => Some(addr),
        }
    }

    fn from_config(action: DestinationRoutingAction) -> Self {
        match action {
            DestinationRoutingAction::Tunneled => Self::Tunneled,
            DestinationRoutingAction::Direct => Self::Direct,
            DestinationRoutingAction::Upstream(addr) => Self::Upstream(addr),
            _ => Self::Block,
        }
    }
}

fn network_matches(network: DestinationRoutingNetwork, transport: TransportProtocol) -> bool {
    matches!(
        (network, transport),
        (DestinationRoutingNetwork::Both, _)
            | (DestinationRoutingNetwork::Tcp, TransportProtocol::Tcp)
            | (DestinationRoutingNetwork::Udp, TransportProtocol::Udp)
    )
}

fn canonical_host(raw: &str) -> Option<String> {
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if host.is_empty() || !host.is_ascii() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn domain_match_state(matcher: &DestinationDomainMatcher, host: &str, geo: Option<&dyn GeoMatcher>) -> MatchState {
    match matcher.kind {
        DestinationDomainMatcherKind::Exact => bool_match(host == matcher.value),
        DestinationDomainMatcherKind::Suffix => bool_match(
            host == matcher.value || host.strip_suffix(&matcher.value).is_some_and(|prefix| prefix.ends_with('.')),
        ),
        DestinationDomainMatcherKind::Geosite => {
            geo.and_then(|geo| geo.geosite_match(&matcher.value, host)).map_or(MatchState::Inconclusive, bool_match)
        }
        _ => MatchState::NoMatch,
    }
}

fn bool_match(value: bool) -> MatchState {
    if value { MatchState::Match } else { MatchState::NoMatch }
}

fn any_match(states: impl Iterator<Item = MatchState>) -> MatchState {
    let mut inconclusive = false;
    for state in states {
        match state {
            MatchState::Match => return MatchState::Match,
            MatchState::Inconclusive => inconclusive = true,
            MatchState::NoMatch => {}
        }
    }
    if inconclusive { MatchState::Inconclusive } else { MatchState::NoMatch }
}

fn is_private_destination(target: IpAddr) -> bool {
    match target {
        IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || Ipv4Net::new_assert(std::net::Ipv4Addr::new(100, 64, 0, 0), 10).contains(&address)
        }
        IpAddr::V6(address) => address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ripdpi_proxy_runtime_adapter::model::config::{
        DestinationPortRange, DestinationRoutingPolicy, DestinationRoutingRule,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[derive(Default)]
    struct FakeGeo;

    impl GeoMatcher for FakeGeo {
        fn country_matches_ip(&self, country_code: &str, ip: IpAddr) -> bool {
            country_code == "ru" && ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
        }

        fn geosite_matches_host(&self, category: &str, host: &str) -> bool {
            category == "ru" && host == "regional.example"
        }
    }

    fn rule(
        action: DestinationRoutingAction,
        network: DestinationRoutingNetwork,
        domains: Vec<DestinationDomainMatcher>,
        ip_ranges: Vec<DestinationIpMatcher>,
        destination_ports: Vec<DestinationPortRange>,
    ) -> DestinationRoutingRule {
        DestinationRoutingRule { action, network, domains, ip_ranges, destination_ports, app_tags: Vec::new() }
    }

    fn evaluate(
        rules: Vec<DestinationRoutingRule>,
        target: SocketAddr,
        host: Option<&str>,
        transport: TransportProtocol,
        geo: Option<&dyn GeoMatcher>,
    ) -> DestinationEgress {
        DestinationRoutingEvaluator::compile(&DestinationRoutingPolicy {
            rules,
            canonical_digest: "digest".to_string(),
            ..DestinationRoutingPolicy::default()
        })
        .evaluate(target, host, transport, &AppIdentity::NotTunneled, geo)
    }

    #[test]
    fn app_rules_match_the_owner_and_fail_closed_without_one() {
        let owner = "11111111-1111-4111-8111-111111111111";
        let other = "22222222-2222-4222-8222-222222222222";
        let known = |scope: &str| AppIdentity::Scope(scope.to_owned());
        let target = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 7), 443));
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 20443));
        for (action, matched, unresolved) in [
            (DestinationRoutingAction::Block, DestinationEgress::Block, DestinationEgress::Block),
            (DestinationRoutingAction::Direct, DestinationEgress::Direct, DestinationEgress::Tunneled),
            (DestinationRoutingAction::Upstream(server), DestinationEgress::Upstream(server), DestinationEgress::Block),
        ] {
            let mut app_rule = rule(action, DestinationRoutingNetwork::Both, vec![], vec![], vec![]);
            app_rule.app_tags = vec![owner[..18].to_owned()];
            let evaluator = DestinationRoutingEvaluator::compile(&DestinationRoutingPolicy {
                rules: vec![app_rule],
                ..Default::default()
            });
            for (app, expected) in [
                (known(owner), matched),
                (known(other), DestinationEgress::Tunneled),
                (AppIdentity::Unresolved, unresolved),
                (AppIdentity::NotTunneled, DestinationEgress::Tunneled),
            ] {
                for transport in [TransportProtocol::Tcp, TransportProtocol::Udp] {
                    assert_eq!(evaluator.evaluate(target, None, transport, &app, None), expected, "{action:?} {app:?}");
                }
            }
        }
    }

    #[test]
    fn an_unknown_owner_does_not_hide_a_later_block_rule() {
        let owner = "11111111-1111-4111-8111-111111111111";
        let target = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 7), 443));
        let app_rule = |action, tag: &str| {
            let mut app_rule = rule(action, DestinationRoutingNetwork::Both, vec![], vec![], vec![]);
            app_rule.app_tags = vec![tag.to_owned()];
            app_rule
        };
        let port_rule = |action| {
            let ports = vec![DestinationPortRange { start: 443, end_inclusive: 443 }];
            rule(action, DestinationRoutingNetwork::Both, vec![], vec![], ports)
        };
        for (second, expected) in [
            (app_rule(DestinationRoutingAction::Block, "22222222-2222-4222"), DestinationEgress::Block),
            (port_rule(DestinationRoutingAction::Block), DestinationEgress::Block),
            (port_rule(DestinationRoutingAction::Direct), DestinationEgress::Tunneled),
            (port_rule(DestinationRoutingAction::Upstream(target)), DestinationEgress::Upstream(target)),
        ] {
            let evaluator = DestinationRoutingEvaluator::compile(&DestinationRoutingPolicy {
                rules: vec![app_rule(DestinationRoutingAction::Direct, &owner[..18]), second],
                ..Default::default()
            });
            let egress = |app| evaluator.evaluate(target, None, TransportProtocol::Tcp, &app, None);
            assert_eq!(egress(AppIdentity::Unresolved), expected);
            assert_eq!(egress(AppIdentity::Scope(owner.to_owned())), DestinationEgress::Direct);
        }
    }

    #[test]
    fn an_app_rule_also_needs_its_destination() {
        let scope = "11111111-1111-4111-8111-111111111111";
        let mut app_rule = rule(
            DestinationRoutingAction::Block,
            DestinationRoutingNetwork::Tcp,
            vec![],
            vec![],
            vec![DestinationPortRange { start: 443, end_inclusive: 443 }],
        );
        app_rule.app_tags = vec![scope[..18].to_owned()];
        let evaluator = DestinationRoutingEvaluator::compile(&DestinationRoutingPolicy {
            rules: vec![app_rule],
            ..Default::default()
        });
        let egress = |port, app| {
            let target = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 7), port));
            evaluator.evaluate(target, None, TransportProtocol::Tcp, &app, None)
        };
        assert_eq!(egress(443, AppIdentity::Scope(scope.to_owned())), DestinationEgress::Block);
        assert_eq!(egress(80, AppIdentity::Scope(scope.to_owned())), DestinationEgress::Tunneled);
        assert_eq!(egress(80, AppIdentity::Unresolved), DestinationEgress::Tunneled);
    }

    #[test]
    fn an_unknown_direct_rule_does_not_hide_a_server_rule() {
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 20443));
        let geo = |action| {
            let country = DestinationIpMatcher { kind: DestinationIpMatcherKind::GeoIp, value: "ru".into() };
            rule(action, DestinationRoutingNetwork::Both, vec![], vec![country], vec![])
        };
        let any = |action| rule(action, DestinationRoutingNetwork::Both, vec![], vec![], vec![]);
        let upstream = DestinationRoutingAction::Upstream(server);
        for (later, expected) in [
            (any(upstream), DestinationEgress::Upstream(server)),
            (geo(upstream), DestinationEgress::Block),
            (any(DestinationRoutingAction::UnavailableUpstream), DestinationEgress::Block),
            (geo(DestinationRoutingAction::UnavailableUpstream), DestinationEgress::Block),
            (any(DestinationRoutingAction::Direct), DestinationEgress::Tunneled),
            (any(DestinationRoutingAction::Block), DestinationEgress::Tunneled),
        ] {
            let target = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 443));
            let rules = vec![geo(DestinationRoutingAction::Direct), later];
            for transport in [TransportProtocol::Tcp, TransportProtocol::Udp] {
                assert_eq!(evaluate(rules.clone(), target, None, transport, None), expected);
            }
        }
    }

    #[test]
    fn unresolved_domains_enforce_block_and_unknown_ip_rules() {
        let domain =
            DestinationDomainMatcher { kind: DestinationDomainMatcherKind::Exact, value: "blocked.example".into() };
        let policy = DestinationRoutingPolicy {
            rules: vec![rule(
                DestinationRoutingAction::Block,
                DestinationRoutingNetwork::Tcp,
                vec![domain],
                vec![],
                vec![],
            )],
            ..Default::default()
        };
        let evaluator = DestinationRoutingEvaluator::compile(&policy);
        assert_eq!(
            evaluator.evaluate_unresolved("blocked.example", 443, &AppIdentity::NotTunneled, None),
            DestinationEgress::Block
        );
        assert_eq!(
            evaluator.evaluate_unresolved("allowed.example", 443, &AppIdentity::NotTunneled, None),
            DestinationEgress::Tunneled
        );
        for action in
            [DestinationRoutingAction::Block, DestinationRoutingAction::Direct, DestinationRoutingAction::Tunneled]
        {
            let policy = DestinationRoutingPolicy {
                rules: vec![rule(
                    action,
                    DestinationRoutingNetwork::Tcp,
                    vec![],
                    vec![DestinationIpMatcher { kind: DestinationIpMatcherKind::Cidr, value: "192.0.2.0/24".into() }],
                    vec![],
                )],
                ..Default::default()
            };
            assert_eq!(
                DestinationRoutingEvaluator::compile(&policy).evaluate_unresolved(
                    "allowed.example",
                    443,
                    &AppIdentity::NotTunneled,
                    None
                ),
                DestinationEgress::Block
            );
        }
        let policy = DestinationRoutingPolicy {
            rules: vec![rule(DestinationRoutingAction::Direct, DestinationRoutingNetwork::Tcp, vec![], vec![], vec![])],
            ..Default::default()
        };
        assert_eq!(
            DestinationRoutingEvaluator::compile(&policy).evaluate_unresolved(
                "allowed.example",
                443,
                &AppIdentity::NotTunneled,
                None
            ),
            DestinationEgress::Direct
        );
    }

    #[test]
    fn cidr_compilation_rejects_invalid_input_and_matches_boundaries() {
        for value in ["192.0.2.1/+24", "192.0.2.1/024", "192.0.2.1/33", "::1/129", "::1/", "01.2.3.4/24"] {
            assert!(
                CompiledIpMatcher::compile(&DestinationIpMatcher {
                    kind: DestinationIpMatcherKind::Cidr,
                    value: value.to_string()
                })
                .is_none(),
                "{value}"
            );
        }
        for (value, included, excluded) in [
            ("192.0.2.129/25", "192.0.2.255", "192.0.2.127"),
            ("2001:db8::1/128", "2001:db8::1", "2001:db8::2"),
            ("0.0.0.0/0", "203.0.113.1", "::ffff:203.0.113.1"),
            ("::/0", "2001:db8::1", "192.0.2.1"),
        ] {
            let matcher = CompiledIpMatcher::compile(&DestinationIpMatcher {
                kind: DestinationIpMatcherKind::Cidr,
                value: value.to_string(),
            })
            .unwrap();
            assert!(matches!(matcher.match_state(included.parse().unwrap(), None), MatchState::Match));
            assert!(matches!(matcher.match_state(excluded.parse().unwrap(), None), MatchState::NoMatch));
        }
    }

    #[test]
    fn first_match_is_host_specific_even_when_hosts_share_an_ip() {
        let rules = vec![
            rule(
                DestinationRoutingAction::Direct,
                DestinationRoutingNetwork::Both,
                vec![DestinationDomainMatcher {
                    kind: DestinationDomainMatcherKind::Exact,
                    value: "direct.example".to_string(),
                }],
                vec![],
                vec![],
            ),
            rule(
                DestinationRoutingAction::Block,
                DestinationRoutingNetwork::Both,
                vec![DestinationDomainMatcher {
                    kind: DestinationDomainMatcherKind::Suffix,
                    value: "example".to_string(),
                }],
                vec![],
                vec![],
            ),
        ];
        let target = SocketAddr::from(([192, 0, 2, 9], 443));

        assert_eq!(
            evaluate(rules.clone(), target, Some("DIRECT.EXAMPLE."), TransportProtocol::Tcp, None),
            DestinationEgress::Direct
        );
        assert_eq!(
            evaluate(rules, target, Some("blocked.example"), TransportProtocol::Tcp, None),
            DestinationEgress::Block
        );
    }

    #[test]
    fn cidr_port_transport_and_ipv6_match_without_route_hints() {
        let v4 = rule(
            DestinationRoutingAction::Direct,
            DestinationRoutingNetwork::Tcp,
            vec![],
            vec![DestinationIpMatcher { kind: DestinationIpMatcherKind::Cidr, value: "192.0.2.0/24".to_string() }],
            vec![DestinationPortRange { start: 443, end_inclusive: 443 }],
        );
        let v6 = rule(
            DestinationRoutingAction::Block,
            DestinationRoutingNetwork::Udp,
            vec![],
            vec![DestinationIpMatcher { kind: DestinationIpMatcherKind::Cidr, value: "2001:db8::/32".to_string() }],
            vec![],
        );

        assert_eq!(
            evaluate(
                vec![v4.clone(), v6.clone()],
                SocketAddr::from(([192, 0, 2, 77], 443)),
                None,
                TransportProtocol::Tcp,
                None
            ),
            DestinationEgress::Direct
        );
        assert_eq!(
            evaluate(
                vec![v4.clone(), v6.clone()],
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(0x20010db8000000000000000000000001u128)), 53),
                None,
                TransportProtocol::Udp,
                None
            ),
            DestinationEgress::Block
        );
        assert_eq!(
            evaluate(vec![v4, v6], SocketAddr::from(([192, 0, 2, 77], 80)), None, TransportProtocol::Tcp, None),
            DestinationEgress::Tunneled
        );
    }

    #[test]
    fn geo_rules_fail_closed_when_databases_are_missing() {
        let rules = vec![
            rule(
                DestinationRoutingAction::Direct,
                DestinationRoutingNetwork::Both,
                vec![DestinationDomainMatcher { kind: DestinationDomainMatcherKind::Geosite, value: "ru".to_string() }],
                vec![],
                vec![],
            ),
            rule(
                DestinationRoutingAction::Direct,
                DestinationRoutingNetwork::Both,
                vec![],
                vec![DestinationIpMatcher { kind: DestinationIpMatcherKind::GeoIp, value: "ru".to_string() }],
                vec![],
            ),
        ];
        let target = SocketAddr::from(([203, 0, 113, 7], 443));

        assert_eq!(
            evaluate(rules.clone(), target, Some("regional.example"), TransportProtocol::Tcp, None),
            DestinationEgress::Tunneled
        );
        assert_eq!(
            evaluate(rules, target, Some("regional.example"), TransportProtocol::Tcp, Some(&FakeGeo)),
            DestinationEgress::Direct
        );
    }

    #[test]
    fn geo_block_rules_deny_when_databases_are_missing() {
        let target = SocketAddr::from(([203, 0, 113, 7], 443));
        for blocked in [
            rule(
                DestinationRoutingAction::Block,
                DestinationRoutingNetwork::Both,
                vec![DestinationDomainMatcher { kind: DestinationDomainMatcherKind::Geosite, value: "ru".to_string() }],
                vec![],
                vec![],
            ),
            rule(
                DestinationRoutingAction::Block,
                DestinationRoutingNetwork::Both,
                vec![],
                vec![DestinationIpMatcher { kind: DestinationIpMatcherKind::GeoIp, value: "ru".to_string() }],
                vec![],
            ),
        ] {
            assert_eq!(
                evaluate(vec![blocked], target, Some("regional.example"), TransportProtocol::Tcp, None),
                DestinationEgress::Block
            );
        }
    }

    #[test]
    fn geoip_private_is_built_in_for_ipv4_and_ipv6() {
        let private = rule(
            DestinationRoutingAction::Direct,
            DestinationRoutingNetwork::Both,
            vec![],
            vec![DestinationIpMatcher { kind: DestinationIpMatcherKind::GeoIp, value: "private".to_string() }],
            vec![],
        );

        for target in [
            SocketAddr::from(([10, 1, 2, 3], 443)),
            SocketAddr::from(([100, 64, 1, 2], 443)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(0xfc000000000000000000000000000001u128)), 443),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        ] {
            assert_eq!(
                evaluate(vec![private.clone()], target, None, TransportProtocol::Tcp, None),
                DestinationEgress::Direct
            );
        }
        assert_eq!(
            evaluate(vec![private], SocketAddr::from(([8, 8, 8, 8], 443)), None, TransportProtocol::Tcp, None),
            DestinationEgress::Tunneled
        );
    }
}
