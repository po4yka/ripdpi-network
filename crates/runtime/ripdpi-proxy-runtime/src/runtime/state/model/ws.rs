pub(in crate::runtime) use ripdpi_ws_transport_port::{
    MtprotoSeedClassification as WsSeedClassification, TelegramDc as RuntimeTelegramDc,
    WsTunnelConfig as RuntimeWsTunnelConfig,
};

#[cfg(test)]
mod tests {
    use super::RuntimeTelegramDc;
    use local_network_fixture::{FixtureConfig, FixtureStack};
    use ripdpi_proxy_runtime_adapter::model::config::ws_tunnel_config_with;
    use ripdpi_proxy_runtime_adapter::model::config::{RuntimeConfig, WsTunnelMode, ws_tunnel_settings};
    use ripdpi_proxy_runtime_adapter::model::proxy_config::{ProxyEncryptedDnsContext, ProxyRuntimeContext};
    use ripdpi_proxy_runtime_adapter::ws_bootstrap::{should_tunnel_fallback_with, should_tunnel_first_with};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    #[test]
    fn ws_tunnel_modes_select_known_telegram_targets() {
        let target = SocketAddr::from((Ipv4Addr::new(149, 154, 167, 91), 443));
        let ipv6_target = SocketAddr::new("2001:67c:4e8::1".parse::<IpAddr>().expect("parse Telegram v6"), 443);
        let unrelated = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443));

        let mut config = RuntimeConfig::default();
        config.adaptive.ws_tunnel_mode = WsTunnelMode::Always;
        let always = ws_tunnel_settings(&config);
        assert_eq!(should_tunnel_first_with(target, &always), Some(RuntimeTelegramDc::production(4)));
        assert_eq!(should_tunnel_first_with(ipv6_target, &always), Some(RuntimeTelegramDc::production(2)));
        assert_eq!(should_tunnel_first_with(unrelated, &always), None);
        assert_eq!(should_tunnel_fallback_with(target, &always), None);

        config.adaptive.ws_tunnel_mode = WsTunnelMode::Fallback;
        let fallback = ws_tunnel_settings(&config);
        assert_eq!(should_tunnel_fallback_with(target, &fallback), Some(RuntimeTelegramDc::production(4)));
        assert_eq!(should_tunnel_fallback_with(ipv6_target, &fallback), Some(RuntimeTelegramDc::production(2)));
        assert_eq!(should_tunnel_fallback_with(unrelated, &fallback), None);
        assert_eq!(should_tunnel_first_with(target, &fallback), None);
    }

    #[test]
    fn ws_tunnel_config_and_dc_helpers_project_adapter_values() {
        let resolved = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let mut config = RuntimeConfig::default();
        config.adaptive.ws_tunnel_fake_sni = Some("kws2.web.telegram.org".to_string());
        config.timeouts.connect_timeout_ms = 1_250;
        let settings = ws_tunnel_settings(&config);

        let ws_config = ws_tunnel_config_with(&settings, Some(resolved));
        assert_eq!(ws_config.resolved_addr, Some(resolved));
        assert_eq!(ws_config.connect_timeout, Some(Duration::from_millis(1_250)));
        let dc = RuntimeTelegramDc::from_raw(10_002).expect("test dc");
        assert_eq!(dc.raw(), 10_002);
        assert_eq!(dc.number(), 2);
        assert!(format!("{:?}", dc.class()).contains("Test"));
        assert_eq!(RuntimeTelegramDc::production(2).raw(), 2);
    }

    #[test]
    fn encrypted_dns_ws_helpers_use_runtime_context() {
        let fixture = FixtureStack::start(dynamic_fixture_config()).expect("start fixture");
        let runtime_context = fixture_runtime_context(fixture.manifest().dns_http_port);

        let host_addr = ripdpi_proxy_runtime_adapter::ws_bootstrap::resolve_host_via_encrypted_dns(
            "kws2.web.telegram.org",
            Some(&runtime_context),
            None,
            true,
        )
        .expect("fallback host addr");
        let state =
            crate::runtime::state::RuntimeState::test_with_context(RuntimeConfig::default(), Some(runtime_context));
        let answers =
            state.control.encrypted_dns_ip_answers_for_host("kws2.web.telegram.org").expect("fallback dns answers");
        let tunnel_addr =
            state.resolve_ws_tunnel_addr(RuntimeTelegramDc::production(2), &|| false).expect("fallback bootstrap addr");

        assert_eq!(host_addr.port(), 0);
        assert!(!answers.answers.is_empty());
        assert_eq!(tunnel_addr.port(), 443);
    }

    fn fixture_runtime_context(dns_http_port: u16) -> ProxyRuntimeContext {
        ProxyRuntimeContext {
            encrypted_dns: Some(ProxyEncryptedDnsContext {
                resolver_id: Some("fixture-doh".to_string()),
                protocol: "doh".to_string(),
                host: "127.0.0.1".to_string(),
                port: dns_http_port,
                tls_server_name: None,
                bootstrap_ips: vec!["127.0.0.1".to_string()],
                doh_url: Some(format!("http://127.0.0.1:{dns_http_port}/dns-query")),
                dnscrypt_provider_name: None,
                dnscrypt_public_key: None,
            }),
            protect_path: None,
            preferred_edges: std::collections::BTreeMap::default(),
            direct_path_capabilities: Vec::new(),
            morph_policy: None,
            connection_concurrency: None,
            strategy_chain_yaml: None,
            lua_script_base_dir: None,
        }
    }

    fn dynamic_fixture_config() -> FixtureConfig {
        FixtureConfig {
            tcp_echo_port: 0,
            udp_echo_port: 0,
            tls_echo_port: 0,
            dns_udp_port: 0,
            dns_http_port: 0,
            dns_dot_port: 0,
            dns_dnscrypt_port: 0,
            dns_doq_port: 0,
            dns_odoh_proxy_port: 0,
            dns_odoh_target_port: 0,
            socks5_port: 0,
            control_port: 0,
            ..FixtureConfig::default()
        }
    }
}
