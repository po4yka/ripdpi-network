pub(in crate::runtime::state) use ripdpi_proxy_runtime_adapter::model::session::{
    SocketType, UdpPayloadClassifier, UdpPayloadInfo, classify_udp_payload_with as runtime_classify_udp_payload,
};
pub(in crate::runtime::state) use ripdpi_proxy_runtime_adapter::model::socks::{
    ParsedSocks5UdpPacket, UdpPacketParser,
    parse_socks5_udp_packet_with_host_from_parser as runtime_parse_socks5_udp_packet_with_host,
};
#[cfg(test)]
pub(in crate::runtime::state) use ripdpi_proxy_runtime_adapter::model::socks::{
    encode_socks5_udp_packet, parse_socks5_udp_packet_with as runtime_parse_socks5_udp_packet,
};
