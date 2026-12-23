use super::*;

pub(super) struct ScriptedServer {
    dec: Decryptor,
    enc: Encryptor,
    read_half: tokio::io::ReadHalf<DuplexStream>,
    write_half: tokio::io::WriteHalf<DuplexStream>,
    seqs: HashMap<u32, u32>,
}

impl ScriptedServer {
    /// # Cancel safety:
    /// NOT cancel-safe: a partial segment read leaves the test carrier out of sync.
    pub(super) async fn accept_connect(&mut self) -> u32 {
        loop {
            let (meta, payload) = self.dec.read_segment(&mut self.read_half).await.expect("client segment");
            if ProtocolType::from_u8(meta[0]).expect("protocol") == ProtocolType::DataClientToServer
                && payload.is_some()
            {
                let session_id = session_id_of(&meta);
                self.data(session_id, &[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return session_id;
            }
        }
    }

    /// # Cancel safety:
    /// NOT cancel-safe: the test peer can leave a partial segment on the carrier.
    pub(super) async fn data(&mut self, session_id: u32, bytes: &[u8]) {
        server_send(&mut self.enc, &mut self.write_half, &mut self.seqs, session_id, bytes).await.expect("server data");
    }

    /// # Cancel safety:
    /// NOT cancel-safe: the test peer can leave a partial segment on the carrier.
    pub(super) async fn data_as(&mut self, protocol: ProtocolType, stamp: i64, session_id: u32, bytes: &[u8]) {
        let (prefix, suffix) = self.enc.next_padding().expect("padding");
        let payload_len = u16::try_from(bytes.len()).expect("fragment fits u16");
        self.enc
            .write_segment(
                &mut self.write_half,
                prefix,
                suffix,
                |prefix_len, suffix_len| {
                    DataAckMeta {
                        protocol,
                        session_id,
                        seq: 0,
                        unack_seq: 0,
                        window_size: 0,
                        fragment: 0,
                        prefix_len,
                        payload_len,
                        suffix_len,
                    }
                    .marshal(MinuteTimestamp::from_unix(stamp).expect("fixture clock"))
                },
                Some(bytes),
            )
            .await
            .expect("raw data segment");
    }

    /// # Cancel safety:
    /// NOT cancel-safe: a partial segment read leaves the test carrier out of sync.
    pub(super) async fn next_client_segment(&mut self) -> (ProtocolType, u32) {
        let (meta, _payload) = self.dec.read_segment(&mut self.read_half).await.expect("client segment");
        (ProtocolType::from_u8(meta[0]).expect("protocol"), session_id_of(&meta))
    }

    /// # Cancel safety:
    /// NOT cancel-safe: the test peer can leave a partial segment on the carrier.
    pub(super) async fn close_session(&mut self, session_id: u32) {
        self.close_segment(ProtocolType::CloseSessionRequest, session_id).await;
    }

    /// # Cancel safety:
    /// NOT cancel-safe: the test peer can leave a partial segment on the carrier.
    pub(super) async fn close_segment(&mut self, protocol: ProtocolType, session_id: u32) {
        let (_, suffix) = self.enc.next_padding().expect("padding");
        self.enc
            .write_segment(
                &mut self.write_half,
                0,
                suffix,
                |_prefix, suffix_len| {
                    SessionMeta { protocol, session_id, seq: 0, status_code: 0, payload_len: 0, suffix_len }
                        .marshal(MinuteTimestamp::from_unix(NOW).expect("fixture clock"))
                },
                None,
            )
            .await
            .expect("close segment");
    }
}

/// # Cancel safety:
/// cancel-safe: connect_over completes in one poll and both endpoints stay local until return.
pub(super) async fn scripted_carrier() -> (MieruMuxConnection, ScriptedServer) {
    scripted_carrier_at(MieruMux::Low).await
}

/// # Cancel safety:
/// cancel-safe: connect_over completes in one poll and both endpoints stay local until return.
pub(super) async fn scripted_carrier_at(level: MieruMux) -> (MieruMuxConnection, ScriptedServer) {
    let key = cipher::derive_key(PASSWORD.as_bytes(), USERNAME.as_bytes(), NOW).expect("fixture clock");
    let (client_side, server_side) = tokio::io::duplex(8 << 20);
    let (read_half, write_half) = tokio::io::split(server_side);
    let server = ScriptedServer {
        dec: Decryptor::new(key),
        enc: Encryptor::new(key, USERNAME.as_bytes().to_vec()),
        read_half,
        write_half,
        seqs: HashMap::new(),
    };
    let conn = MieruMuxConnection::connect_over(client_side, &config(level), Arc::new(NetworkTimeProvider::fixed(NOW)))
        .await
        .expect("carrier");
    (conn, server)
}
