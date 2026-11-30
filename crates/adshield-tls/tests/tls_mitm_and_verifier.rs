use std::{sync::Arc, time::Duration};

use adshield_tls::{
    OcspStatus, RootCaMaterial, SslExclusionPolicy, Stage2PolicyConfig, Stage2Verdict, TlsError,
    TlsMitmEngine, parse_client_hello_preview, parse_ocsp_response_status, verify_peer_async,
};
use rustls::{ServerConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[test]
fn three_layer_ca_minting_rotation_cache_and_zero_ca_default() {
    // Fresh engine MUST boot in Layer 1 zero-CA mode.
    let engine = TlsMitmEngine::new();
    assert!(!engine.is_mitm_ready());
    assert!(engine.root_ca_cert_der().is_none());
    assert!(matches!(
        engine.build_client_server_config("example.test", None, Some(b"http/1.1")),
        Err(TlsError::CaNotInitialized)
    ));

    // Layer 2: Root CA -> ephemeral 24h Intermediate CA -> dynamic leaf minting.
    let root = RootCaMaterial::generate_local_personal_ca().expect("root CA");
    assert!(!root.cert_der().is_empty());
    assert!(root.cert_pem().contains("BEGIN CERTIFICATE"));

    let inter_1 = root
        .mint_intermediate_ca(Duration::from_secs(24 * 3600))
        .expect("intermediate 1");
    assert!(!inter_1.is_expired());
    assert!(!inter_1.needs_rotation());
    assert!(inter_1.key_der_len() > 32);

    let leaf = inter_1
        .mint_leaf("app.example.test", &["api.example.test".to_owned()], 500)
        .expect("leaf cert");
    assert_eq!(
        leaf.chain_der.len(),
        2,
        "chain must contain [leaf, intermediate]"
    );

    engine.install_intermediate_ca(inter_1);
    assert!(engine.is_mitm_ready());
    assert_eq!(engine.root_ca_cert_der().as_deref(), Some(root.cert_der()));

    let srv1 = engine
        .build_client_server_config("app.example.test", None, Some(b"h2"))
        .expect("cached leaf server config");
    assert_eq!(srv1.alpn_protocols, vec![b"h2".to_vec()]);

    // Rotating CA or clearing CA immediately drops back / invalidates leaves cleanly.
    engine.clear_intermediate_ca();
    assert!(!engine.is_mitm_ready());
}

#[test]
fn ssl_exclusion_policy_handles_domains_wildcards_and_apps() {
    let policy = SslExclusionPolicy::from_rules(
        vec![
            "*.bank.example".to_owned(),
            "pinning.test".to_owned(),
            "$app=com.apple.Safari|curl".to_owned(),
        ],
        vec!["ev-override.example".to_owned()],
    );

    assert!(policy.is_excluded("login.bank.example", None));
    assert!(policy.is_excluded("bank.example", None));
    assert!(policy.is_excluded("sub.pinning.test", None));
    assert!(!policy.is_excluded("clean.example", None));
    assert!(policy.is_excluded("clean.example", Some("com.apple.Safari")));
    assert!(policy.is_excluded("clean.example", Some("/usr/bin/curl")));
    assert!(policy.always_filter_ev("sub.ev-override.example"));
}

#[test]
fn ocsp_der_status_parser_distinguishes_good_revoked_and_unknown() {
    fn synthetic_ocsp_resp(status_tag: &[u8]) -> Vec<u8> {
        // Minimal valid RFC 6960 structure:
        // OCSPResponse { responseStatus=0, [0] { ResponseBytes { OID, OCTET { BasicOCSPResponse {
        //   ResponseData { [1] responderId, GeneralizedTime, SEQUENCE { SingleResponse { CertID, status } } }
        // } } } } }
        let mut single = vec![0x30, 0x02, 0x05, 0x00]; // dummy CertID SEQUENCE
        single.extend_from_slice(status_tag);
        let single_seq = wrap_der(0x30, &single);
        let responses = wrap_der(0x30, &single_seq);

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0xA1, 0x02, 0x05, 0x00]); // responderID [1]
        tbs.extend_from_slice(&[0x18, 0x04, b'2', b'0', b'2', b'6']); // producedAt
        tbs.extend_from_slice(&responses);
        let tbs_seq = wrap_der(0x30, &tbs);
        let basic_seq = wrap_der(0x30, &tbs_seq);
        let basic_oct = wrap_der(0x04, &basic_seq);

        let mut rb = vec![0x06, 0x03, 0x2B, 0x06, 0x01]; // OID
        rb.extend_from_slice(&basic_oct);
        let rb_seq = wrap_der(0x30, &rb);
        let rb_ctx = wrap_der(0xA0, &rb_seq);

        let mut outer = vec![0x0A, 0x01, 0x00]; // successful(0)
        outer.extend_from_slice(&rb_ctx);
        wrap_der(0x30, &outer)
    }

    fn wrap_der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    assert_eq!(
        parse_ocsp_response_status(&synthetic_ocsp_resp(&[0x80, 0x00])),
        Some(OcspStatus::Good)
    );
    assert_eq!(
        parse_ocsp_response_status(&synthetic_ocsp_resp(&[0xA1, 0x02, 0x05, 0x00])),
        Some(OcspStatus::Revoked)
    );
    assert_eq!(
        parse_ocsp_response_status(&synthetic_ocsp_resp(&[0x82, 0x00])),
        Some(OcspStatus::Unknown)
    );
}

#[tokio::test]
async fn two_stage_verifier_and_lazy_acceptor_work_end_to_end_offline() {
    let upstream_root = RootCaMaterial::generate_local_personal_ca().expect("upstream root");
    let upstream_inter = upstream_root
        .mint_intermediate_ca(Duration::from_secs(3600))
        .expect("upstream inter");
    let upstream_leaf = upstream_inter
        .mint_leaf("origin.example.test", &[], 30)
        .expect("upstream leaf");

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut origin_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(StaticResolver(upstream_leaf.certified_key)));
    origin_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = origin_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut buf = [0u8; 4];
                    if tls.read_exact(&mut buf).await.is_ok() {
                        let _ = tls.write_all(b"PONG").await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });

    // Configure TlsMitmEngine trusting our test upstream root CA.
    let engine = TlsMitmEngine::new();
    engine.set_upstream_root_store(upstream_root.to_root_cert_store().unwrap());

    // 1. Valid upstream handshake populates PeerCertEvidence and passes Stage 2.
    let setup = engine
        .build_upstream_client_config(vec![b"h2".to_vec()], None, true, true)
        .unwrap();
    let evidence_slot = setup.evidence_slot;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = TlsConnector::from(setup.client_config)
        .connect(
            ServerName::try_from("origin.example.test".to_owned()).unwrap(),
            tcp,
        )
        .await
        .expect("upstream TLS connect");
    tls.write_all(b"PING").await.unwrap();
    let mut resp = [0u8; 4];
    tls.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"PONG");

    let evidence = evidence_slot
        .lock()
        .clone()
        .expect("Stage 1 must populate PeerCertEvidence");
    assert_eq!(evidence.subject_cn.as_deref(), Some("origin.example.test"));
    assert!(evidence.dns_sans.iter().any(|s| s == "origin.example.test"));

    let stage2_ok = verify_peer_async(
        &evidence,
        "origin.example.test",
        &Stage2PolicyConfig {
            allow_network_ocsp: false,
            ..Stage2PolicyConfig::default()
        },
        &engine.crlite(),
        &engine.ocsp_cache(),
    )
    .await
    .expect("stage 2 approved");
    assert_eq!(stage2_ok, Stage2Verdict::Approved);

    // 2. Enforcing CT rejects self-signed test cert lacking embedded SCTs.
    let ct_res = verify_peer_async(
        &evidence,
        "origin.example.test",
        &Stage2PolicyConfig {
            enforce_certificate_transparency: true,
            allow_network_ocsp: false,
            ..Stage2PolicyConfig::default()
        },
        &engine.crlite(),
        &engine.ocsp_cache(),
    )
    .await;
    assert!(matches!(
        ct_res,
        Err(TlsError::MissingCertificateTransparency)
    ));

    // 3. Local CRLite revocation blocks handshake right in Stage 1!
    engine.crlite().revoke_leaf_sha256(evidence.leaf_sha256);
    let revoked_setup = engine
        .build_upstream_client_config(vec![b"http/1.1".to_vec()], None, true, true)
        .unwrap();
    let tcp2 = TcpStream::connect(addr).await.unwrap();
    let revoked_conn = TlsConnector::from(revoked_setup.client_config)
        .connect(
            ServerName::try_from("origin.example.test".to_owned()).unwrap(),
            tcp2,
        )
        .await;
    assert!(
        revoked_conn.is_err(),
        "CRLite-revoked leaf cert must fail Stage 1 verification"
    );

    // 4. Verify `parse_client_hello_preview` on a real rustls ClientHello.
    let (client_end, mut server_end) = tokio::io::duplex(4096);
    let ch_setup = engine
        .build_upstream_client_config(
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            None,
            true,
            false,
        )
        .unwrap();
    let client_task = tokio::spawn(async move {
        let _ = TlsConnector::from(ch_setup.client_config)
            .connect(
                ServerName::try_from("preview.example.test".to_owned()).unwrap(),
                client_end,
            )
            .await;
    });
    let mut ch_bytes = vec![0u8; 2048];
    let n = server_end.read(&mut ch_bytes).await.unwrap();
    let preview = parse_client_hello_preview(&ch_bytes[..n]).expect("valid ClientHello preview");
    assert_eq!(preview.sni.as_deref(), Some("preview.example.test"));
    assert_eq!(preview.alpns, vec!["h2".to_owned(), "http/1.1".to_owned()]);
    assert!(preview.sni_hostname_range.is_some());
    assert!(preview.sni_extension_offset.is_some());
    drop(server_end);
    let _ = client_task.await;
    srv.abort();
}

#[test]
fn parse_client_hello_preview_extracts_sni_and_alpn_from_pq_client_hello_over_1600_bytes() {
    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    ch_body.extend_from_slice(&[0x33; 32]); // random
    ch_body.push(32); // 32-byte legacy session id
    ch_body.extend_from_slice(&[0x44; 32]);
    ch_body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]); // ciphers
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression

    // Build extensions with a 1,500-byte PQ `key_share` (0x0033) BEFORE SNI & ALPN.
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x33]);
    exts.extend_from_slice(&1500u16.to_be_bytes());
    exts.resize(exts.len() + 1500, 0x5A);

    let host = b"pq-mlkem768.example.test";
    exts.extend_from_slice(&[0x00, 0x00]); // SNI
    exts.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
    exts.extend_from_slice(host);

    // ALPN: ["h2", "http/1.1"]
    let alpn_list: &[u8] = &[
        2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ];
    exts.extend_from_slice(&[0x00, 0x10]);
    exts.extend_from_slice(&((2 + alpn_list.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
    exts.extend_from_slice(alpn_list);

    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut hs = vec![
        0x01,
        ((ch_body.len() >> 16) & 0xFF) as u8,
        ((ch_body.len() >> 8) & 0xFF) as u8,
        (ch_body.len() & 0xFF) as u8,
    ];
    hs.extend_from_slice(&ch_body);

    let mut record = vec![
        0x16,
        0x03,
        0x01,
        ((hs.len() >> 8) & 0xFF) as u8,
        (hs.len() & 0xFF) as u8,
    ];
    record.extend_from_slice(&hs);
    assert!(record.len() > 1600, "PQ ClientHello should exceed 1.6 KiB");

    let preview = parse_client_hello_preview(&record).expect("PQ ClientHello preview");
    assert_eq!(preview.sni.as_deref(), Some("pq-mlkem768.example.test"));
    assert_eq!(preview.alpns, vec!["h2".to_owned(), "http/1.1".to_owned()]);
    let (s, e) = preview.sni_hostname_range.expect("SNI byte range");
    assert_eq!(&record[s..e], host);
    let ext_off = preview.sni_extension_offset.expect("SNI ext offset");
    assert_eq!(&record[ext_off..ext_off + 2], &[0x00, 0x00]);
}

#[derive(Debug)]
struct StaticResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for StaticResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}
