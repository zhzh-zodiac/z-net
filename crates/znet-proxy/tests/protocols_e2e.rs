//! Phase P3 协议的 loopback 端到端测试。
//!
//! 每个测试都起一个**真实的服务端**（回环 TCP / TLS），客户端经
//! `OsTransport` 建连，验证完整握手与回显：
//!
//! - `ss`：SIP004 AEAD 分块（salt → 长度块 → 载荷块），三种密码各跑一遍；
//! - `trojan`：TLS + `hex(SHA224(pw))\r\n` + CMD + SOCKS5 地址 + `\r\n`；
//! - `vmess`：AEAD 首包（EAuID / ALength / Nonce / AHeader）+ 响应头校验 + 分块；
//! - `hysteria2`：配置面（ALPN、obfs 显式拒绝、空密码校验）。
//!
//! UDP tests exercise local peers and validate datagram framing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use znet_core::{Endpoint, Hysteria2Outbound, ShadowsocksOutbound, Target};
use znet_proxy::hysteria2::Hysteria2Client;
use znet_proxy::ss::{ChunkOpener, ChunkSealer, CipherMethod, SsClient};
use znet_proxy::trojan::{password_hash_hex, TrojanClient};
use znet_proxy::vless::{self, VlessClient};
use znet_proxy::vmess::{cmd_key, kdf, make_nonce, parse_uuid, BodyCipher, VmessCipher, VmessClient};
use znet_transport::{Datagram, OsTransport, StreamConn, Transport};

fn transport() -> Arc<dyn Transport> {
    Arc::new(OsTransport::new())
}

async fn read_exact_len(conn: &mut dyn StreamConn, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        let n = conn.read(&mut buf[filled..]).await.expect("read");
        assert_ne!(n, 0, "unexpected EOF while reading {len} bytes");
        filled += n;
    }
    buf
}

// ================================================================== Shadowsocks

/// 起一个 SS 服务端：解目标地址，随后把所有收到的块原样回显。
async fn start_ss_server(method: CipherMethod, password: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let mut conn = stream;
                let master = method.master_key(password).expect("master key");
                let salt = read_dyn(&mut conn, method.salt_len()).await;
                let mut opener =
                    ChunkOpener::new(method, &master, &salt).expect("server opener");

                // 第一块是目标地址，读掉即可。
                let _target = {
                    let len_block = read_dyn(&mut conn, 2 + 16).await;
                    let len_plain = opener.open_chunk_part(&len_block).expect("len open");
                    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                    let payload = read_dyn(&mut conn, len + 16).await;
                    opener.open_payload_part(&payload).expect("addr open")
                };

                let mut sealer =
                    ChunkSealer::new(method, &master).expect("server sealer");
                // 之后的数据块回显。
                loop {
                    let len_block = read_dyn(&mut conn, 2 + 16).await;
                    if len_block.is_empty() {
                        break;
                    }
                    let len_plain = match opener.open_chunk_part(&len_block) {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                    let payload = read_dyn(&mut conn, len + 16).await;
                    let Ok(plain) = opener.open_payload_part(&payload) else {
                        break;
                    };
                    let sealed = sealer.seal_chunk(&plain).expect("server seal");
                    if conn.write_all(&sealed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// 读满 `len` 字节；EOF 时返回已读到的部分（用于让服务端优雅退出）。
async fn read_dyn(conn: &mut tokio::net::TcpStream, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match conn.read(&mut buf[filled..]).await {
            Ok(0) => return buf[..filled].to_vec(),
            Ok(n) => filled += n,
            Err(_) => return buf[..filled].to_vec(),
        }
    }
    buf
}

async fn ss_echo_roundtrip(method: CipherMethod, cipher_name: &str) {
    let addr = start_ss_server(method, "ss-e2e-password").await;
    let client = SsClient::new(
        transport(),
        Endpoint::direct(addr),
        cipher_name,
        "ss-e2e-password",
    )
    .expect("ss client");

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut conn = client
            .connect(&Target::domain("echo.example", 80).unwrap())
            .await
            .expect("ss connect");
        conn.write_all(b"hello-shadowsocks").await.expect("write");
        let echo = read_exact_len(&mut *conn, 17).await;
        assert_eq!(&echo, b"hello-shadowsocks");
    })
    .await;
    result.expect("ss e2e timed out");
}

#[tokio::test]
async fn ss_aes128_gcm_loopback_echo() {
    ss_echo_roundtrip(CipherMethod::Aes128Gcm, "aes-128-gcm").await;
}

#[tokio::test]
async fn ss_aes256_gcm_loopback_echo() {
    ss_echo_roundtrip(CipherMethod::Aes256Gcm, "aes-256-gcm").await;
}

#[tokio::test]
async fn ss_chacha20_loopback_echo() {
    ss_echo_roundtrip(CipherMethod::ChaCha20IetfPoly1305, "chacha20-ietf-poly1305").await;
}

#[tokio::test]
async fn ss_outbound_builds_from_config() {
    let outbound = ShadowsocksOutbound::new(
        "node",
        Endpoint::loopback(8388),
        "aes-128-gcm",
        "pw",
    );
    let client = SsClient::from_outbound(transport(), &outbound).expect("ss from outbound");
    assert_eq!(client.method(), CipherMethod::Aes128Gcm);

    // 不支持的密码必须显式报错（而不是悄悄降级）。
    let bad = ShadowsocksOutbound::new("node", Endpoint::loopback(8388), "rc4-md5", "pw");
    assert!(SsClient::from_outbound(transport(), &bad).is_err());
}

// ================================================================== Trojan

async fn self_signed_acceptor() -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("self-signed cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server cert");
    TlsAcceptor::from(Arc::new(config))
}

async fn start_trojan_server(password: &'static str) -> SocketAddr {
    let acceptor = self_signed_acceptor().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let expected_hash = password_hash_hex(password);
    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let expected_hash = expected_hash.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = vec![0u8; 56 + 2 + 1];
                if tls.read_exact(&mut head).await.is_err() {
                    return;
                }
                assert_eq!(&head[..56], expected_hash.as_bytes(), "password hash");
                assert_eq!(&head[56..58], b"\r\n");
                assert_eq!(head[58], 0x01, "CMD_CONNECT");
                let atyp = {
                    let mut b = [0u8; 1];
                    if tls.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    b[0]
                };
                let addr_len = match atyp {
                    0x01 => 4,
                    0x04 => 16,
                    0x03 => {
                        let mut l = [0u8; 1];
                        if tls.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        l[0] as usize
                    }
                    _ => return,
                };
                let mut skip = vec![0u8; addr_len + 2 + 2];
                if tls.read_exact(&mut skip).await.is_err() {
                    return;
                }
                // 回显后续数据。
                let mut buf = vec![0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn trojan_tls_handshake_and_echo() {
    let addr = start_trojan_server("trojan-e2e-password").await;
    let client = TrojanClient::new(
        transport(),
        Endpoint::direct(addr),
        "trojan-e2e-password",
    )
    .with_sni("localhost")
    .with_skip_cert_verify(true);

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut conn = client
            .connect(&Target::domain("echo.example", 443).unwrap())
            .await
            .expect("trojan connect");
        conn.write_all(b"hello-trojan").await.expect("write");
        let echo = read_exact_len(&mut *conn, 12).await;
        assert_eq!(&echo, b"hello-trojan");
    })
    .await;
    result.expect("trojan e2e timed out");
}

#[tokio::test]
async fn trojan_rejects_empty_password() {
    let client = TrojanClient::new(transport(), Endpoint::loopback(443), "");
    let err = match client.connect(&Target::domain("x.example", 443).unwrap()).await {
        Ok(_) => panic!("empty password must be rejected"),
        Err(err) => err,
    };
    assert!(format!("{err}").to_lowercase().contains("password"));
}

// ================================================================== VMess

const VMESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// 起一个 VMess 服务端：解 AEAD 首包，回一段合法响应，再回显请求体。
async fn start_vmess_server(udp_target: Option<Vec<u8>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let uuid = parse_uuid(VMESS_UUID).expect("uuid");
    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let udp_target = udp_target.clone();
            tokio::spawn(async move {
                let mut tcp = stream;
                // EAuID(16) + ALength(18) + Nonce(8)
                let head = read_dyn(&mut tcp, 16 + 18 + 8).await;
                if head.len() < 42 {
                    return;
                }
                let auth_id = &head[..16];
                let enc_len = &head[16..34];
                let nonce = &head[34..42];

                let key = cmd_key(&uuid);
                let len_key = take16(&kdf(&key, "VMess Header AEAD Key_Length", &[auth_id, nonce]));
                let len_nonce =
                    take12(&kdf(&key, "VMess Header AEAD Nonce_Length", &[auth_id, nonce]));
                let len_plain = match gcm_open(&len_key, &len_nonce, auth_id, enc_len) {
                    Ok(v) => v,
                    Err(_) => return,
                };
                let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

                let enc_header = read_dyn(&mut tcp, header_len + 16).await;
                if enc_header.len() != header_len + 16 {
                    return;
                }
                let hdr_key = take16(&kdf(&key, "VMess Header AEAD Key", &[auth_id, nonce]));
                let hdr_nonce = take12(&kdf(&key, "VMess Header AEAD Nonce", &[auth_id, nonce]));
                let header = match gcm_open(&hdr_key, &hdr_nonce, auth_id, &enc_header) {
                    Ok(v) => v,
                    Err(_) => return,
                };
                assert_eq!(header[0], 0x01, "vmess version");
                assert_eq!(header[34], 0x01, "option = chunked stream");

                if let Some(expected_target) = &udp_target {
                    assert_eq!(header[37], 2);
                    assert_eq!(&header[38..38 + expected_target.len()], expected_target);
                } else {
                    assert_eq!(header[37], 1);
                }

                // 响应方向密钥由请求密钥 SHA256 派生。
                let body_key = &header[17..33];
                let body_iv = &header[1..17];
                let v = header[33];
                let resp_key = sha16(body_key);
                let resp_iv = sha16(body_iv);

                let len_key = take16(&kdf(&resp_key, "AEAD Resp Header Len Key", &[]));
                let len_nonce = take12(&kdf(&resp_iv, "AEAD Resp Header Len IV", &[]));
                let mut response = Vec::new();
                // 响应头长度段：明文是 2 字节的「头部长度」。
                let enc_len = BodyCipher::Aes128Gcm(len_key)
                    .seal(&len_nonce, &1u16.to_be_bytes())
                    .expect("seal response len");
                response.extend_from_slice(&enc_len);
                let hdr_key = take16(&kdf(&resp_key, "AEAD Resp Header Key", &[]));
                let hdr_nonce = take12(&kdf(&resp_iv, "AEAD Resp Header IV", &[]));
                let enc_hdr = BodyCipher::Aes128Gcm(hdr_key)
                    .seal(&hdr_nonce, &[v])
                    .expect("seal response header");
                response.extend_from_slice(&enc_hdr);

                let cipher = BodyCipher::new(VmessCipher::Aes128Gcm, &resp_key);
                if udp_target.is_some() {
                    let request_cipher = BodyCipher::Aes128Gcm(take16(body_key));
                    let request_iv = take16(body_iv);
                    for (counter, expected) in VMESS_UDP_PAYLOADS.iter().enumerate() {
                        let len = tcp.read_u16().await.unwrap() as usize;
                        let request = read_dyn(&mut tcp, len).await;
                        let nonce = make_nonce(&request_iv, counter as u16);
                        let payload = request_cipher.open(&nonce, &request).unwrap();
                        assert_eq!(&payload, expected);
                        let nonce = make_nonce(&resp_iv, counter as u16);
                        let sealed = cipher.seal(&nonce, &payload).unwrap();
                        response.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                        response.extend_from_slice(&sealed);
                    }
                    let nonce = make_nonce(&resp_iv, VMESS_UDP_PAYLOADS.len() as u16);
                    let eof = cipher.seal(&nonce, b"").unwrap();
                    response.extend_from_slice(&(eof.len() as u16).to_be_bytes());
                    response.extend_from_slice(&eof);
                } else {
                    let sealed = cipher.seal(&make_nonce(&resp_iv, 0), b"vmess-ok").unwrap();
                    response.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                    response.extend_from_slice(&sealed);
                }
                if tcp.write_all(&response).await.is_err() {
                    return;
                }
                // 保持连接到客户端读完为止。
                let mut sink = vec![0u8; 1024];
                let _ = tcp.read(&mut sink).await;
            });
        }
    });
    addr
}

fn take16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[..16]);
    out
}

/// VMess 首包用 AES-128-GCM 且以 EAuID 作为 AD，`BodyCipher` 不接受 AD，
/// 因此这里直接调 aes-gcm。
fn gcm_open(key: &[u8; 16], nonce: &[u8; 12], ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes128Gcm::new(key.into());
    cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .map_err(|_| ())
}

fn take12(bytes: &[u8]) -> [u8; 12] {
    let mut out = [0u8; 12];
    out.copy_from_slice(&bytes[..12]);
    out
}

fn sha16(input: &[u8]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(input)[..16]);
    out
}

#[tokio::test]
async fn vmess_aead_handshake_and_response_framing() {
    let addr = start_vmess_server(None).await;
    let client = VmessClient::new(
        transport(),
        Endpoint::direct(addr),
        VMESS_UUID,
        "auto",
    )
    .expect("vmess client");

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut conn = client
            .connect(&Target::domain("echo.example", 443).unwrap())
            .await
            .expect("vmess connect");
        // 首包随首次写发出；服务端据此解出头部并回响应。
        conn.write_all(b"ping").await.expect("write");
        let body = read_exact_len(&mut *conn, 8).await;
        assert_eq!(&body, b"vmess-ok");
    })
    .await;
    result.expect("vmess e2e timed out");
}

#[tokio::test]
async fn vmess_rejects_unsupported_security_and_bad_uuid() {
    let err = match VmessClient::new(transport(), Endpoint::loopback(443), VMESS_UUID, "aes-256-gcm") {
        Ok(_) => panic!("unsupported security must be rejected"),
        Err(err) => err,
    };
    assert!(format!("{err}").to_lowercase().contains("vmess security"));

    assert!(VmessClient::new(transport(), Endpoint::loopback(443), "not-a-uuid", "auto").is_err());
}

// ================================================================== Hysteria 2

#[tokio::test]
async fn hysteria2_config_and_preconditions() {
    let outbound = Hysteria2Outbound::new("node", Endpoint::loopback(443), "hy2-password");
    let client = Hysteria2Client::from_outbound(transport(), &outbound);
    assert!(client.describe().contains("sni=<auto>"));

    // 空密码必须在建连前被拒绝。
    let empty = Hysteria2Client::from_outbound(
        transport(),
        &Hysteria2Outbound::new("node", Endpoint::loopback(443), ""),
    );
    let err = match empty.connect(&Target::domain("x.example", 443).unwrap()).await {
        Ok(_) => panic!("empty password must be rejected"),
        Err(err) => err,
    };
    assert!(format!("{err}").to_lowercase().contains("password"));

    // obfs 未接入时必须显式拒绝，不能静默降级成明文 QUIC。
    let mut obfs = Hysteria2Outbound::new("node", Endpoint::loopback(443), "pw");
    obfs.obfs = Some("salamander".into());
    obfs.obfs_password = Some("obfs-pw".into());
    let client = Hysteria2Client::from_outbound(transport(), &obfs);
    let err = match client.connect(&Target::domain("x.example", 443).unwrap()).await {
        Ok(_) => panic!("obfs must be rejected"),
        Err(err) => err,
    };
    assert!(matches!(err, znet_core::NetError::Unsupported(_)));
}const VMESS_UDP_PAYLOADS: &[&[u8]] = &[b"first packet", b"second", b"x", b"last"];
const UDP_PAYLOADS: &[&[u8]] = &[b"first packet", b"", b"last"];

#[tokio::test]
async fn vmess_udp_preserves_chunk_boundaries() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let logical = "192.0.2.7:53".parse().unwrap();
        let dst = Endpoint::direct(logical);
        let mut domain_wire = vec![0, 53, 2, 11];
        domain_wire.extend_from_slice(b"example.org");
        for (target, wire) in [
            (Target::domain("example.org", 53).unwrap(), domain_wire),
            (Target::Ip(logical), vec![0, 53, 1, 192, 0, 2, 7]),
        ] {
            let addr = start_vmess_server(Some(wire)).await;
            let client = VmessClient::new(
                transport(),
                Endpoint::direct(addr),
                VMESS_UUID,
                "aes-128-gcm",
            )
            .unwrap();
            let mut udp = client.connect_udp(&target, logical).await.unwrap();
            assert_eq!(udp.send_to(b"", dst).await.unwrap(), 0);
            assert!(udp.send_to(&vec![0; 1 << 14], dst).await.is_err());
            for payload in VMESS_UDP_PAYLOADS {
                assert_eq!(udp.send_to(payload, dst).await.unwrap(), payload.len());
            }
            // A short receive buffer consumes exactly one chunk.
            assert!(udp.recv_from(&mut [0; 2]).await.is_err());
            let mut buf = [0; 128];
            for &payload in &VMESS_UDP_PAYLOADS[1..] {
                let (len, source) = udp.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, dst);
                assert_eq!(&buf[..len], payload);
            }
            assert_eq!(
                udp.recv_from(&mut buf).await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof,
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn trojan_udp_tls_loopback() {
    const PASSWORD: &str = "trojan-udp-password";
    tokio::time::timeout(Duration::from_secs(5), async {
        let logical = "192.0.2.7:53".parse().unwrap();
        let dst = Endpoint::direct(logical);
        let mut domain_wire = vec![3, 11];
        domain_wire.extend_from_slice(b"example.org");
        domain_wire.extend_from_slice(&[0, 53]);
        for (target, address) in [
            (Target::domain("example.org", 53).unwrap(), domain_wire),
            (Target::Ip(logical), vec![1, 192, 0, 2, 7, 0, 53]),
        ] {
            let acceptor = self_signed_acceptor().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (partial_sent, partial_ready) = tokio::sync::oneshot::channel();
            let (resume_send, resume_ready) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut expected = password_hash_hex(PASSWORD).into_bytes();
                expected.extend_from_slice(b"\r\n\x03");
                expected.extend_from_slice(&address);
                expected.extend_from_slice(b"\r\n");
                let mut actual = vec![0; expected.len()];
                stream.read_exact(&mut actual).await.unwrap();
                assert_eq!(actual, expected);
                let mut response = Vec::new();
                for payload in UDP_PAYLOADS {
                    let mut frame = address.clone();
                    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(payload);
                    let mut actual = vec![0; frame.len()];
                    stream.read_exact(&mut actual).await.unwrap();
                    assert_eq!(actual, frame);
                    response.extend_from_slice(&frame);
                }
                stream.write_all(&response[..2]).await.unwrap();
                partial_sent.send(()).unwrap();
                resume_ready.await.unwrap();
                stream.write_all(&response[2..]).await.unwrap();
            });
            let client = TrojanClient::new(transport(), Endpoint::direct(addr), PASSWORD)
                .with_skip_cert_verify(true);
            let mut udp = client.connect_udp(&target, logical).await.unwrap();
            for payload in UDP_PAYLOADS {
                assert_eq!(udp.send_to(payload, dst).await.unwrap(), payload.len());
            }
            partial_ready.await.unwrap();
            let mut buf = [0; 128];
            assert!(
                tokio::time::timeout(Duration::from_millis(20), udp.recv_from(&mut buf))
                    .await
                    .is_err()
            );
            resume_send.send(()).unwrap();
            for &payload in UDP_PAYLOADS {
                let (len, source) = udp.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, dst);
                assert_eq!(&buf[..len], payload);
            }
            server.await.unwrap();
        }
    })
    .await
    .unwrap();
}

// ================================================================== VLESS

const VLESS_UUID: &str = "0cba6bad-7533-4a49-a150-819f5880b098";

async fn read_vless_request_header<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
) -> (Vec<u8>, Vec<u8>, u8, u16) {
    let mut head = [0u8; 18];
    s.read_exact(&mut head).await.expect("vless head");
    assert_eq!(head[0], 0x00, "vless version");
    let uuid = head[1..17].to_vec();
    let addons_len = head[17] as usize;
    let mut addons = vec![0u8; addons_len];
    if addons_len > 0 {
        s.read_exact(&mut addons).await.expect("vless addons");
    }
    let mut cmd_port_atyp = [0u8; 4];
    s.read_exact(&mut cmd_port_atyp).await.expect("cmd/port/atyp");
    let cmd = cmd_port_atyp[0];
    let port = u16::from_be_bytes([cmd_port_atyp[1], cmd_port_atyp[2]]);
    let addr_len = match cmd_port_atyp[3] {
        0x01 => 4,
        0x03 => 16,
        0x02 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.expect("domain len");
            l[0] as usize
        }
        other => panic!("unexpected vless atyp {other}"),
    };
    let mut addr = vec![0u8; addr_len];
    s.read_exact(&mut addr).await.expect("vless addr");
    (uuid, addons, cmd, port)
}

#[tokio::test]
async fn vless_plain_tcp_echo() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_uuid = vless::parse_uuid(VLESS_UUID).unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (uuid, addons, cmd, port) = read_vless_request_header(&mut stream).await;
        assert_eq!(uuid, expected_uuid);
        assert!(addons.is_empty());
        assert_eq!(cmd, vless::CMD_TCP);
        assert_eq!(port, 80);

        let mut payload = [0u8; 11];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"hello-vless");

        // VLESS v0 response header [0x00, 0x00] + echoed payload
        stream.write_all(&[0x00, 0x00]).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });

    let client = VlessClient::new(transport(), Endpoint::direct(addr), VLESS_UUID);
    let mut conn = client
        .connect(&Target::domain("example.com", 80).unwrap())
        .await
        .unwrap();
    conn.write_all(b"hello-vless").await.unwrap();
    let reply = read_exact_len(conn.as_mut(), 11).await;
    assert_eq!(&reply, b"hello-vless");
    server.await.unwrap();
}

#[tokio::test]
async fn vless_vision_tls_and_direct_splice() {
    let acceptor = self_signed_acceptor().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_uuid = vless::parse_uuid(VLESS_UUID).unwrap();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let (uuid, addons, cmd, port) = read_vless_request_header(&mut tls).await;
        assert_eq!(uuid, expected_uuid);
        assert_eq!(addons, b"\x0a\x10xtls-rprx-vision");
        assert_eq!(cmd, vless::CMD_TCP);
        assert_eq!(port, 443);

        // 读取客户端首帧 Vision 填充包：[UUID(16)][cmd(1)][content_len(2)][pad_len(2)][content][pad]
        let mut frame_uuid = [0u8; 16];
        tls.read_exact(&mut frame_uuid).await.unwrap();
        assert_eq!(frame_uuid, expected_uuid);
        let mut frame_hdr = [0u8; 5];
        tls.read_exact(&mut frame_hdr).await.unwrap();
        let content_len = u16::from_be_bytes([frame_hdr[1], frame_hdr[2]]) as usize;
        let pad_len = u16::from_be_bytes([frame_hdr[3], frame_hdr[4]]) as usize;
        let mut content = vec![0u8; content_len];
        tls.read_exact(&mut content).await.unwrap();
        let mut pad = vec![0u8; pad_len];
        tls.read_exact(&mut pad).await.unwrap();
        assert_eq!(&content, b"ping-vision");

        // 服务端返回：VLESS 响应头 + Vision DIRECT 帧（0x02）+ 切裸 TCP 直写后续字节。
        let mut resp = vec![0x00, 0x00];
        resp.extend_from_slice(&expected_uuid);
        resp.push(0x02); // VISION_CMD_DIRECT
        resp.extend_from_slice(&6u16.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(b"part1:");
        resp.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        // 分别在 UUID、帧头、内容、填充中切分 TLS 记录。
        for record in resp.chunks(4) {
            tls.write_all(record).await.unwrap();
            tls.flush().await.unwrap();
        }

        // 取出底层裸 TCP，直接发未经过外层 TLS 的后续字节，验证读侧无缝切换。
        let (mut raw_tcp, _) = tls.into_inner();
        raw_tcp.write_all(b"part2-direct").await.unwrap();
        raw_tcp.flush().await.unwrap();
    });

    let client = VlessClient::new(transport(), Endpoint::direct(addr), VLESS_UUID)
        .with_tls(true)
        .with_sni("localhost")
        .with_skip_cert_verify(true)
        .with_flow(vless::FLOW_VISION);
    let mut conn = client
        .connect(&Target::domain("example.com", 443).unwrap())
        .await
        .unwrap();
    conn.write_all(b"ping-vision").await.unwrap();
    let reply = read_exact_len(conn.as_mut(), 18).await;
    assert_eq!(&reply, b"part1:part2-direct");
    server.await.unwrap();
}

#[tokio::test]
async fn vless_udp_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_uuid = vless::parse_uuid(VLESS_UUID).unwrap();
    let logical: SocketAddr = "192.0.2.9:53".parse().unwrap();
    let dst = Endpoint::direct(logical);

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (uuid, addons, cmd, port) = read_vless_request_header(&mut stream).await;
        assert_eq!(uuid, expected_uuid);
        assert!(addons.is_empty());
        assert_eq!(cmd, vless::CMD_UDP);
        assert_eq!(port, 53);

        stream.write_all(&[0x00, 0x00]).await.unwrap();
        for payload in [b"q1".as_slice(), b"query-two".as_slice()] {
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let len = usize::from(u16::from_be_bytes(len_buf));
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(body, payload);
            stream.write_all(&len_buf).await.unwrap();
            stream.write_all(&body).await.unwrap();
        }
    });

    let client = VlessClient::new(transport(), Endpoint::direct(addr), VLESS_UUID);
    let mut udp = client
        .connect_udp(&Target::Ip(logical), logical)
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    for payload in [b"q1".as_slice(), b"query-two".as_slice()] {
        assert_eq!(udp.send_to(payload, dst).await.unwrap(), payload.len());
        let (n, src) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(src, dst);
        assert_eq!(&buf[..n], payload);
    }
    server.await.unwrap();
}

/// 手工联调测试：通过环境变量 `ZNET_LIVE_VLESS_ADDR` / `ZNET_LIVE_VLESS_UUID` / `ZNET_LIVE_VLESS_SNI`
/// 验证真实 VLESS (`xtls-rprx-vision`) 节点的 HTTP 204 与 HTTPS (TLS 1.3) 端到端连通性。
#[tokio::test]
#[ignore]
async fn vless_vision_live_smoke() {
    let addr: SocketAddr = std::env::var("ZNET_LIVE_VLESS_ADDR")
        .expect("set ZNET_LIVE_VLESS_ADDR=ip:port")
        .parse()
        .expect("valid socket addr");
    let uuid = std::env::var("ZNET_LIVE_VLESS_UUID").expect("set ZNET_LIVE_VLESS_UUID");
    let sni = std::env::var("ZNET_LIVE_VLESS_SNI").expect("set ZNET_LIVE_VLESS_SNI");

    let client = VlessClient::new(transport(), Endpoint::direct(addr), uuid)
        .with_tls(true)
        .with_sni(sni)
        .with_skip_cert_verify(true)
        .with_flow(vless::FLOW_VISION);

    // 1. Plain HTTP 204
    let mut http_conn = client
        .connect(&Target::domain("www.gstatic.com", 80).unwrap())
        .await
        .expect("connect HTTP");
    http_conn
        .write_all(b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")
        .await
        .expect("write HTTP");
    let mut buf = [0u8; 512];
    let n = http_conn.read(&mut buf).await.expect("read HTTP");
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(head.contains("204"), "unexpected HTTP response: {head}");

    // 2. HTTPS (inner TLS 1.3 -> triggers server VISION_CMD_DIRECT splice)
    let tls_cfg = znet_proxy::tls::client_config(false, &[]).expect("tls cfg");
    let raw_https = client
        .connect(&Target::domain("www.google.com", 443).unwrap())
        .await
        .expect("connect HTTPS");
    let (tls_side, bridge_side) = tokio::io::duplex(64 * 1024);
    let (mut r, mut w) = raw_https.split_conn().expect("split");
    let (mut brx, mut btx) = tokio::io::split(bridge_side);
    tokio::spawn(async move {
        let mut b = [0u8; 16 * 1024];
        while let Ok(n) = r.read(&mut b).await {
            if n == 0 || btx.write_all(&b[..n]).await.is_err() {
                break;
            }
        }
        let _ = btx.shutdown().await;
    });
    tokio::spawn(async move {
        let mut b = [0u8; 16 * 1024];
        while let Ok(n) = brx.read(&mut b).await {
            if n == 0 || w.write_all(&b[..n]).await.is_err() {
                break;
            }
        }
        let _ = w.shutdown().await;
    });
    let server_name = rustls::pki_types::ServerName::try_from("www.google.com".to_owned()).unwrap();
    let mut inner_tls = tokio_rustls::TlsConnector::from(tls_cfg)
        .connect(server_name, tls_side)
        .await
        .expect("inner TLS handshake");
    inner_tls
        .write_all(b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n")
        .await
        .expect("write HTTPS");
    let n = inner_tls.read(&mut buf).await.expect("read HTTPS");
    let https_head = String::from_utf8_lossy(&buf[..n]);
    assert!(
        https_head.contains("204"),
        "unexpected HTTPS response: {https_head}"
    );
}
