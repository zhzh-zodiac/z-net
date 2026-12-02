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
//! Hysteria 2 需要完整的 QUIC/HTTP3 服务端才能做数据面回显，成本远高于
//! 其余协议，因此这里覆盖配置与握手前置条件；QUIC 栈本身另有单元测试。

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
use znet_proxy::vmess::{cmd_key, kdf, make_nonce, parse_uuid, BodyCipher, VmessCipher, VmessClient};
use znet_transport::{OsTransport, StreamConn, Transport};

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
async fn start_vmess_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let uuid = parse_uuid(VMESS_UUID).expect("uuid");
    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let uuid = uuid;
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
                let nonce0 = make_nonce(&resp_iv, 0);
                let sealed = cipher.seal(&nonce0, b"vmess-ok").expect("seal body");
                response.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                response.extend_from_slice(&sealed);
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
    let addr = start_vmess_server().await;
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
}