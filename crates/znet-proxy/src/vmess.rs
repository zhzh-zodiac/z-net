//! VMess AEAD 客户端（`alterId = 0`）。
//!
//! 移植自 `surge/surge-rs/crates/rea-proto-vmess`（`lib.rs` / `aead.rs` / `body.rs`），
//! 建连走 [`Transport`]，因此可以承载在 TCP、TLS 或 WebSocket 之上。
//!
//! 线上形态（AEAD 首包）：
//!
//! ```text
//! [EAuID 16B][ALength 2+16B][Nonce 8B][AHeader N+16B]
//! ```
//!
//! - EAuID：明文 `时间戳(8B BE) | 随机(4B) | CRC32(前 12B)(4B BE)`，
//!   用 `KDF(cmdKey, "AES Auth ID Encryption")` 的 AES-128-ECB 加密。
//! - ALength：明文 `头长度(2B BE)`，AES-128-GCM，AD = EAuID。
//! - Nonce：8 字节随机，**位于长度块之后**。
//! - AHeader：明文是 VMess 头部，AES-128-GCM，AD = EAuID。
//!
//! 请求体是「AEAD 封装 → 2 字节大端密文长度」两层组合；响应方向密钥由请求密钥
//! 的 SHA256 派生。

use std::{io, net::SocketAddr, sync::Arc};

use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Key, Nonce as GcmNonce};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update as ShakeUpdate, XofReader};
use sha3::{Shake128, Shake128Reader};
use znet_core::{Endpoint, NetError, NetResult, ServerAddr, Target, VmessOutbound};
use znet_transport::{
    resolve_server, BoxFuture, BoxStreamConn, Datagram, HostResolver, StreamConn, Transport,
};

use crate::ws::{upgrade, WsConfig};
use crate::{tls, PendingDatagram};

/// v2ray 的历史常量，cmdKey 派生的一部分。
const VMESS_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// 连接 nonce 长度。
const NONCE_LEN: usize = 8;
/// GCM tag 长度。
pub const TAG_LEN: usize = 16;
/// 请求头固定长度。
pub const HEADER_LEN: usize = 42;
/// 单个分块允许的最大明文长度（长度字段 16 位，含 tag）。
pub const MAX_CHUNK: usize = u16::MAX as usize - TAG_LEN;

const VERSION: u8 = 0x01;
/// Option 位掩码：0x01 = 分块流。
const OPTION: u8 = 0x01;
/// Command 字节。
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;

/// VMess 请求体密码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessCipher {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl VmessCipher {
    /// 头部字节 35 的低 4 位。
    pub fn security_type(self) -> u8 {
        match self {
            Self::Aes128Gcm => 3,
            Self::ChaCha20Poly1305 => 4,
        }
    }

    /// 从 `security` 字段（`auto` 回退到 AES-128-GCM）。
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "auto" | "none" | "" => Some(Self::Aes128Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
}

/// 解析 UUID（接受带连字符或 32 位十六进制）。
pub fn parse_uuid(raw: &str) -> NetResult<[u8; 16]> {
    let hex: String = raw.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect();
    if !raw.is_ascii() || hex.len() != 32 {
        return Err(NetError::Config(format!(
            "vmess uuid must be 32 hex chars, got {}",
            hex.len()
        )));
    }
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| NetError::Config(format!("vmess uuid byte {i} is not hex")))?;
    }
    Ok(bytes)
}

// ------------------------------------------------------------------ KDF

/// cmdKey = MD5(UUID 16 字节 ‖ magic)。
pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    Digest::update(&mut h, uuid);
    Digest::update(&mut h, VMESS_MAGIC);
    Digest::finalize(h).into()
}

/// VMess 的嵌套 HMAC-SHA256 KDF。
///
/// `h0 = HMAC-SHA256`（key = `"VMess AEAD KDF"`），随后对 `salt` 与 `path`
/// 里每一项逐层再包一层 HMAC；最后 `KDF = hN(key)`。
pub fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> Vec<u8> {
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(2 + path.len());
    keys.push(b"VMess AEAD KDF".to_vec());
    keys.push(salt.as_bytes().to_vec());
    for p in path {
        keys.push(p.to_vec());
    }
    layered(keys.len() - 1, &keys, key)
}

fn layered(layer: usize, keys: &[Vec<u8>], msg: &[u8]) -> Vec<u8> {
    if layer == 0 {
        return hmac_sha256(&keys[0], msg).to_vec();
    }
    let parent = |m: &[u8]| layered(layer - 1, keys, m);
    hmac_generic(&keys[layer], msg, &parent, SHA256_BLOCK)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    Mac::update(&mut mac, msg);
    mac.finalize().into_bytes().into()
}

const SHA256_BLOCK: usize = 64;

fn hmac_generic(
    key: &[u8],
    msg: &[u8],
    hash: &dyn Fn(&[u8]) -> Vec<u8>,
    block_size: usize,
) -> Vec<u8> {
    let mut k = if key.len() > block_size {
        hash(key)
    } else {
        key.to_vec()
    };
    k.resize(block_size, 0);

    let mut ipad = vec![0u8; block_size];
    let mut opad = vec![0u8; block_size];
    for i in 0..block_size {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner_input = ipad;
    inner_input.extend_from_slice(msg);
    let inner = hash(&inner_input);
    let mut outer_input = opad;
    outer_input.extend_from_slice(&inner);
    hash(&outer_input)
}

fn kdf16(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 16] {
    let out = kdf(key, salt, path);
    let mut r = [0u8; 16];
    r.copy_from_slice(&out[..16]);
    r
}

fn kdf12(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 12] {
    let out = kdf(key, salt, path);
    let mut r = [0u8; 12];
    r.copy_from_slice(&out[..12]);
    r
}

// ------------------------------------------------------------------ 首包

/// 密封后的首包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedHeader {
    /// 可直接写到连接上的字节
    pub bytes: Vec<u8>,
    /// 请求体加密密钥
    pub request_body_key: [u8; 16],
    /// 请求体加密 IV
    pub request_body_iv: [u8; 16],
    /// 响应校验值 V
    pub response_v: u8,
    /// 实际使用的时间戳
    pub timestamp: u64,
}

/// 确定性随机源抽象（测试注入固定种子）。
pub type Seed<'a> = &'a mut dyn FnMut(&mut [u8]);

fn os_seed(buf: &mut [u8]) {
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(buf);
}

fn build_auth_id(cmd_key: &[u8; 16], now_unix: u64, seed: Seed<'_>) -> [u8; 16] {
    let auth_key = kdf16(cmd_key, "AES Auth ID Encryption", &[]);
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&now_unix.to_be_bytes());
    let mut rand = [0u8; 4];
    seed(&mut rand);
    block[8..12].copy_from_slice(&rand);
    let crc = crc32fast::hash(&block[..12]);
    block[12..16].copy_from_slice(&crc.to_be_bytes());
    let cipher = Aes128::new_from_slice(&auth_key).expect("AES-128 key length is fixed");
    cipher.encrypt_block(aes::Block::from_mut_slice(&mut block));
    block
}

fn gcm_seal(key: &[u8; 16], nonce: &[u8; 12], ad: &[u8], plaintext: &[u8]) -> NetResult<Vec<u8>> {
    let cipher = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(key));
    cipher
        .encrypt(
            GcmNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .map_err(|_| NetError::Protocol("AES-128-GCM seal failed".into()))
}

/// FNV-1a 32 位。
pub fn fnv1a32(data: &[u8]) -> u32 {
    const OFFSET_BASIS: u32 = 0x811c_9dc5;
    const PRIME: u32 = 0x0100_0193;
    let mut h = OFFSET_BASIS;
    for b in data {
        h ^= *b as u32;
        h = h.wrapping_mul(PRIME);
    }
    h
}

fn encode_address(target: &Target) -> NetResult<(u8, Vec<u8>)> {
    match target {
        Target::Ip(std::net::SocketAddr::V4(addr)) => Ok((ATYP_IPV4, addr.ip().octets().to_vec())),
        Target::Ip(std::net::SocketAddr::V6(addr)) => Ok((ATYP_IPV6, addr.ip().octets().to_vec())),
        Target::Domain { host, .. } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(NetError::InvalidTarget(format!(
                    "vmess domain length {} is out of range",
                    bytes.len()
                )));
            }
            Ok((ATYP_DOMAIN, bytes.to_vec()))
        }
    }
}

pub type HeaderParts = ([u8; 16], [u8; 16], u8, u64, Vec<u8>);

/// 构造明文请求头。
pub fn build_header(
    uuid: &[u8; 16],
    cipher: VmessCipher,
    command: u8,
    target: &Target,
    now_unix: u64,
    seed: Seed<'_>,
) -> NetResult<HeaderParts> {
    let mut back = [0u8; 1];
    seed(&mut back);
    let timestamp = now_unix.saturating_sub((back[0] % 15) as u64);

    let mut body_iv = [0u8; 16];
    seed(&mut body_iv);
    let mut body_key = [0u8; 16];
    seed(&mut body_key);
    let mut v = [0u8; 1];
    seed(&mut v);
    let mut pad_roll = [0u8; 1];
    seed(&mut pad_roll);
    let padding_len = pad_roll[0] & 0x0f;

    let (atyp, addr) = encode_address(target)?;
    let _ = uuid;

    let mut out = Vec::with_capacity(HEADER_LEN + addr.len() + padding_len as usize + 4);
    out.push(VERSION);
    out.extend_from_slice(&body_iv);
    out.extend_from_slice(&body_key);
    out.push(v[0]);
    out.push(OPTION);
    out.push((cipher.security_type() & 0x0f) | (padding_len << 4));
    out.extend_from_slice(&[0x00, command]);
    out.extend_from_slice(&target_port(target).to_be_bytes());
    out.push(atyp);
    if atyp == ATYP_DOMAIN {
        out.push(addr.len() as u8);
    }
    out.extend_from_slice(&addr);

    let mut pad = vec![0u8; padding_len as usize];
    seed(&mut pad);
    out.extend_from_slice(&pad);

    let checksum = fnv1a32(&out).to_be_bytes();
    out.extend_from_slice(&checksum);

    Ok((body_key, body_iv, v[0], timestamp, out))
}

fn target_port(target: &Target) -> u16 {
    match target {
        Target::Ip(addr) => addr.port(),
        Target::Domain { port, .. } => *port,
    }
}

/// 构造并密封完整的 AEAD 首包。
pub fn seal_header(
    uuid: &[u8; 16],
    cipher: VmessCipher,
    command: u8,
    target: &Target,
    now_unix: u64,
    seed: Seed<'_>,
) -> NetResult<SealedHeader> {
    let cmd_key = cmd_key(uuid);
    let auth_id = build_auth_id(&cmd_key, now_unix, seed);

    let mut conn_nonce = [0u8; NONCE_LEN];
    seed(&mut conn_nonce);

    let (body_key, body_iv, response_v, timestamp, header) =
        build_header(uuid, cipher, command, target, now_unix, seed)?;

    let len_key = kdf16(
        &cmd_key,
        "VMess Header AEAD Key_Length",
        &[&auth_id, &conn_nonce],
    );
    let len_nonce = kdf12(
        &cmd_key,
        "VMess Header AEAD Nonce_Length",
        &[&auth_id, &conn_nonce],
    );
    if header.len() > u16::MAX as usize {
        return Err(NetError::InvalidTarget("vmess header exceeds 16 bits".into()));
    }
    let enc_len = gcm_seal(
        &len_key,
        &len_nonce,
        &auth_id,
        &(header.len() as u16).to_be_bytes(),
    )?;

    let hdr_key = kdf16(&cmd_key, "VMess Header AEAD Key", &[&auth_id, &conn_nonce]);
    let hdr_nonce = kdf12(&cmd_key, "VMess Header AEAD Nonce", &[&auth_id, &conn_nonce]);
    let enc_header = gcm_seal(&hdr_key, &hdr_nonce, &auth_id, &header)?;

    let mut out = Vec::with_capacity(16 + enc_len.len() + NONCE_LEN + enc_header.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&enc_header);

    Ok(SealedHeader {
        bytes: out,
        request_body_key: body_key,
        request_body_iv: body_iv,
        response_v,
        timestamp,
    })
}

// ------------------------------------------------------------------ 请求体 AEAD

/// 请求体所用的 AEAD 密码。
pub enum BodyCipher {
    Aes128Gcm([u8; 16]),
    ChaCha20Poly1305([u8; 32]),
}

impl BodyCipher {
    pub fn new(cipher: VmessCipher, key: &[u8; 16]) -> Self {
        match cipher {
            VmessCipher::Aes128Gcm => BodyCipher::Aes128Gcm(*key),
            VmessCipher::ChaCha20Poly1305 => BodyCipher::ChaCha20Poly1305(chacha20_key(key)),
        }
    }

    pub fn seal(&self, nonce: &[u8; 12], plaintext: &[u8]) -> NetResult<Vec<u8>> {
        let result = match self {
            BodyCipher::Aes128Gcm(key) => {
                Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(key)).encrypt(
                    GcmNonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad: &[],
                    },
                )
            }
            BodyCipher::ChaCha20Poly1305(key) => {
                ChaCha20Poly1305::new(key.into()).encrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad: &[],
                    },
                )
            }
        };
        result.map_err(|_| NetError::Protocol("vmess body seal failed".into()))
    }

    pub fn open(&self, nonce: &[u8; 12], ciphertext: &[u8]) -> NetResult<Vec<u8>> {
        let result = match self {
            BodyCipher::Aes128Gcm(key) => {
                Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(key)).decrypt(
                    GcmNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &[],
                    },
                )
            }
            BodyCipher::ChaCha20Poly1305(key) => {
                ChaCha20Poly1305::new(key.into()).decrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &[],
                    },
                )
            }
        };
        result.map_err(|_| NetError::Protocol("vmess body auth tag mismatch".into()))
    }
}

/// ChaCha20 的 32 字节密钥：`md5(k)` ‖ `md5(md5(k))`。
fn chacha20_key(k: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = Md5::digest(k).into();
    let second: [u8; 16] = Md5::digest(first).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

/// 12 字节 nonce：前 2 字节计数器，其余取 IV 的第 3..12 字节。
pub fn make_nonce(iv: &[u8; 16], counter: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

/// 客户端 → 服务端的请求体写入器。
pub struct BodyWriter {
    cipher: BodyCipher,
    iv: [u8; 16],
    counter: u32,
    masker: Option<Masker>,
}

impl BodyWriter {
    pub fn new(cipher_kind: VmessCipher, key: [u8; 16], iv: [u8; 16], option: u8) -> Self {
        Self {
            cipher: BodyCipher::new(cipher_kind, &key),
            iv,
            counter: 0,
            masker: (option & 0x0c != 0).then(|| {
                Masker::with_options(&iv, option & 0x04 != 0, option & 0x08 != 0)
            }),
        }
    }

    /// 把任意长度的数据切成合法的多个分块。
    pub fn encode(&mut self, data: &[u8]) -> NetResult<Vec<u8>> {
        let mut out = Vec::new();
        for chunk in data.chunks(MAX_CHUNK) {
            out.extend_from_slice(&self.encode_chunk(chunk)?);
        }
        Ok(out)
    }

    fn encode_chunk(&mut self, data: &[u8]) -> NetResult<Vec<u8>> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let counter = u16::try_from(self.counter)
            .map_err(|_| NetError::Protocol("vmess write nonce exhausted".into()))?;
        let nonce = make_nonce(&self.iv, counter);
        self.counter += 1;
        let sealed = self.cipher.seal(&nonce, data)?;

        // 顺序与服务端一致：先取填充长度，再取长度掩码。
        let padding_len = match &mut self.masker {
            Some(m) => m.padding_len(),
            None => 0,
        };
        let mut len = (sealed.len() + padding_len) as u16;
        if let Some(m) = &mut self.masker {
            if m.has_masking() {
                len ^= m.next_mask();
            }
        }
        let mut out = Vec::with_capacity(2 + sealed.len() + padding_len);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&sealed);
        if padding_len > 0 {
            let mut pad = vec![0u8; padding_len];
            os_seed(&mut pad);
            out.extend_from_slice(&pad);
        }
        Ok(out)
    }
}

/// 分块掩码（Option 0x04）：用 SHAKE128(IV) 的输出流异或长度字段。
pub struct Masker {
    reader: Shake128Reader,
    global_padding: bool,
    masking: bool,
}

impl Masker {
    pub fn with_options(iv: &[u8; 16], masking: bool, global_padding: bool) -> Self {
        let mut h = Shake128::default();
        ShakeUpdate::update(&mut h, iv);
        Self {
            reader: h.finalize_xof(),
            global_padding,
            masking,
        }
    }

    /// 该分块的填充长度（`SHAKE128` 前 2 字节 % 64）。
    pub fn padding_len(&mut self) -> usize {
        if !self.global_padding {
            return 0;
        }
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        (u16::from_be_bytes(b) % 64) as usize
    }

    pub fn has_masking(&self) -> bool {
        self.masking
    }

    pub fn next_mask(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

// ------------------------------------------------------------------ 流式适配

/// 响应方向的解密状态；`split_conn` 时整体搬进 [`VmessReadHalf`]。
struct VmessReadState {
    read_cipher: BodyCipher,
    /// 响应方向密钥（由请求密钥 SHA256 派生）。
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    expect_v: u8,
    header_done: bool,
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
    counter: u32,
    /// 响应方向的分块掩码（Option 0x04 时才有）。
    masker: Option<Masker>,
}

/// 请求方向的加密状态；`split_conn` 时整体搬进 [`VmessWriteHalf`]。
struct VmessWriteState {
    writer: BodyWriter,
    /// 首次写之前要先发出的请求头。
    prefix: Vec<u8>,
}

/// 一条 VMess 连接（已写完首包）。
pub struct VmessStream {
    inner: BoxStreamConn,
    read: VmessReadState,
    write: VmessWriteState,
}

/// 读半部：只做响应方向解密。
pub struct VmessReadHalf {
    inner: BoxStreamConn,
    read: VmessReadState,
}

/// 写半部：只做请求方向加密。
pub struct VmessWriteHalf {
    inner: BoxStreamConn,
    write: VmessWriteState,
}

impl VmessStream {
    fn new(inner: BoxStreamConn, sealed: &SealedHeader, cipher: VmessCipher, option: u8) -> Self {
        let mut resp_key = [0u8; 16];
        resp_key.copy_from_slice(&Sha256::digest(sealed.request_body_key)[..16]);
        let mut resp_iv = [0u8; 16];
        resp_iv.copy_from_slice(&Sha256::digest(sealed.request_body_iv)[..16]);
        Self {
            inner,
            read: VmessReadState {
                read_cipher: BodyCipher::new(cipher, &resp_key),
                resp_key,
                resp_iv,
                expect_v: sealed.response_v,
                header_done: false,
                plain: Vec::new(),
                pos: 0,
                eof: false,
                counter: 0,
                masker: (option & 0x04 != 0).then(|| Masker::with_options(&resp_iv, true, false)),
            },
            write: VmessWriteState {
                writer: BodyWriter::new(
                    cipher,
                    sealed.request_body_key,
                    sealed.request_body_iv,
                    option,
                ),
                prefix: sealed.bytes.clone(),
            },
        }
    }
}

impl VmessReadState {
    /// 解析响应头（两段 AEAD），校验 V 字节。
    async fn read_response_header(&mut self, inner: &mut dyn StreamConn) -> std::io::Result<()> {
        let len_key = kdf16(&self.resp_key, "AEAD Resp Header Len Key", &[]);
        let len_nonce = kdf12(&self.resp_iv, "AEAD Resp Header Len IV", &[]);
        let mut len_block = [0u8; 2 + TAG_LEN];
        read_exact_conn(inner, &mut len_block).await?;
        let header_cipher = BodyCipher::Aes128Gcm(len_key);
        let len_plain = header_cipher
            .open(&len_nonce, &len_block)
            .map_err(|e| err(e.to_string()))?;
        if len_plain.len() != 2 {
            return Err(err("vmess response length did not decrypt to 2 bytes"));
        }
        let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

        let hdr_key = kdf16(&self.resp_key, "AEAD Resp Header Key", &[]);
        let hdr_nonce = kdf12(&self.resp_iv, "AEAD Resp Header IV", &[]);
        let mut hdr_block = vec![0u8; header_len + TAG_LEN];
        read_exact_conn(inner, &mut hdr_block).await?;
        let header_cipher = BodyCipher::Aes128Gcm(hdr_key);
        let header = header_cipher
            .open(&hdr_nonce, &hdr_block)
            .map_err(|e| err(e.to_string()))?;

        if header.first() != Some(&self.expect_v) {
            return Err(err(format!(
                "vmess response V mismatch: expected {:#04x}, got {:?}",
                self.expect_v,
                header.first()
            )));
        }
        Ok(())
    }

    async fn read_chunk(
        &mut self,
        inner: &mut dyn StreamConn,
        max_wire_len: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        let counter = u16::try_from(self.counter).map_err(|_| err("vmess read nonce exhausted"))?;
        if !self.header_done {
            self.read_response_header(inner).await?;
            self.header_done = true;
        }
        let mut len_buf = [0; 2];
        match read_exact_conn(inner, &mut len_buf).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        }
        let mut len = u16::from_be_bytes(len_buf) as usize;
        if let Some(masker) = &mut self.masker {
            len ^= masker.next_mask() as usize;
        }
        if !(TAG_LEN..=max_wire_len).contains(&len) {
            return Err(err(format!("vmess response chunk length invalid: {len}")));
        }
        let mut ciphertext = vec![0; len];
        read_exact_conn(inner, &mut ciphertext).await?;
        let nonce = make_nonce(&self.resp_iv, counter);
        self.counter += 1;
        self.read_cipher
            .open(&nonce, &ciphertext)
            .map(Some)
            .map_err(|e| err(e.to_string()))
    }

    /// 读一段明文；`pub` 仅在 crate 内使用，半部与整条流共用同一实现。
    async fn read_from(
        &mut self,
        inner: &mut dyn StreamConn,
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        loop {
            if self.pos < self.plain.len() {
                let n = std::cmp::min(buf.len(), self.plain.len() - self.pos);
                buf[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos >= self.plain.len() {
                    self.plain.clear();
                    self.pos = 0;
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            match self.read_chunk(inner, u16::MAX as usize).await {
                Ok(Some(chunk)) => self.plain = chunk,
                Ok(None) => {
                    self.eof = true;
                    return Ok(0);
                }
                Err(error) => {
                    self.eof = true;
                    return Err(error);
                }
            }
            self.pos = 0;
            if self.plain.is_empty() {
                self.eof = true;
                return Ok(0);
            }
        }
    }
}

impl VmessWriteState {
    async fn write_to(&mut self, inner: &mut dyn StreamConn, buf: &[u8]) -> std::io::Result<()> {
        let prefix = std::mem::take(&mut self.prefix);
        if !prefix.is_empty() {
            inner.write_all(&prefix).await?;
        }
        if buf.is_empty() {
            return Ok(());
        }
        let wire = self.writer.encode(buf).map_err(|e| err(e.to_string()))?;
        inner.write_all(&wire).await
    }
}

fn err(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

fn read_only_half_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "vmess read half cannot write",
    )
}

impl StreamConn for VmessStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move { self.read.read_from(&mut *self.inner, buf).await })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move { self.write.write_to(&mut *self.inner, buf).await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }

    /// 拆成读 / 写半部：请求与响应方向的状态互不共享，可以并发转发。
    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let Self {
            inner,
            read,
            write,
        } = *self;
        let (read_inner, write_inner) = inner.split_conn()?;
        Some((
            Box::new(VmessReadHalf {
                inner: read_inner,
                read,
            }),
            Box::new(VmessWriteHalf {
                inner: write_inner,
                write,
            }),
        ))
    }
}

impl StreamConn for VmessReadHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move { self.read.read_from(&mut *self.inner, buf).await })
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move { Err(read_only_half_error()) })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }
}

impl StreamConn for VmessWriteHalf {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async { Ok(0) })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move { self.write.write_to(&mut *self.inner, buf).await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }
}

async fn read_exact_conn(inner: &mut dyn StreamConn, buf: &mut [u8]) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = inner.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("expected {} bytes, got {filled}", buf.len()),
            ));
        }
        filled += n;
    }
    Ok(())
}

/// A VMess UDP association. Each authenticated chunk carries one datagram.
pub struct VmessUdpSocket {
    read: Option<VmessReadHalf>,
    pending: Option<PendingDatagram<VmessReadHalf>>,
    write: Option<VmessWriteHalf>,
    logical_dest: SocketAddr,
    sent_chunks: u32,
    received_chunks: u32,
}

// VMess uses a 16-bit nonce counter. End the association before reusing a nonce.
const UDP_CHUNK_LIMIT: u32 = 1 << 16;
const MAX_UDP_CHUNK_WIRE: usize = 1 << 14;

impl Datagram for VmessUdpSocket {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            crate::check_udp_destination(dst, self.logical_dest)?;
            // VMess reserves an empty encrypted chunk to indicate EOF; drop zero-length
            // UDP probes without tearing down the association.
            if buf.is_empty() {
                return Ok(0);
            }
            if buf.len() > MAX_UDP_CHUNK_WIRE - TAG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VMess UDP payload length out of range",
                ));
            }
            if self.sent_chunks == UDP_CHUNK_LIMIT {
                return Err(crate::udp_stream_closed());
            }
            let mut write = self.write.take().ok_or_else(crate::udp_stream_closed)?;
            let wire = write
                .write
                .writer
                .encode_chunk(buf)
                .map_err(io::Error::other)?;
            write.inner.write_all(&wire).await?;
            self.sent_chunks += 1;
            self.write = Some(write);
            Ok(buf.len())
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            if self.received_chunks == UDP_CHUNK_LIMIT {
                return Err(crate::udp_stream_closed());
            }
            if self.pending.is_none() {
                let mut half = self.read.take().ok_or_else(crate::udp_stream_closed)?;
                self.pending = Some(Box::pin(async move {
                    let result = half
                        .read
                        .read_chunk(&mut *half.inner, MAX_UDP_CHUNK_WIRE)
                        .await
                        .and_then(|chunk| {
                            chunk.filter(|payload| !payload.is_empty()).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "VMess UDP stream ended",
                                )
                            })
                        });
                    (half, result)
                }));
            }
            let (read, result) = self.pending.as_mut().expect("pending read").await;
            self.pending = None;
            let payload = result?;
            self.received_chunks += 1;
            self.read = Some(read);
            Ok((
                crate::copy_udp_payload(&payload, buf)?,
                Endpoint::direct(self.logical_dest),
            ))
        })
    }
}

// ------------------------------------------------------------------ 连接入口

/// VMess 客户端（AEAD 头，`alterId = 0`）。
#[derive(Clone)]
pub struct VmessClient {
    transport: Arc<dyn Transport>,
    server: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    uuid: [u8; 16],
    cipher: VmessCipher,
    tls: bool,
    sni: Option<String>,
    skip_cert_verify: bool,
    ws_path: Option<String>,
    ws_host: Option<String>,
}

impl VmessClient {
    pub fn new(
        transport: Arc<dyn Transport>,
        server: impl Into<ServerAddr>,
        uuid: &str,
        security: &str,
    ) -> NetResult<Self> {
        let cipher = VmessCipher::from_name(security)
            .ok_or_else(|| NetError::Unsupported(format!("vmess security {security}")))?;
        Ok(Self {
            transport,
            server: server.into(),
            resolver: None,
            uuid: parse_uuid(uuid)?,
            cipher,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            ws_path: None,
            ws_host: None,
        })
    }

    pub fn from_outbound(transport: Arc<dyn Transport>, outbound: &VmessOutbound) -> NetResult<Self> {
        let mut client = Self::new(
            transport,
            outbound.server.clone(),
            &outbound.uuid,
            &outbound.security,
        )?;
        client.tls = outbound.tls;
        client.sni = outbound.sni.clone();
        client.skip_cert_verify = outbound.skip_cert_verify;
        client.ws_path = outbound.ws_path.clone();
        client.ws_host = outbound.ws_host.clone();
        Ok(client)
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn with_tls(mut self, tls: bool) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }

    pub fn with_skip_cert_verify(mut self, skip: bool) -> Self {
        self.skip_cert_verify = skip;
        self
    }

    pub fn with_ws(mut self, path: impl Into<String>, host: impl Into<String>) -> Self {
        self.ws_path = Some(path.into());
        self.ws_host = Some(host.into());
        self
    }

    pub fn cipher(&self) -> VmessCipher {
        self.cipher
    }

    /// 建立一条 VMess 流（请求头随首帧延迟发出）。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        Ok(Box::new(self.connect_command(target, CMD_TCP).await?))
    }

    pub async fn connect_udp(
        &self,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<VmessUdpSocket> {
        let VmessStream {
            inner,
            read,
            mut write,
        } = self.connect_command(target, CMD_UDP).await?;
        let (read_inner, mut write_inner) = inner.split_conn().ok_or_else(|| {
            NetError::Unsupported("VMess UDP requires a splittable stream".into())
        })?;
        write.write_to(&mut *write_inner, &[]).await?;
        Ok(VmessUdpSocket {
            read: Some(VmessReadHalf {
                inner: read_inner,
                read,
            }),
            pending: None,
            write: Some(VmessWriteHalf {
                inner: write_inner,
                write,
            }),
            logical_dest,
            sent_chunks: 0,
            received_chunks: 0,
        })
    }

    async fn connect_command(&self, target: &Target, command: u8) -> NetResult<VmessStream> {
        let sni = self
            .sni
            .clone()
            .unwrap_or_else(|| self.server.host_string());
        // TLS 承载时 `open_tls` 自己会拨 TCP；先拨一次再丢掉只会白发一次握手。
        let mut conn = if self.tls {
            let tls_stream = tls::open_tls(
                Arc::clone(&self.transport),
                &self.server,
                self.resolver.clone(),
                &sni,
                self.skip_cert_verify,
                &self.alpn_for_vmess(),
            )
            .await?;
            tls::boxed(tls_stream)
        } else {
            let endpoint = resolve_server(&self.server, self.resolver.as_deref()).await?;
            self.transport.dial(endpoint).await?
        };

        if let Some(path) = &self.ws_path {
            let host = self.ws_host.clone().unwrap_or_else(|| sni.clone());
            conn = upgrade(conn, &WsConfig::new(host, path.clone())).await?;
        }

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut seed = os_seed;
        let sealed = seal_header(
            &self.uuid,
            self.cipher,
            command,
            target,
            now_unix,
            &mut seed,
        )?;
        Ok(VmessStream::new(conn, &sealed, self.cipher, OPTION))
    }

    /// 默认不声明 ALPN（VMess TLS 承载通常不限制）。
    fn alpn_for_vmess(&self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn fixed_seed(b: u8) -> impl FnMut(&mut [u8]) {
        move |buf: &mut [u8]| {
            for slot in buf.iter_mut() {
                *slot = b;
            }
        }
    }

    fn target(host: &str, port: u16) -> Target {
        match host.parse::<std::net::IpAddr>() {
            Ok(ip) => Target::Ip(SocketAddr::new(ip, port)),
            Err(_) => Target::domain(host, port).unwrap(),
        }
    }

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[test]
    fn uuid_parsing_accepts_hyphens_and_rejects_bad_input() {
        let parsed = parse_uuid(UUID).unwrap();
        assert_eq!(
            parsed,
            parse_uuid("b831381d63244d53ad4f8cda48b30811").unwrap()
        );
        assert!(parse_uuid("short").is_err());
        assert!(parse_uuid(&format!("界{}", "0".repeat(29))).is_err());
        assert!(parse_uuid("zz31381d63244d53ad4f8cda48b30811").is_err());
    }

    #[test]
    fn fnv1a_matches_public_vectors() {
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9c_f968);
    }

    #[test]
    fn base_kdf_layer_is_hmac_sha256() {
        let got = hmac_sha256(&[0x0b; 20], b"Hi There");
        let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn nested_kdf_differs_from_flat_hmac() {
        let key = [9u8; 16];
        let nested = kdf(&key, "AES Auth ID Encryption", &[]);
        let flat = hmac_sha256(&key, b"AES Auth ID Encryption").to_vec();
        assert_ne!(nested, flat);
    }

    #[test]
    fn underscore_in_length_labels_matters() {
        let key = [7u8; 16];
        let auth = [1u8; 16];
        let nonce = [2u8; 8];
        assert_ne!(
            kdf16(&key, "VMess Header AEAD Key_Length", &[&auth, &nonce]),
            kdf16(&key, "VMess Header AEAD Key Length", &[&auth, &nonce])
        );
    }

    #[test]
    fn sealed_layout_has_expected_lengths() {
        let uuid = parse_uuid(UUID).unwrap();
        let sealed = seal_header(
            &uuid,
            VmessCipher::Aes128Gcm,
            CMD_TCP,
            &target("example.com", 443),
            1_700_000_000,
            &mut fixed_seed(7),
        )
        .unwrap();

        let padding_len = 7; // fixed_seed(7) & 0x0f
        let plain_len = HEADER_LEN + "example.com".len() + padding_len + 4;
        assert_eq!(sealed.bytes.len(), 16 + (2 + TAG_LEN) + NONCE_LEN + plain_len + TAG_LEN);
    }

    #[test]
    fn sealed_header_is_randomized_per_call() {
        let uuid = parse_uuid(UUID).unwrap();
        let t = target("a.test", 80);
        let a = seal_header(&uuid, VmessCipher::Aes128Gcm, CMD_TCP, &t, 1_700_000_000, &mut fixed_seed(1)).unwrap();
        let b = seal_header(&uuid, VmessCipher::Aes128Gcm, CMD_TCP, &t, 1_700_000_000, &mut fixed_seed(2)).unwrap();
        assert_ne!(a.bytes, b.bytes);
    }

    #[test]
    fn header_can_be_opened_with_derived_keys() {
        let uuid = parse_uuid(UUID).unwrap();
        let sealed = seal_header(
            &uuid,
            VmessCipher::Aes128Gcm,
            CMD_TCP,
            &target("secure.example", 8443),
            1_700_000_000,
            &mut fixed_seed(9),
        )
        .unwrap();

        let auth_id = &sealed.bytes[..16];
        let enc_len = &sealed.bytes[16..16 + 2 + TAG_LEN];
        let nonce = &sealed.bytes[16 + 2 + TAG_LEN..16 + 2 + TAG_LEN + NONCE_LEN];
        let enc_header = &sealed.bytes[16 + 2 + TAG_LEN + NONCE_LEN..];
        let cmd_key = cmd_key(&uuid);

        let len_key = kdf16(&cmd_key, "VMess Header AEAD Key_Length", &[auth_id, nonce]);
        let len_nonce = kdf12(&cmd_key, "VMess Header AEAD Nonce_Length", &[auth_id, nonce]);
        let len_plain = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&len_key))
            .decrypt(
                GcmNonce::from_slice(&len_nonce),
                Payload { msg: enc_len, aad: auth_id },
            )
            .expect("length block must open");
        let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

        let hdr_key = kdf16(&cmd_key, "VMess Header AEAD Key", &[auth_id, nonce]);
        let hdr_nonce = kdf12(&cmd_key, "VMess Header AEAD Nonce", &[auth_id, nonce]);
        let header = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&hdr_key))
            .decrypt(
                GcmNonce::from_slice(&hdr_nonce),
                Payload { msg: enc_header, aad: auth_id },
            )
            .expect("header must open");

        assert_eq!(header.len(), header_len);
        assert_eq!(header[0], 0x01, "version");
        assert_eq!(header[34], OPTION);
        assert_eq!(header[36], 0x00, "reserved");
        assert_eq!(header[37], CMD_TCP);
    }

    #[tokio::test]
    async fn tcp_nonce_stops_after_counter_65535_in_both_directions() {
        let transport = znet_transport::MockTransport::new();
        let endpoint = Endpoint::loopback(8800);
        let mut listener = transport.listen(endpoint).await.unwrap();
        let mut client = transport.dial(endpoint).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let cipher = VmessCipher::Aes128Gcm;
        let key = [5; 16];
        let iv = [6; 16];
        let mut writer = BodyWriter::new(cipher, key, iv, OPTION);
        writer.counter = 65535;
        server
            .write_all(&writer.encode(b"last").unwrap())
            .await
            .unwrap();
        assert!(writer
            .encode(b"overflow")
            .unwrap_err()
            .to_string()
            .contains("nonce"));
        let mut reader = VmessReadState {
            read_cipher: BodyCipher::new(cipher, &key),
            resp_key: key,
            resp_iv: iv,
            expect_v: 0,
            header_done: true,
            plain: vec![],
            pos: 0,
            eof: false,
            counter: 65535,
            masker: None,
        };
        let mut buf = [0; 4];
        assert_eq!(reader.read_from(&mut *client, &mut buf).await.unwrap(), 4);
        assert_eq!(&buf, b"last");
        assert!(reader
            .read_from(&mut *client, &mut buf)
            .await
            .unwrap_err()
            .to_string()
            .contains("nonce"));
    }

    #[test]
    fn body_round_trip_for_both_ciphers() {
        for cipher in [VmessCipher::Aes128Gcm, VmessCipher::ChaCha20Poly1305] {
            let key = [5u8; 16];
            let iv = [6u8; 16];
            let mut writer = BodyWriter::new(cipher, key, iv, OPTION);
            let wire = writer.encode(b"hello vmess body").unwrap();
            let len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
            assert_eq!(len, wire.len() - 2, "length field covers the ciphertext");

            let reader = BodyCipher::new(cipher, &key);
            let nonce = make_nonce(&iv, 0);
            let plain = reader.open(&nonce, &wire[2..]).unwrap();
            assert_eq!(plain, b"hello vmess body");
        }
    }

    #[test]
    fn chacha_key_is_two_stage_md5() {
        let key = [1u8; 16];
        let derived = chacha20_key(&key);
        let first: [u8; 16] = Md5::digest(key).into();
        let second: [u8; 16] = Md5::digest(first).into();
        assert_eq!(&derived[..16], &first);
        assert_eq!(&derived[16..], &second);
    }

    #[test]
    fn oversize_domain_is_rejected() {
        let uuid = parse_uuid(UUID).unwrap();
        let bad = Target::Domain {
            host: "a".repeat(256),
            port: 1,
        };
        assert!(seal_header(&uuid, VmessCipher::Aes128Gcm, CMD_TCP, &bad, 0, &mut fixed_seed(1)).is_err());
    }

    #[test]
    fn ipv4_target_encodes_atyp_one() {
        let uuid = parse_uuid(UUID).unwrap();
        let t = Target::Ip(SocketAddr::from((Ipv4Addr::new(1, 2, 3, 4), 443)));
        let (_, _, _, _, header) =
            build_header(&uuid, VmessCipher::Aes128Gcm, CMD_TCP, &t, 0, &mut fixed_seed(1)).unwrap();
        // port(2) + atyp(1) 之后紧跟 4 字节地址；域名类型才会有长度字节。
        assert_eq!(header[HEADER_LEN - 1], ATYP_IPV4);
    }

    /// 服务端响应：两段 AEAD 头 + 一个响应体分块。
    fn server_response(sealed: &SealedHeader, cipher: VmessCipher, payload: &[u8]) -> Vec<u8> {
        let mut resp_key = [0u8; 16];
        resp_key.copy_from_slice(&Sha256::digest(sealed.request_body_key)[..16]);
        let mut resp_iv = [0u8; 16];
        resp_iv.copy_from_slice(&Sha256::digest(sealed.request_body_iv)[..16]);

        let hdr_plain = vec![sealed.response_v, 0, 0, 3];
        let len_key = kdf16(&resp_key, "AEAD Resp Header Len Key", &[]);
        let len_nonce = kdf12(&resp_iv, "AEAD Resp Header Len IV", &[]);
        let len_block = gcm_seal(&len_key, &len_nonce, &[], &(hdr_plain.len() as u16).to_be_bytes())
            .expect("seal response header length");
        let hdr_key = kdf16(&resp_key, "AEAD Resp Header Key", &[]);
        let hdr_nonce = kdf12(&resp_iv, "AEAD Resp Header IV", &[]);
        let hdr_block = gcm_seal(&hdr_key, &hdr_nonce, &[], &hdr_plain).expect("seal response header");

        let mut out = len_block;
        out.extend_from_slice(&hdr_block);
        let ct = BodyCipher::new(cipher, &resp_key)
            .seal(&make_nonce(&resp_iv, 0), payload)
            .expect("seal response body");
        out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&ct);
        out
    }

    #[tokio::test]
    async fn split_conn_yields_read_and_write_halves() {
        use znet_core::Endpoint;
        use znet_transport::{MockTransport, StreamAcceptor, Transport};

        let transport = Arc::new(MockTransport::new());
        let addr: SocketAddr = "127.0.0.1:24311".parse().unwrap();
        let mut acceptor = transport
            .listen(Endpoint::direct(addr))
            .await
            .expect("mock listen");

        let cipher = VmessCipher::Aes128Gcm;
        let uuid = parse_uuid(UUID).unwrap();
        let sealed = seal_header(
            &uuid,
            cipher,
            CMD_TCP,
            &target("example.com", 80),
            1_700_000_000,
            &mut fixed_seed(5),
        )
        .unwrap();
        let request_bytes = sealed.bytes.clone();
        let request_key = sealed.request_body_key;
        let request_iv = sealed.request_body_iv;
        let response = server_response(&sealed, cipher, b"pong");

        let server = tokio::spawn(async move {
            let mut conn = acceptor.accept().await.expect("accept").0;
            // 请求头随首帧一起到达。
            let mut head = vec![0u8; request_bytes.len()];
            read_exact_conn(&mut *conn, &mut head).await.unwrap();
            assert_eq!(head, request_bytes);
            let mut len_buf = [0u8; 2];
            read_exact_conn(&mut *conn, &mut len_buf).await.unwrap();
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut chunk = vec![0u8; len];
            read_exact_conn(&mut *conn, &mut chunk).await.unwrap();
            let plain = BodyCipher::new(cipher, &request_key)
                .open(&make_nonce(&request_iv, 0), &chunk)
                .expect("open request body");
            assert_eq!(plain, b"ping");
            conn.write_all(&response).await.unwrap();
            conn.shutdown().await.unwrap();
        });

        let client = transport
            .dial(Endpoint::direct(addr))
            .await
            .expect("mock dial");
        let stream = Box::new(VmessStream::new(client, &sealed, cipher, OPTION));
        let (mut read, mut write) = stream.split_conn().expect("vmess supports split_conn");

        // 写半部独立工作：请求头 + 加密分块一起发出。
        write.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = read.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn split_conn_halves_are_one_directional() {
        use znet_core::Endpoint;
        use znet_transport::{MockTransport, Transport};

        let transport = Arc::new(MockTransport::new());
        let addr: SocketAddr = "127.0.0.1:24312".parse().unwrap();
        let _acceptor = transport
            .listen(Endpoint::direct(addr))
            .await
            .expect("mock listen");
        let client = transport
            .dial(Endpoint::direct(addr))
            .await
            .expect("mock dial");
        let cipher = VmessCipher::Aes128Gcm;
        let uuid = parse_uuid(UUID).unwrap();
        let sealed = seal_header(
            &uuid,
            cipher,
            CMD_TCP,
            &target("example.com", 80),
            1_700_000_000,
            &mut fixed_seed(6),
        )
        .unwrap();
        let stream = Box::new(VmessStream::new(client, &sealed, cipher, OPTION));
        let (mut read, mut write) = stream.split_conn().expect("vmess supports split_conn");
        assert!(read.write_all(b"nope").await.is_err());
        let mut buf = [0u8; 4];
        assert_eq!(write.read(&mut buf).await.unwrap(), 0);
    }
}

#[cfg(test)]
mod udp_tests {
    use super::*;

    #[test]
    fn udp_chunk_has_one_length_and_nonce_per_payload() {
        let key = [4; 16];
        let iv = [7; 16];
        for cipher in [VmessCipher::Aes128Gcm, VmessCipher::ChaCha20Poly1305] {
            let mut writer = BodyWriter::new(cipher, key, iv, OPTION);
            let decoder = BodyCipher::new(cipher, &key);
            for (counter, payload) in [b"hello".as_slice(), b"next"].into_iter().enumerate() {
                let wire = writer.encode_chunk(payload).unwrap();
                let len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
                assert_eq!(len, payload.len() + TAG_LEN);
                assert_eq!(wire.len(), 2 + len);
                let nonce = make_nonce(&iv, counter as u16);
                assert_eq!(decoder.open(&nonce, &wire[2..]).unwrap(), payload);
            }
        }
    }
}
