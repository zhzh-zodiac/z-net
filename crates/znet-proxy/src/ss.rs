//! Shadowsocks AEAD 客户端（SIP004）。
//!
//! 移植自 `surge/surge-rs/crates/rea-proto-ss`，但建连走 [`Transport`]，
//! 因此与 AnyTLS 一样可以承载在 `OsTransport` 或 EasyTier 虚拟 Socket 上。
//!
//! 三层结构，便于分别验证：
//!
//! 1. [`derive_master_key`] —— 密码 → 主密钥（MD5 迭代，等价 `EVP_BytesToKey` 单迭代）；
//!    2022 系列则直接使用 base64 解码后的预共享密钥。
//! 2. [`AeadContext`] —— 主密钥 + salt → 会话密钥，提供单块 AEAD 与 nonce 递增。
//! 3. [`ChunkSealer`] / [`ChunkOpener`] —— SIP004 分块封包（首块前置 salt）。
//!
//! 支持 `aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`，
//! 以及 SS2022 的 `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm`。

use std::fmt;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use sha1::Sha1;
use znet_core::{NetError, NetResult, ServerAddr, ShadowsocksOutbound, Target};
use znet_transport::{resolve_server, BoxFuture, BoxStreamConn, HostResolver, StreamConn, Transport};

use crate::anytls::encode_target;

/// 单块明文上限（`0x3fff`）。
pub const MAX_CHUNK: usize = 0x3fff;
/// AEAD 认证标签长度。
pub const TAG_LEN: usize = 16;
/// 每块固定开销：2 字节长度 + 两个 tag。
pub const CHUNK_OVERHEAD: usize = 2 + TAG_LEN * 2;
/// HKDF info。
const HKDF_INFO: &[u8] = b"ss-subkey";
/// SS2022 子密钥派生上下文。
const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
/// 读取 / 拷贝缓冲。
const COPY_BUFFER: usize = 16 * 1024;

/// 支持的 AEAD 密码方法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    /// SS2022（预共享密钥 + BLAKE3 派生）。
    Blake3Aes128Gcm,
    /// SS2022（预共享密钥 + BLAKE3 派生）。
    Blake3Aes256Gcm,
}

impl CipherMethod {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Some(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Some(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Blake3Aes256Gcm),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 | Self::Blake3Aes256Gcm => 32,
        }
    }

    /// SIP004：salt 长度等于密钥长度（SS2022 亦然）。
    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn nonce_len(self) -> usize {
        12
    }

    pub fn is_2022(self) -> bool {
        matches!(self, Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm)
    }

    /// 密码 → 主密钥。经典 AEAD 走 MD5 链；2022 走 base64 预共享密钥。
    pub fn master_key(self, password: &str) -> Result<Vec<u8>, AeadError> {
        if self.is_2022() {
            let want = self.key_len();
            let decoded = base64_decode(password)
                .ok_or_else(|| aerr("SS2022 password must be valid base64"))?;
            if decoded.len() != want {
                return Err(aerr(format!(
                    "SS2022 password must decode to {want} bytes, got {}",
                    decoded.len()
                )));
            }
            return Ok(decoded);
        }
        Ok(derive_master_key(self, password.as_bytes()))
    }
}

impl fmt::Display for CipherMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let clean: String = s.trim().to_owned();
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(v) = engine.decode(&clean) {
            return Some(v);
        }
    }
    None
}

// ------------------------------------------------------------------ 密钥派生

/// 密码 → 主密钥：MD5 链派生（`prev = md5(prev || password)`，反复追加）。
pub fn derive_master_key(method: CipherMethod, password: &[u8]) -> Vec<u8> {
    let want = method.key_len();
    let mut key: Vec<u8> = Vec::with_capacity(want + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < want {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        let digest = h.finalize();
        key.extend_from_slice(&digest);
        prev = digest.to_vec();
    }
    key.truncate(want);
    key
}

/// 主密钥 + salt → 会话密钥。
///
/// 经典 AEAD 用 HKDF-SHA1（info = `ss-subkey`）；SS2022 用
/// `BLAKE3 derive_key("shadowsocks 2022 session subkey", psk ‖ salt)`。
pub fn derive_subkey(method: CipherMethod, master: &[u8], salt: &[u8]) -> Vec<u8> {
    if method.is_2022() {
        let mut input = Vec::with_capacity(master.len() + salt.len());
        input.extend_from_slice(master);
        input.extend_from_slice(salt);
        let out = blake3::derive_key(SS2022_SUBKEY_CONTEXT, &input);
        return out[..method.key_len()].to_vec();
    }
    let hk = Hkdf::<Sha1>::new(Some(salt), master);
    let mut out = vec![0u8; method.key_len()];
    hk.expand(HKDF_INFO, &mut out)
        .expect("HKDF output length is valid");
    out
}

// ------------------------------------------------------------------ 错误

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeadError {
    pub message: String,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AeadError {}

fn aerr(msg: impl Into<String>) -> AeadError {
    AeadError {
        message: msg.into(),
    }
}

fn aead_to_io(e: AeadError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}

// ------------------------------------------------------------------ 单块 AEAD

enum CipherState {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl CipherState {
    fn new(method: CipherMethod, key: &[u8]) -> Result<Self, AeadError> {
        if key.len() != method.key_len() {
            return Err(aerr(format!(
                "key length mismatch: {} needs {} bytes, got {}",
                method,
                method.key_len(),
                key.len()
            )));
        }
        Ok(match method {
            CipherMethod::Aes128Gcm | CipherMethod::Blake3Aes128Gcm => {
                Self::Aes128(Box::new(
                    Aes128Gcm::new_from_slice(key).map_err(|_| aerr("invalid AES-128 key"))?,
                ))
            }
            CipherMethod::Aes256Gcm | CipherMethod::Blake3Aes256Gcm => {
                Self::Aes256(Box::new(
                    Aes256Gcm::new_from_slice(key).map_err(|_| aerr("invalid AES-256 key"))?,
                ))
            }
            CipherMethod::ChaCha20IetfPoly1305 => Self::ChaCha(Box::new(
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| aerr("invalid ChaCha20 key"))?,
            )),
        })
    }

    fn seal(&self, nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>, AeadError> {
        match self {
            Self::Aes128(c) => c
                .encrypt(aes_gcm::Nonce::from_slice(nonce), plain)
                .map_err(|_| aerr("AES-128 encryption failed")),
            Self::Aes256(c) => c
                .encrypt(aes_gcm::Nonce::from_slice(nonce), plain)
                .map_err(|_| aerr("AES-256 encryption failed")),
            Self::ChaCha(c) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plain)
                .map_err(|_| aerr("ChaCha20 encryption failed")),
        }
    }

    fn open(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, AeadError> {
        match self {
            Self::Aes128(c) => c
                .decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext)
                .map_err(|_| aerr("AES-128 decryption failed")),
            Self::Aes256(c) => c
                .decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext)
                .map_err(|_| aerr("AES-256 decryption failed")),
            Self::ChaCha(c) => c
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext)
                .map_err(|_| aerr("ChaCha20 decryption failed")),
        }
    }
}

/// 单块 AEAD 上下文：持有会话密钥与 nonce 计数器。
///
/// nonce 按 SIP004 约定是**小端计数器**，每次加密封装后递增。
pub struct AeadContext {
    method: CipherMethod,
    cipher: CipherState,
    nonce: [u8; 24],
}

impl AeadContext {
    pub fn new(method: CipherMethod, subkey: &[u8]) -> Result<Self, AeadError> {
        Ok(Self {
            method,
            cipher: CipherState::new(method, subkey)?,
            nonce: [0u8; 24],
        })
    }

    fn nonce_slice(&self) -> &[u8] {
        &self.nonce[..self.method.nonce_len()]
    }

    fn increment_nonce(&mut self) {
        // 小端递增
        for byte in self.nonce.iter_mut().take(self.method.nonce_len()) {
            let (v, overflow) = byte.overflowing_add(1);
            *byte = v;
            if !overflow {
                return;
            }
        }
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, AeadError> {
        let out = self.cipher.seal(self.nonce_slice(), plain)?;
        self.increment_nonce();
        Ok(out)
    }

    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, AeadError> {
        let out = self.cipher.open(self.nonce_slice(), ciphertext)?;
        self.increment_nonce();
        Ok(out)
    }
}

impl fmt::Debug for AeadContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadContext")
            .field("method", &self.method)
            .finish()
    }
}

// ------------------------------------------------------------------ 分块封包

/// 写侧分块器：首块前插入 salt。
pub struct ChunkSealer {
    ctx: AeadContext,
    salt: Vec<u8>,
    header_sent: bool,
}

impl ChunkSealer {
    /// 用主密钥 + 随机 salt 建立。
    pub fn new(method: CipherMethod, master: &[u8]) -> Result<Self, AeadError> {
        let mut salt = vec![0u8; method.salt_len()];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Self::with_salt(method, master, salt)
    }

    /// 用主密钥 + 指定 salt 建立（测试与已知向量场景）。
    pub fn with_salt(
        method: CipherMethod,
        master: &[u8],
        salt: Vec<u8>,
    ) -> Result<Self, AeadError> {
        if salt.len() != method.salt_len() {
            return Err(aerr(format!(
                "salt length mismatch: {} needs {} bytes, got {}",
                method,
                method.salt_len(),
                salt.len()
            )));
        }
        let subkey = derive_subkey(method, master, &salt);
        Ok(Self {
            ctx: AeadContext::new(method, &subkey)?,
            salt,
            header_sent: false,
        })
    }

    /// 封装一块。明文超过 [`MAX_CHUNK`] 时拒绝而不是静默截断。
    pub fn seal_chunk(&mut self, plain: &[u8]) -> Result<Vec<u8>, AeadError> {
        if plain.len() > MAX_CHUNK {
            return Err(aerr(format!(
                "chunk plaintext exceeds {MAX_CHUNK}: {}",
                plain.len()
            )));
        }
        let mut out = Vec::with_capacity(plain.len() + CHUNK_OVERHEAD + self.salt.len());
        if !self.header_sent {
            out.extend_from_slice(&self.salt);
            self.header_sent = true;
        }
        let len_bytes = (plain.len() as u16).to_be_bytes();
        out.extend_from_slice(&self.ctx.seal(&len_bytes)?);
        out.extend_from_slice(&self.ctx.seal(plain)?);
        Ok(out)
    }
}

/// 读侧分块器。
pub struct ChunkOpener {
    ctx: AeadContext,
}

impl ChunkOpener {
    pub fn new(method: CipherMethod, master: &[u8], salt: &[u8]) -> Result<Self, AeadError> {
        if salt.len() != method.salt_len() {
            return Err(aerr(format!(
                "salt length mismatch: {} needs {} bytes, got {}",
                method,
                method.salt_len(),
                salt.len()
            )));
        }
        let subkey = derive_subkey(method, master, salt);
        Ok(Self {
            ctx: AeadContext::new(method, &subkey)?,
        })
    }

    /// 解密长度字段。
    pub fn open_chunk_part(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, AeadError> {
        if ciphertext.len() != 2 + TAG_LEN {
            return Err(aerr(format!(
                "length block must be {} bytes",
                2 + TAG_LEN
            )));
        }
        self.ctx.open(ciphertext)
    }

    /// 解密负载。
    pub fn open_payload_part(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, AeadError> {
        if ciphertext.len() < TAG_LEN {
            return Err(aerr("payload block too short"));
        }
        self.ctx.open(ciphertext)
    }
}

// ------------------------------------------------------------------ 流式适配

/// Shadowsocks 加密流。
///
/// 读写状态独立：写侧持有 salt 与加密 nonce，读侧在**读到对端的 salt 之后**
/// 才建立解密上下文。
pub struct SsStream {
    inner: BoxStreamConn,
    method: CipherMethod,
    master: Vec<u8>,
    sealer: Option<ChunkSealer>,
    opener: Option<ChunkOpener>,
    /// 已解密、尚未交给调用方的字节
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl SsStream {
    /// 用已使用过的 sealer 构造（首个地址块已由 `SsClient` 写出）。
    fn with_sealer(
        inner: BoxStreamConn,
        method: CipherMethod,
        master: Vec<u8>,
        sealer: ChunkSealer,
    ) -> Self {
        Self {
            inner,
            method,
            master,
            sealer: Some(sealer),
            opener: None,
            plain: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    /// 读满一个块到 `plain`。`Ok(false)` 表示对端已正常关闭。
    async fn fill(&mut self) -> std::io::Result<bool> {
        if self.opener.is_none() {
            let mut salt = vec![0u8; self.method.salt_len()];
            match read_exact(&mut *self.inner, &mut salt).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(e) => return Err(e),
            }
            self.opener = Some(
                ChunkOpener::new(self.method, &self.master, &salt).map_err(aead_to_io)?,
            );
        }

        let mut len_buf = vec![0u8; 2 + TAG_LEN];
        match read_exact(&mut *self.inner, &mut len_buf).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
        let opener = self.opener.as_mut().expect("opener established above");
        let len_plain = opener.open_chunk_part(&len_buf).map_err(aead_to_io)?;
        if len_plain.len() != 2 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "length field did not decrypt to 2 bytes",
            ));
        }
        let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if len > MAX_CHUNK {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("declared chunk length exceeds {MAX_CHUNK}: {len}"),
            ));
        }
        let mut payload = vec![0u8; len + TAG_LEN];
        read_exact(&mut *self.inner, &mut payload).await?;
        let data = opener.open_payload_part(&payload).map_err(aead_to_io)?;

        self.plain = data;
        self.pos = 0;
        Ok(!self.plain.is_empty())
    }

    async fn seal_and_write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let sealer = match self.sealer.as_mut() {
            Some(s) => s,
            None => return Err(std::io::Error::new(std::io::ErrorKind::Other, "sealer missing")),
        };
        for chunk in buf.chunks(MAX_CHUNK) {
            let sealed = sealer.seal_chunk(chunk).map_err(aead_to_io)?;
            self.inner.write_all(&sealed).await?;
        }
        Ok(())
    }
}

impl StreamConn for SsStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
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
                if !self.fill().await? {
                    self.eof = true;
                    return Ok(0);
                }
            }
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move { self.seal_and_write(buf).await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let me = *self;
        let (inner_r, inner_w) = me.inner.split_conn()?;
        let read = SsReadHalf {
            inner: inner_r,
            method: me.method,
            master: me.master.clone(),
            opener: me.opener,
            plain: me.plain,
            pos: me.pos,
            eof: me.eof,
        };
        let write = SsWriteHalf {
            inner: inner_w,
            sealer: me.sealer,
        };
        Some((Box::new(read), Box::new(write)))
    }
}

impl fmt::Debug for SsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsStream")
            .field("method", &self.method)
            .field("buffered", &(self.plain.len() - self.pos))
            .finish()
    }
}

/// SS 流的读半部。
pub struct SsReadHalf {
    inner: BoxStreamConn,
    method: CipherMethod,
    master: Vec<u8>,
    opener: Option<ChunkOpener>,
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl SsReadHalf {
    async fn fill(&mut self) -> std::io::Result<bool> {
        if self.opener.is_none() {
            let mut salt = vec![0u8; self.method.salt_len()];
            match read_exact(&mut *self.inner, &mut salt).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(e) => return Err(e),
            }
            self.opener = Some(
                ChunkOpener::new(self.method, &self.master, &salt).map_err(aead_to_io)?,
            );
        }
        let mut len_buf = vec![0u8; 2 + TAG_LEN];
        match read_exact(&mut *self.inner, &mut len_buf).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
        let opener = self.opener.as_mut().expect("opener established above");
        let len_plain = opener.open_chunk_part(&len_buf).map_err(aead_to_io)?;
        let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if len > MAX_CHUNK {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("declared chunk length exceeds {MAX_CHUNK}: {len}"),
            ));
        }
        let mut payload = vec![0u8; len + TAG_LEN];
        read_exact(&mut *self.inner, &mut payload).await?;
        self.plain = opener.open_payload_part(&payload).map_err(aead_to_io)?;
        self.pos = 0;
        Ok(!self.plain.is_empty())
    }
}

impl StreamConn for SsReadHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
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
                if !self.fill().await? {
                    self.eof = true;
                    return Ok(0);
                }
            }
        })
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "SS read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// SS 流的写半部。
pub struct SsWriteHalf {
    inner: BoxStreamConn,
    sealer: Option<ChunkSealer>,
}

impl StreamConn for SsWriteHalf {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "SS write half cannot read",
            ))
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let sealer = match self.sealer.as_mut() {
                Some(s) => s,
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "sealer missing",
                    ))
                }
            };
            for chunk in buf.chunks(MAX_CHUNK) {
                let sealed = sealer.seal_chunk(chunk).map_err(aead_to_io)?;
                self.inner.write_all(&sealed).await?;
            }
            Ok(())
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }
}

async fn read_exact(inner: &mut dyn StreamConn, buf: &mut [u8]) -> std::io::Result<()> {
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

// ------------------------------------------------------------------ 连接入口

/// Shadowsocks 客户端。
#[derive(Clone)]
pub struct SsClient {
    transport: Arc<dyn Transport>,
    server: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    method: CipherMethod,
    password: String,
}

impl SsClient {
    /// 从密码推导密码方法；不支持时返回 `Unsupported`。
    pub fn new(
        transport: Arc<dyn Transport>,
        server: impl Into<ServerAddr>,
        cipher: &str,
        password: impl Into<String>,
    ) -> NetResult<Self> {
        let method = CipherMethod::from_name(cipher)
            .ok_or_else(|| NetError::Unsupported(format!("shadowsocks cipher {cipher}")))?;
        Ok(Self {
            transport,
            server: server.into(),
            resolver: None,
            method,
            password: password.into(),
        })
    }

    pub fn from_outbound(transport: Arc<dyn Transport>, outbound: &ShadowsocksOutbound) -> NetResult<Self> {
        Self::new(
            transport,
            outbound.server.clone(),
            &outbound.cipher,
            outbound.password.clone(),
        )
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn method(&self) -> CipherMethod {
        self.method
    }

    /// 建立一条到 `target` 的加密流（首块写入 SOCKS5 风格目标地址）。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        if self.password.is_empty() {
            return Err(NetError::Config(
                "shadowsocks password must not be empty".into(),
            ));
        }
        let master = self
            .method
            .master_key(&self.password)
            .map_err(|e| NetError::Config(e.message))?;
        let addr = encode_target(target)?;

        let conn = self
            .transport
            .dial(resolve_server(&self.server, self.resolver.as_deref()).await?)
            .await?;

        let mut sealer =
            ChunkSealer::new(self.method, &master).map_err(|e| NetError::Protocol(e.message))?;
        let first = sealer
            .seal_chunk(&addr)
            .map_err(|e| NetError::Protocol(e.message))?;
        let mut conn = conn;
        conn.write_all(&first).await.map_err(NetError::Io)?;

        Ok(Box::new(SsStream::with_sealer(
            conn, self.method, master, sealer,
        )))
    }
}

/// 供测试与调试使用：把一段明文编成完整块（含 salt）。
pub fn seal_test_chunk(
    method: CipherMethod,
    master: &[u8],
    salt: Vec<u8>,
    plain: &[u8],
) -> Result<Vec<u8>, AeadError> {
    ChunkSealer::with_salt(method, master, salt)?.seal_chunk(plain)
}

/// 供测试与调试使用：解一整块（含 salt）。
pub fn open_test_chunk(
    method: CipherMethod,
    master: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let salt_len = method.salt_len();
    if ciphertext.len() < salt_len + 2 + TAG_LEN {
        return Err(aerr("ciphertext too short"));
    }
    let mut opener = ChunkOpener::new(method, master, &ciphertext[..salt_len])?;
    let len_plain = opener.open_chunk_part(&ciphertext[salt_len..salt_len + 2 + TAG_LEN])?;
    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let payload = &ciphertext[salt_len + 2 + TAG_LEN..];
    if payload.len() != len + TAG_LEN {
        return Err(aerr(format!(
            "payload length mismatch: declared {len}, got {}",
            payload.len().saturating_sub(TAG_LEN)
        )));
    }
    opener.open_payload_part(payload)
}

/// 拷贝缓冲区大小（供 E2E 测试参考）。
pub const TEST_COPY_BUFFER: usize = COPY_BUFFER;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_table_matches_requirements() {
        for (name, method) in [
            ("aes-128-gcm", CipherMethod::Aes128Gcm),
            ("AES-256-GCM", CipherMethod::Aes256Gcm),
            ("chacha20-ietf-poly1305", CipherMethod::ChaCha20IetfPoly1305),
            ("2022-blake3-aes-128-gcm", CipherMethod::Blake3Aes128Gcm),
            ("2022-blake3-aes-256-gcm", CipherMethod::Blake3Aes256Gcm),
        ] {
            assert_eq!(CipherMethod::from_name(name), Some(method));
            assert_eq!(method.salt_len(), method.key_len());
        }
        assert_eq!(CipherMethod::from_name("rc4-md5"), None);
    }

    #[test]
    fn md5_key_chain_is_stable() {
        let key = derive_master_key(CipherMethod::Aes256Gcm, b"password");
        assert_eq!(key.len(), 32);
        // 同一输入必须确定。
        assert_eq!(key, derive_master_key(CipherMethod::Aes256Gcm, b"password"));
        assert_ne!(key, derive_master_key(CipherMethod::Aes256Gcm, b"other"));
    }

    #[test]
    fn classic_aead_round_trip() {
        for method in [
            CipherMethod::Aes128Gcm,
            CipherMethod::Aes256Gcm,
            CipherMethod::ChaCha20IetfPoly1305,
        ] {
            let master = derive_master_key(method, b"secret");
            let salt = vec![7u8; method.salt_len()];
            let sealed = seal_test_chunk(method, &master, salt, b"hello shadowsocks").unwrap();
            let plain = open_test_chunk(method, &master, &sealed).unwrap();
            assert_eq!(plain, b"hello shadowsocks", "{method}");
        }
    }

    #[test]
    fn ss2022_uses_base64_psk_and_blake3() {
        let method = CipherMethod::Blake3Aes128Gcm;
        use base64::Engine;
        let password = base64::engine::general_purpose::STANDARD.encode([9u8; 16]);
        let master = method.master_key(&password).unwrap();
        assert_eq!(master, vec![9u8; 16]);

        let salt = vec![3u8; method.salt_len()];
        let sealed = seal_test_chunk(method, &master, salt, b"ss2022 payload").unwrap();
        let plain = open_test_chunk(method, &master, &sealed).unwrap();
        assert_eq!(plain, b"ss2022 payload");

        // 长度不合法必须报错，而不是静默截断。
        assert!(method.master_key("dG9vLXNob3J0").is_err());
    }

    #[test]
    fn tampering_is_rejected() {
        let method = CipherMethod::Aes128Gcm;
        let master = derive_master_key(method, b"secret");
        let salt = vec![1u8; method.salt_len()];
        let mut sealed = seal_test_chunk(method, &master, salt, b"payload").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        assert!(open_test_chunk(method, &master, &sealed).is_err());
    }

    #[test]
    fn oversized_chunk_is_refused() {
        let method = CipherMethod::Aes128Gcm;
        let mut sealer = ChunkSealer::with_salt(method, &derive_master_key(method, b"x"), vec![0u8; 16])
            .unwrap();
        assert!(sealer.seal_chunk(&vec![0u8; MAX_CHUNK + 1]).is_err());
    }
}