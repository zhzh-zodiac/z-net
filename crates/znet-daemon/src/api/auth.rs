//! 控制通道鉴权与 JSON Lines 编解码。

use serde_json::{json, Value};
use znet_core::{NetError, NetResult};

use super::{Request, Response};

pub const CONTROL_TOKEN_ENV: &str = "ZNET_CONTROL_TOKEN";

/// The installed Windows service shares its token via an ACL-protected file.
pub fn control_token(endpoint: &str) -> Option<String> {
    if let Ok(token) = std::env::var(CONTROL_TOKEN_ENV) {
        return Some(token);
    }
    #[cfg(windows)]
    if endpoint == "tcp://127.0.0.1:17777" {
        let program_files =
            std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles"))?;
        return std::fs::read_to_string(
            std::path::PathBuf::from(program_files)
                .join("z-net")
                .join("control.token"),
        )
        .ok()
        .map(|token| token.trim().to_owned());
    }
    let _ = endpoint;
    None
}

fn control_mac(
    token: &str,
    domain: &str,
    challenge: &str,
    payload: &str,
) -> hmac::Hmac<sha2::Sha256> {
    use hmac::Mac;
    let mut mac = hmac::Hmac::new_from_slice(token.as_bytes()).expect("HMAC accepts any key size");
    mac.update(domain.as_bytes());
    mac.update(challenge.as_bytes());
    mac.update(b"\n");
    mac.update(payload.as_bytes());
    mac
}

pub fn decode_control_challenge<'a>(token: &str, line: &'a str) -> NetResult<&'a str> {
    let line = line.trim_end_matches(['\r', '\n']);
    if let Some((_, nonce)) = line.split_once(' ') {
        if nonce.len() == 64
            && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
            && verify_control_line(token, "challenge:", nonce, line).is_some()
        {
            return Ok(nonce);
        }
    }
    Err(NetError::Protocol(
        "control challenge authentication failed".into(),
    ))
}

pub fn authenticate_control_request(token: &str, nonce: &str, request: &str) -> String {
    sign_control_line(token, "request:", nonce, request)
}

pub(crate) fn sign_control_line(token: &str, domain: &str, challenge: &str, line: &str) -> String {
    use hmac::Mac;
    let payload = line.trim_end_matches(['\r', '\n']);
    let proof = control_mac(token, domain, challenge, payload)
        .finalize()
        .into_bytes();
    format!("{} {payload}\n", hex::encode(proof))
}

pub fn authenticate_control_response<'a>(
    token: &str,
    challenge: &str,
    line: &'a str,
) -> NetResult<&'a str> {
    verify_control_line(
        token,
        "response:",
        challenge,
        line.trim_end_matches(['\r', '\n']),
    )
    .ok_or_else(|| NetError::Protocol("control response authentication failed".into()))
}

pub(crate) fn verify_control_line<'a>(
    token: &str,
    domain: &str,
    challenge: &str,
    line: &'a str,
) -> Option<&'a str> {
    use hmac::Mac;
    let (proof, request) = line.split_once(' ')?;
    let mut bytes = [0; 32];
    hex::decode_to_slice(proof, &mut bytes).ok()?;
    control_mac(token, domain, challenge, request)
        .verify_slice(&bytes)
        .ok()?;
    Some(request)
}

/// 编码一条请求为 JSON Lines 文本（带结尾换行）。
pub fn encode_request(request: &Request) -> NetResult<String> {
    let mut line = serde_json::to_string(request)
        .map_err(|err| NetError::Protocol(format!("encode request: {err}")))?;
    line.push('\n');
    Ok(line)
}

/// 解析一行请求。
pub fn decode_request(line: &str) -> NetResult<Request> {
    let line = line.trim();
    let err = match serde_json::from_str(line) {
        Ok(request) => return Ok(request),
        Err(err) => err,
    };
    if let Ok(Value::Object(mut fields)) = serde_json::from_str(line) {
        if !fields.contains_key("cmd")
            && fields.get("type").and_then(Value::as_str) == Some("scene-group-sub-update")
        {
            fields.remove("type");
            fields.insert("cmd".into(), json!("scene-group-sub-update"));
            return serde_json::from_value(Value::Object(fields))
                .map_err(|err| NetError::Protocol(format!("decode request: {err}")));
        }
    }
    Err(NetError::Protocol(format!("decode request: {err}")))
}

/// 编码一条响应为 JSON Lines 文本（带结尾换行）。
pub fn encode_response(response: &Response) -> NetResult<String> {
    let mut line = serde_json::to_string(response)
        .map_err(|err| NetError::Protocol(format!("encode response: {err}")))?;
    line.push('\n');
    Ok(line)
}

/// 解析一行响应。
pub fn decode_response(line: &str) -> NetResult<Response> {
    serde_json::from_str(line.trim())
        .map_err(|err| NetError::Protocol(format!("decode response: {err}")))
}
