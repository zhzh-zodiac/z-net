use crate::*;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};
use znet_core::{
    AnyTlsOutbound, HttpOutbound, Hysteria2Outbound, NetError, NetResult, Outbound, ServerAddr,
    ShadowsocksOutbound, Socks5Outbound, TrojanOutbound, VlessOutbound, VmessOutbound,
};
pub const MAX_BODY: usize = 4 * 1024 * 1024;
pub const MAX_NODES: usize = 500;
fn config(message: impl Into<String>) -> NetError {
    NetError::Config(message.into())
}
pub fn decode_base64(s: &str) -> NetResult<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(&clean).ok())
        .ok_or_else(|| config("invalid subscription base64"))
}
pub fn validate_server_host(host: &str) -> NetResult<()> {
    let h = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    // URL-style numeric IPv4 forms (127.1, 2130706433, 0x7f000001)
    // must not bypass the literal-address guard by looking like DNS names.
    if h.parse::<IpAddr>().is_err() {
        if let Ok(url::Host::Ipv4(ip)) = url::Host::parse(&h) {
            return validate_server_host(&ip.to_string());
        }
    }
    let blocked = h == "localhost"
        || h.ends_with(".localhost")
        || match h.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                let o = ip.octets();
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_link_local()
                    || o[0..2] == [10, 144]
            }
            Ok(IpAddr::V6(ip)) => {
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_unicast_link_local()
                    || ip
                        .to_ipv4_mapped()
                        .is_some_and(|v| validate_server_host(&v.to_string()).is_err())
            }
            Err(_) => false,
        };
    if blocked {
        Err(config("subscription server host is forbidden (SSRF)"))
    } else {
        Ok(())
    }
}
fn server(host: &str, port: u16) -> NetResult<ServerAddr> {
    validate_server_host(host)?;
    let h = host.trim_matches(['[', ']']);
    let raw = if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    };
    ServerAddr::parse_direct(&raw).map_err(|_| config("invalid node server or port"))
}
fn percent(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn flag(value: &str) -> bool {
    matches!(value, "1" | "true" | "TRUE" | "True")
}

/// 从小写化的 key 里取布尔 True/1。
fn flag_param(pairs: &[(String, String)], keys: &[&str]) -> bool {
    pairs
        .iter()
        .any(|(k, v)| keys.iter().any(|want| k.eq_ignore_ascii_case(want)) && flag(v))
}

fn param<'a>(pairs: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| keys.iter().any(|want| k.eq_ignore_ascii_case(want)))
        .map(|(_, v)| v.as_str())
}

/// 已知但未实现的传输层。
///
/// 这些网络类型在 VMess / Trojan 里都有各自的封装方式，把它们当成 raw TCP
/// 会静默产生一条永远连不通的节点，因此必须显式跳过。
const UNSUPPORTED_TRANSPORTS: &[&str] = &["grpc", "h2", "kcp", "quic", "httpupgrade"];

/// 校验 `network` / `type` 字段；命中未实现的传输层时返回 `Unsupported`。
fn check_transport(network: &str) -> NetResult<()> {
    let network = network.trim();
    if UNSUPPORTED_TRANSPORTS
        .iter()
        .any(|unsupported| network.eq_ignore_ascii_case(unsupported))
    {
        return Err(NetError::Unsupported(format!(
            "{network} transport is not supported"
        )));
    }
    Ok(())
}

/// `ss://`：SIP002（`base64(method:pass)@host:port`）与 legacy
/// （`base64(method:pass@host:port)`）两种写法。
fn parse_ss(line: &str) -> NetResult<(String, String, Outbound)> {
    let rest = line
        .strip_prefix("ss://")
        .or_else(|| line.strip_prefix("SS://"))
        .ok_or_else(|| config("not a shadowsocks URI"))?;
    let (main, fragment) = match rest.split_once('#') {
        Some((m, f)) => (m.trim_end_matches('/'), Some(percent(f))),
        None => (rest.trim_end_matches('/'), None),
    };
    let (body, query) = match main.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (main, None),
    };

    // SIP002：`base64(method:pass)@host:port`
    let (userinfo_b64, authority) = match body.rsplit_once('@') {
        Some((u, a)) => (Some(u), a),
        None => (None, body),
    };
    let (method, password, host_port) = match userinfo_b64 {
        Some(userinfo) => {
            let decoded = String::from_utf8(decode_base64(userinfo)?)
                .map_err(|_| config("invalid shadowsocks credentials"))?;
            let (method, password) = decoded
                .split_once(':')
                .ok_or_else(|| config("shadowsocks credentials must be method:password"))?;
            (method.to_owned(), password.to_owned(), authority.to_owned())
        }
        None => {
            // legacy：整段是 base64，解开后是 `method:pass@host:port`
            let decoded = String::from_utf8(decode_base64(body)?)
                .map_err(|_| config("invalid shadowsocks URI"))?;
            let (userinfo, host_port) = decoded
                .rsplit_once('@')
                .ok_or_else(|| config("invalid shadowsocks URI"))?;
            let (method, password) = userinfo
                .split_once(':')
                .ok_or_else(|| config("shadowsocks credentials must be method:password"))?;
            (method.to_owned(), password.to_owned(), host_port.to_owned())
        }
    };

    let (host, port) = host_port
        .rsplit_once(':')
        .ok_or_else(|| config("shadowsocks URI missing server:port"))?;
    let port: u16 = port.parse().map_err(|_| config("invalid node port"))?;
    let addr = server(host.trim_matches(['[', ']']), port)?;
    let name = fragment.unwrap_or_else(|| format!("{}:{}", host.trim_matches(['[', ']']), port));
    let pairs = query_pairs(query);
    // `plugin=...` 需要 shadow-tls / v2ray-plugin 之类的额外封装；
    // 静默按普通 SS 直连会生成一条永远连不通的节点，因此与 YAML 解析保持一致。
    if let Some(plugin) = param(&pairs, &["plugin"]).filter(|p| !p.is_empty()) {
        return Err(NetError::Unsupported(format!(
            "ss plugin {plugin:?} is not supported"
        )));
    }
    let udp = param(&pairs, &["udp"]).map(flag).unwrap_or(true);
    let mut o = ShadowsocksOutbound::new("", addr, method, password);
    o.udp = udp;
    Ok((name, "ss".into(), Outbound::Shadowsocks(o)))
}

/// `vmess://base64(json)`（标准 V2RayN 格式）。
fn parse_vmess(line: &str) -> NetResult<(String, String, Outbound)> {
    let rest = line
        .strip_prefix("vmess://")
        .or_else(|| line.strip_prefix("VMESS://"))
        .ok_or_else(|| config("not a vmess URI"))?;
    let decoded = decode_base64(rest.split('#').next().unwrap_or(rest))?;
    let json: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|_| config("invalid vmess JSON"))?;

    // V2RayN 的 JSON 里 `aid` 是字符串，也有客户端写成数字，两种都要认。
    let alter_id = json["aid"]
        .as_u64()
        .or_else(|| json["alterId"].as_u64())
        .or_else(|| json["aid"].as_str().and_then(|s| s.trim().parse().ok()))
        .or_else(|| json["alterId"].as_str().and_then(|s| s.trim().parse().ok()))
        .unwrap_or(0);
    if alter_id != 0 {
        return Err(NetError::Unsupported(format!(
            "vmess alterId={alter_id} (AEAD requires alterId=0)"
        )));
    }
    let uuid = json["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| config("vmess JSON missing id"))?;
    let host = json["add"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| config("vmess JSON missing add"))?;
    let port = json["port"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|p| *p > 0)
        .or_else(|| json["port"].as_str().and_then(|s| s.parse().ok()))
        .ok_or_else(|| config("vmess JSON missing port"))?;
    let addr = server(host.trim_matches(['[', ']']), port)?;

    let network = json["net"].as_str().unwrap_or("tcp");
    check_transport(network)?;
    let tls = json["tls"]
        .as_str()
        .map(|s| s.eq_ignore_ascii_case("tls"))
        .unwrap_or(false);
    let mut o = VmessOutbound::new("", addr, uuid);
    o.security = json["scy"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_owned();
    o.tls = tls;
    o.sni = json["sni"]
        .as_str()
        .or_else(|| json["host"].as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let h = json["host"].as_str().unwrap_or("");
            (!h.is_empty()).then(|| h.to_owned())
        });
    o.skip_cert_verify = json["skip-cert-verify"].as_bool().unwrap_or(false)
        || json["allowInsecure"].as_bool().unwrap_or(false);
    if network.eq_ignore_ascii_case("ws") {
        o.ws_path = Some(json["path"].as_str().unwrap_or("/").to_owned());
        o.ws_host = json["host"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }
    o.udp = json["udp"].as_bool().unwrap_or(true);

    let name = json["ps"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| line.split_once('#').map(|(_, f)| percent(f)))
        .unwrap_or_else(|| format!("{}:{}", host, port));
    Ok((name, "vmess".into(), Outbound::Vmess(o)))
}

fn query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    query
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn uri(line: &str) -> NetResult<(String, String, Outbound)> {
    // 两种协议不是标准 URL：先分派掉。
    let lower = line.get(..10).unwrap_or(line).to_ascii_lowercase();
    if lower.starts_with("ss://") {
        return parse_ss(line);
    }
    if lower.starts_with("vmess://") {
        return parse_vmess(line);
    }
    let is_hy2 = lower.starts_with("hysteria2:") || lower.starts_with("hy2://");

    let u = url::Url::parse(line).map_err(|_| config("invalid node URI"))?;
    let protocol = u.scheme().to_owned();
    let name = u
        .fragment()
        .map(percent)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| u.host_str().unwrap_or("node").into());
    if !matches!(
        protocol.as_str(),
        "anytls" | "socks5" | "http" | "trojan" | "vless" | "hysteria2" | "hy2"
    ) && !is_hy2
    {
        return Err(NetError::Unsupported(protocol));
    }
    let host = u.host_str().ok_or_else(|| config("node missing host"))?;
    let default_port = match protocol.as_str() {
        "http" => Some(80),
        "trojan" | "vless" => Some(443),
        "hysteria2" | "hy2" => Some(443),
        _ => None,
    };
    let addr = server(
        host,
        u.port()
            .or(default_port)
            .ok_or_else(|| config("node missing port"))?,
    )?;
    let user = percent(u.username());
    let pass = u.password().map(percent);
    let pairs = query_pairs(u.query());
    let outbound = match protocol.as_str() {
        "anytls" => {
            let mut o = AnyTlsOutbound::new("", addr, pass.unwrap_or(user));
            for (k, v) in u.query_pairs() {
                match k.as_ref() {
                    "sni" | "peer" => o.sni = Some(v.into_owned()),
                    "insecure" | "allowInsecure" => {
                        o.skip_cert_verify = matches!(v.as_ref(), "1" | "true")
                    }
                    "alpn" => o.alpn = v.split(',').map(str::to_owned).collect(),
                    "udp" => o.udp = v != "0" && v != "false",
                    _ => {}
                }
            }
            Outbound::AnyTls(o)
        }
        "socks5" => {
            let mut o = Socks5Outbound::new("", addr);
            o.username = (!user.is_empty()).then_some(user);
            o.password = pass;
            Outbound::Socks5(o)
        }
        "trojan" => {
            // `trojan://password@host:port`
            let password = pass
                .filter(|p| !p.is_empty())
                .or_else(|| (!user.is_empty()).then_some(user))
                .ok_or_else(|| config("trojan URI missing password"))?;
            let mut o = TrojanOutbound::new("", addr, password);
            o.sni = param(&pairs, &["sni", "peer", "servername"]).map(str::to_owned);
            o.skip_cert_verify =
                flag_param(&pairs, &["allowInsecure", "insecure", "skip-cert-verify"]);
            o.alpn = param(&pairs, &["alpn"])
                .map(|v| {
                    v.split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let trojan_network = param(&pairs, &["type", "network"]).unwrap_or("tcp");
            check_transport(trojan_network)?;
            if trojan_network.eq_ignore_ascii_case("ws") {
                o.ws_path = Some(param(&pairs, &["path"]).unwrap_or("/").to_owned());
                o.ws_host = param(&pairs, &["host"]).map(str::to_owned);
            }
            o.udp = param(&pairs, &["udp"]).map(flag).unwrap_or(true);
            Outbound::Trojan(o)
        }
        "vless" => {
            let uuid = (!user.is_empty())
                .then_some(user)
                .ok_or_else(|| config("vless URI missing uuid"))?;
            let security = param(&pairs, &["security"]).unwrap_or("none");
            if security.eq_ignore_ascii_case("reality")
                || param(&pairs, &["pbk"]).is_some_and(|v| !v.is_empty())
            {
                return Err(NetError::Unsupported(
                    "vless reality is not supported".into(),
                ));
            }
            if let Some(enc) = param(&pairs, &["encryption"]).filter(|v| !v.is_empty()) {
                if !enc.eq_ignore_ascii_case("none") {
                    return Err(NetError::Unsupported(format!(
                        "vless encryption {enc:?} is not supported"
                    )));
                }
            }
            let flow = param(&pairs, &["flow"])
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            if let Some(ref f) = flow {
                if !f.eq_ignore_ascii_case("xtls-rprx-vision")
                    && !f.eq_ignore_ascii_case("xtls-rprx-vision-udp443")
                {
                    return Err(NetError::Unsupported(format!(
                        "vless flow {f:?} is not supported"
                    )));
                }
            }
            let vless_network = param(&pairs, &["type", "network"]).unwrap_or("tcp");
            check_transport(vless_network)?;
            let mut o = VlessOutbound::new("", addr, uuid);
            o.flow = flow;
            o.tls = security.eq_ignore_ascii_case("tls") || security.eq_ignore_ascii_case("xtls");
            o.sni = param(&pairs, &["sni", "peer", "servername"]).map(str::to_owned);
            o.skip_cert_verify =
                flag_param(&pairs, &["allowInsecure", "insecure", "skip-cert-verify"]);
            o.alpn = param(&pairs, &["alpn"])
                .map(|v| {
                    v.split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if vless_network.eq_ignore_ascii_case("ws") {
                o.ws_path = Some(param(&pairs, &["path"]).unwrap_or("/").to_owned());
                o.ws_host = param(&pairs, &["host"]).map(str::to_owned);
            }
            o.udp = param(&pairs, &["udp"]).map(flag).unwrap_or(true);
            Outbound::Vless(o)
        }
        "hysteria2" | "hy2" => {
            let password = pass
                .filter(|p| !p.is_empty())
                .or_else(|| (!user.is_empty()).then_some(user))
                .ok_or_else(|| config("hysteria2 URI missing password"))?;
            let mut o = Hysteria2Outbound::new("", addr, password);
            o.sni = param(&pairs, &["sni", "peer", "servername"]).map(str::to_owned);
            o.skip_cert_verify =
                flag_param(&pairs, &["insecure", "allowInsecure", "skip-cert-verify"]);
            o.obfs = param(&pairs, &["obfs"])
                .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("none"))
                .map(str::to_owned);
            o.obfs_password = param(&pairs, &["obfs-password", "obfs_password"]).map(str::to_owned);
            o.up_mbps = param(&pairs, &["up", "upmbps"]).and_then(|v| v.parse().ok());
            o.down_mbps = param(&pairs, &["down", "downmbps"]).and_then(|v| v.parse().ok());
            Outbound::Hysteria2(o)
        }
        _ => {
            let mut o = HttpOutbound::new("", addr);
            o.username = (!user.is_empty()).then_some(user);
            o.password = pass;
            Outbound::Http(o)
        }
    };
    Ok((name, protocol, outbound))
}
fn yaml_node(v: &serde_yaml::Value) -> NetResult<(String, String, Outbound)> {
    let text = |key: &str| v[key].as_str().unwrap_or("").to_owned();
    let name = text("name");
    let protocol = text("type");
    if !matches!(
        protocol.as_str(),
        "anytls" | "socks5" | "http" | "ss" | "trojan" | "vmess" | "vless" | "hysteria2"
    ) {
        return Err(NetError::Unsupported(protocol));
    }
    let addr = server(
        &text("server"),
        v["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| config("invalid node port"))?,
    )?;
    let outbound = match protocol.as_str() {
        "anytls" => {
            let mut o = AnyTlsOutbound::new("", addr, text("password"));
            o.sni = v["sni"].as_str().map(str::to_owned);
            o.skip_cert_verify = v["skip-cert-verify"].as_bool().unwrap_or(false);
            o.alpn = v["alpn"]
                .as_sequence()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            o.udp = v["udp"].as_bool().unwrap_or(true);
            Outbound::AnyTls(o)
        }
        "socks5" => {
            let mut o = Socks5Outbound::new("", addr);
            o.username = v["username"].as_str().map(str::to_owned);
            o.password = v["password"].as_str().map(str::to_owned);
            o.udp_associate = v["udp"].as_bool().unwrap_or(true);
            Outbound::Socks5(o)
        }
        "ss" => {
            if !v["plugin"].is_null() && v["plugin"].as_str().is_some_and(|p| !p.is_empty()) {
                return Err(NetError::Unsupported(format!(
                    "ss plugin {:?} is not supported",
                    v["plugin"].as_str().unwrap_or("")
                )));
            }
            let cipher = text("cipher");
            if cipher.is_empty() {
                return Err(config("ss node missing cipher"));
            }
            let mut o = ShadowsocksOutbound::new("", addr, cipher, text("password"));
            o.udp = v["udp"].as_bool().unwrap_or(true);
            Outbound::Shadowsocks(o)
        }
        "trojan" => {
            let mut o = TrojanOutbound::new("", addr, text("password"));
            o.sni = v["sni"]
                .as_str()
                .or_else(|| v["servername"].as_str())
                .map(str::to_owned);
            o.skip_cert_verify = v["skip-cert-verify"].as_bool().unwrap_or(false);
            o.alpn = v["alpn"]
                .as_sequence()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let trojan_network = v["network"].as_str().unwrap_or("tcp");
            check_transport(trojan_network)?;
            if trojan_network.eq_ignore_ascii_case("ws") {
                let opts = &v["ws-opts"];
                o.ws_path = Some(
                    opts["path"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("/")
                        .to_owned(),
                );
                o.ws_host = opts["headers"]["Host"]
                    .as_str()
                    .or_else(|| opts["headers"]["host"].as_str())
                    .map(str::to_owned);
            }
            o.udp = v["udp"].as_bool().unwrap_or(true);
            Outbound::Trojan(o)
        }
        "vmess" => {
            let alter_id = v["alterId"]
                .as_u64()
                .or_else(|| v["alterid"].as_u64())
                .unwrap_or(0);
            if alter_id != 0 {
                return Err(NetError::Unsupported(format!(
                    "vmess alterId={alter_id} (AEAD requires alterId=0)"
                )));
            }
            let uuid = text("uuid");
            if uuid.is_empty() {
                return Err(config("vmess node missing uuid"));
            }
            let mut o = VmessOutbound::new("", addr, uuid);
            o.security = v["cipher"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("auto")
                .to_owned();
            o.tls = v["tls"].as_bool().unwrap_or(false);
            o.sni = v["servername"]
                .as_str()
                .or_else(|| v["sni"].as_str())
                .map(str::to_owned);
            o.skip_cert_verify = v["skip-cert-verify"].as_bool().unwrap_or(false);
            let vmess_network = v["network"].as_str().unwrap_or("tcp");
            check_transport(vmess_network)?;
            if vmess_network.eq_ignore_ascii_case("ws") {
                let opts = &v["ws-opts"];
                o.ws_path = Some(
                    opts["path"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("/")
                        .to_owned(),
                );
                o.ws_host = opts["headers"]["Host"]
                    .as_str()
                    .or_else(|| opts["headers"]["host"].as_str())
                    .map(str::to_owned);
            }
            o.udp = v["udp"].as_bool().unwrap_or(true);
            Outbound::Vmess(o)
        }
        "vless" => {
            if !v["reality-opts"].is_null() {
                return Err(NetError::Unsupported(
                    "vless reality is not supported".into(),
                ));
            }
            if let Some(enc) = v["encryption"].as_str().filter(|s| !s.is_empty()) {
                if !enc.eq_ignore_ascii_case("none") {
                    return Err(NetError::Unsupported(format!(
                        "vless encryption {enc:?} is not supported"
                    )));
                }
            }
            let uuid = text("uuid");
            if uuid.is_empty() {
                return Err(config("vless node missing uuid"));
            }
            let flow = v["flow"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(ref f) = flow {
                if !f.eq_ignore_ascii_case("xtls-rprx-vision")
                    && !f.eq_ignore_ascii_case("xtls-rprx-vision-udp443")
                {
                    return Err(NetError::Unsupported(format!(
                        "vless flow {f:?} is not supported"
                    )));
                }
            }
            let vless_network = v["network"].as_str().unwrap_or("tcp");
            check_transport(vless_network)?;
            let mut o = VlessOutbound::new("", addr, uuid);
            o.flow = flow;
            o.tls = v["tls"].as_bool().unwrap_or(false);
            o.sni = v["servername"]
                .as_str()
                .or_else(|| v["sni"].as_str())
                .map(str::to_owned);
            o.skip_cert_verify = v["skip-cert-verify"].as_bool().unwrap_or(false);
            o.alpn = v["alpn"]
                .as_sequence()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if vless_network.eq_ignore_ascii_case("ws") {
                let opts = &v["ws-opts"];
                o.ws_path = Some(
                    opts["path"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("/")
                        .to_owned(),
                );
                o.ws_host = opts["headers"]["Host"]
                    .as_str()
                    .or_else(|| opts["headers"]["host"].as_str())
                    .map(str::to_owned);
            }
            o.udp = v["udp"].as_bool().unwrap_or(true);
            Outbound::Vless(o)
        }
        "hysteria2" => {
            let mut o = Hysteria2Outbound::new("", addr, text("password"));
            o.sni = v["sni"]
                .as_str()
                .or_else(|| v["servername"].as_str())
                .map(str::to_owned);
            o.skip_cert_verify = v["skip-cert-verify"].as_bool().unwrap_or(false);
            o.obfs = v["obfs"]
                .as_str()
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(str::to_owned);
            o.obfs_password = v["obfs-password"]
                .as_str()
                .or_else(|| v["obfs_password"].as_str())
                .map(str::to_owned);
            o.up_mbps = yaml_u32(&v["up"]);
            o.down_mbps = yaml_u32(&v["down"]);
            Outbound::Hysteria2(o)
        }
        _ => {
            let mut o = HttpOutbound::new("", addr);
            o.username = v["username"].as_str().map(str::to_owned);
            o.password = v["password"].as_str().map(str::to_owned);
            o.tls = v["tls"].as_bool().unwrap_or(false);
            if o.tls {
                return Err(NetError::Unsupported("HTTPS proxy".into()));
            }
            Outbound::Http(o)
        }
    };
    Ok((name, protocol, outbound))
}

/// YAML 里的带宽可能是数字、数字字符串，或 `100 Mbps` 这类写法。
fn yaml_u32(v: &serde_yaml::Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).ok();
    }
    let text = v.as_str()?.trim();
    let number: String = text
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    number.parse::<f64>().ok().map(|f| f.round() as u32)
}
pub fn classify_region(name: &str) -> (&'static str, &'static str) {
    static PATTERNS: std::sync::OnceLock<Vec<regex::Regex>> = std::sync::OnceLock::new();
    let patterns =
        PATTERNS.get_or_init(|| {
            [
        "香港|hong[ -]?kong|\\bhk\\b|🇭🇰",
        "新加坡|singapore|\\bsg\\b|🇸🇬",
        "台湾|台灣|taiwan|\\btw\\b|🇹🇼",
        "日本|japan|tokyo|\\bjp\\b|🇯🇵",
        "美国|美國|united states|america|\\busa?\\b|🇺🇸",
        "韩国|韓國|korea|\\bkr\\b|🇰🇷",
        "英国|英國|united kingdom|britain|\\b(uk|gb)\\b|🇬🇧",
        "欧洲|歐洲|europe|德国|德國|法国|法國|germany|france|\\b(eu|de|fr|nl)\\b|🇪🇺|🇩🇪|🇫🇷|🇳🇱",
    ].iter().map(|p| regex::Regex::new(&format!("(?i){p}")).expect("static region regex")).collect()
        });
    for (i, p) in patterns.iter().enumerate() {
        if p.is_match(name) {
            return REGIONS[i];
        }
    }
    REGIONS[8]
}
pub const MAX_RULES_PER_SUBSCRIPTION: usize = 50_000;

fn clash_rules(entries: &[serde_yaml::Value]) -> crate::ParsedSubscriptionRules {
    let mut result = crate::ParsedSubscriptionRules::default();
    let mut direct = HashSet::new();
    let mut proxy = HashSet::new();
    let mut seen = 0;
    for entry in entries {
        let raw = entry
            .as_str()
            .map(|line| line.split('#').next().unwrap_or_default().trim());
        if raw == Some("") {
            continue;
        }
        seen += 1;
        if seen <= MAX_RULES_PER_SUBSCRIPTION {
            if let Some((rule, policy)) = raw.and_then(clash_rule) {
                match policy.to_ascii_uppercase().as_str() {
                    "DIRECT" => {
                        if direct.insert(rule.clone()) {
                            result.direct.push(rule);
                        }
                    }
                    "REJECT" | "REJECT-DROP" => result.rejected_count += 1,
                    _ => {
                        if proxy.insert(rule.clone()) {
                            result.proxy.push(rule);
                        }
                    }
                }
                continue;
            }
        }
        result.skipped_count += 1;
        if result.skipped_samples.len() < 50 {
            result.skipped_samples.push(
                raw.unwrap_or("<non-string rule>")
                    .chars()
                    .take(512)
                    .collect(),
            );
        }
    }
    result
}

fn clash_rule(raw: &str) -> Option<(String, &str)> {
    let mut cols = raw.split(',').map(str::trim);
    let kind = cols.next()?.to_ascii_uppercase();
    let value = cols.next()?;
    let policy = cols.next().filter(|text| !text.is_empty())?;
    let option = cols.next().filter(|value| !value.is_empty());
    if cols.next().is_some() {
        return None;
    }
    let ip = match kind.as_str() {
        "IP-CIDR" | "IP-CIDR6" => true,
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "PROCESS-NAME" | "PROCESS-PATH-REGEX" => {
            false
        }
        _ => return None,
    };
    if ip {
        let cidr = znet_rules::IpCidr::parse(value).ok()?;
        if cidr.network().is_ipv6() != (kind == "IP-CIDR6") {
            return None;
        }
    }
    let mut rule = format!("{kind},{value}");
    if let Some(option) = option {
        if !ip || !option.eq_ignore_ascii_case("no-resolve") {
            return None;
        }
        rule.push_str(",no-resolve");
    }
    znet_rules::Rule::parse(&rule).ok()?;
    Some((rule, policy))
}

pub fn parse_subscription(config: &SubscriptionConfig, body: &str) -> NetResult<SubscriptionCache> {
    config.validate()?;
    if body.len() > MAX_BODY {
        return Err(config_error("subscription body exceeds 4 MiB"));
    }
    let mut text = body.trim_start_matches('\u{feff}').trim().to_owned();
    if text.to_ascii_lowercase().contains("<!doctype")
        || text.to_ascii_lowercase().contains("<html")
    {
        return Err(config_error("HTML is not a subscription"));
    }
    if !text.contains("://") && !text.contains("proxies:") {
        text = String::from_utf8(decode_base64(&text)?)
            .map_err(|_| config_error("subscription is not UTF-8"))?;
    }
    let lower = text.trim_start().to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<html") {
        return Err(config_error("HTML is not a subscription"));
    }
    let include =
        regex::Regex::new(&config.include_regex).map_err(|e| config_error(e.to_string()))?;
    let exclude =
        regex::Regex::new(&config.exclude_regex).map_err(|e| config_error(e.to_string()))?;
    let mut rules = crate::ParsedSubscriptionRules::default();
    let mut entries = Vec::new();
    if text.contains("proxies:") {
        let root: serde_yaml::Value =
            serde_yaml::from_str(&text).map_err(|_| config_error("invalid Clash YAML"))?;
        let proxies = root["proxies"]
            .as_sequence()
            .ok_or_else(|| config_error("missing proxies list"))?;
        if proxies.len() > MAX_NODES {
            return Err(config_error("subscription exceeds 500 nodes"));
        }
        if let Some(entries) = root["rules"].as_sequence() {
            rules = clash_rules(entries);
        }
        for v in proxies {
            entries.push((
                v["name"].as_str().unwrap_or("node").to_owned(),
                v["type"].as_str().unwrap_or("unknown").to_owned(),
                yaml_node(v),
            ));
        }
    } else {
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            if entries.len() >= MAX_NODES {
                return Err(config_error("subscription exceeds 500 nodes"));
            }
            let scheme = line
                .split_once("://")
                .map(|(s, _)| s)
                .unwrap_or("unknown")
                .to_owned();
            let name = line
                .split_once('#')
                .map(|(_, s)| percent(s))
                .unwrap_or_else(|| "node".into());
            entries.push((name, scheme, uri(line)));
        }
    }
    let mut cache = SubscriptionCache {
        id: config.id.clone(),
        fetched_at_millis: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
        userinfo: None,
        profile_title: None,
        update_interval_hours: None,
        nodes: Vec::new(),
        skipped: Vec::new(),
        regions: Vec::new(),
        rules,
    };
    let mut used = HashSet::new();
    let mut counts = HashMap::<String, usize>::new();
    for (fallback, protocol, result) in entries {
        let (raw, _, mut outbound) = match result {
            Ok(v) => v,
            Err(e) => {
                cache.skipped.push(SkippedNode {
                    name: fallback,
                    protocol,
                    reason: e.to_string(),
                });
                continue;
            }
        };
        let raw = if raw.is_empty() {
            "node".to_owned()
        } else {
            raw
        };
        if (!config.exclude_regex.is_empty() && exclude.is_match(&raw)) || !include.is_match(&raw) {
            cache.skipped.push(SkippedNode {
                name: raw,
                protocol,
                reason: "filtered by subscription regex".into(),
            });
            continue;
        }
        let count = counts.entry(raw.clone()).or_default();
        let mut name = raw.clone();
        while !used.insert(name.clone()) {
            *count += 1;
            name = format!("{raw} ({})", *count + 1);
        }
        let full = format!("sub:{}/{name}", config.id);
        match &mut outbound {
            Outbound::AnyTls(o) => o.name = full.clone(),
            Outbound::Http(o) => o.name = full.clone(),
            Outbound::Socks5(o) => o.name = full.clone(),
            Outbound::Shadowsocks(o) => o.name = full.clone(),
            Outbound::Trojan(o) => o.name = full.clone(),
            Outbound::Vmess(o) => o.name = full.clone(),
            Outbound::Vless(o) => o.name = full.clone(),
            Outbound::Hysteria2(o) => o.name = full.clone(),
            _ => unreachable!(),
        }
        let (code, label) = classify_region(&raw);
        cache.nodes.push(ParsedNode {
            raw_name: raw,
            outbound_name: full,
            region_code: code.into(),
            region_label: label.into(),
            outbound,
        });
    }
    if cache.nodes.is_empty() {
        return Err(config_error("subscription contains no valid nodes"));
    }
    for (code, label) in REGIONS {
        let nodes: Vec<_> = cache
            .nodes
            .iter()
            .filter(|n| n.region_code == *code)
            .map(|n| n.outbound_name.clone())
            .collect();
        if !nodes.is_empty() {
            cache.regions.push(RegionSummary {
                code: (*code).into(),
                label: (*label).into(),
                group_name: format!("sub:{}:{code}", config.id),
                nodes,
            });
        }
    }
    Ok(cache)
}
fn config_error(s: impl Into<String>) -> NetError {
    NetError::Config(s.into())
}

#[cfg(test)]
mod clash_rule_tests {
    use super::*;

    #[test]
    fn imports_supported_rules_in_order_and_reports_skips() {
        let config = SubscriptionConfig {
            id: "rules".into(),
            ..Default::default()
        };
        let body = r#"
proxies:
  - {name: HK, type: socks5, server: 192.0.2.1, port: 1080}
rules:
  - "domain-suffix,apple.com,DiReCt # example"
  - DOMAIN-SUFFIX,apple.com,DIRECT
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,节点选择,no-resolve
  - DOMAIN,example.net,国外流量
  - DOMAIN,blocked.test,reject-drop
  - DOMAIN,blocked2.test,REJECT
  - GEOIP,CN,DIRECT
  - DST-PORT,443,PROXY
  - MATCH,节点选择
  - IP-CIDR,192.0.2.0/33,DIRECT
  - PROCESS-PATH-REGEX,[,PROXY
  - " "
"#;
        let cache = parse_subscription(&config, body).unwrap();
        assert_eq!(
            cache.rules.direct,
            ["DOMAIN-SUFFIX,apple.com", "IP-CIDR,192.0.2.0/24,no-resolve"]
        );
        assert_eq!(
            cache.rules.proxy,
            ["IP-CIDR6,2001:db8::/32,no-resolve", "DOMAIN,example.net"]
        );
        assert_eq!(cache.rules.rejected_count, 2);
        assert_eq!(cache.rules.skipped_count, 5);
        assert_eq!(cache.rules.skipped_samples[2], "MATCH,节点选择");

        let disabled = SubscriptionConfig {
            import_rules: false,
            ..config.clone()
        };
        assert_eq!(
            parse_subscription(&disabled, body).unwrap().rules,
            cache.rules
        );

        let mut legacy = serde_json::to_value(cache).unwrap();
        legacy.as_object_mut().unwrap().remove("rules");
        let restored: SubscriptionCache = serde_json::from_value(legacy).unwrap();
        assert_eq!(restored.rules, crate::ParsedSubscriptionRules::default());
        let uri = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "socks5://192.0.2.1:1080#HK",
        );
        assert_eq!(
            parse_subscription(&config, &uri).unwrap().rules,
            restored.rules
        );
    }

    #[test]
    fn reports_unsupported_fourth_column_options_as_skipped() {
        let unsupported = [
            "IP-CIDR,192.168.1.0/24,DIRECT,src",
            "DOMAIN,example.test,PROXY,extra",
            "DOMAIN,example.test,DIRECT,no-resolve",
        ];
        let entries = unsupported.map(|rule| serde_yaml::Value::String(rule.into()));
        let parsed = clash_rules(&entries);

        assert!(parsed.direct.is_empty());
        assert!(parsed.proxy.is_empty());
        assert_eq!(parsed.skipped_count, unsupported.len());
        assert_eq!(parsed.skipped_samples, unsupported);
        assert_eq!(
            clash_rule("DOMAIN,example.test,DIRECT, "),
            Some(("DOMAIN,example.test".into(), "DIRECT"))
        );
    }

    #[test]
    fn caps_rules_and_skip_samples() {
        let entries = vec![
            serde_yaml::Value::String("DOMAIN,example.test,PROXY".into());
            MAX_RULES_PER_SUBSCRIPTION + 60
        ];
        let parsed = clash_rules(&entries);
        assert_eq!(parsed.proxy, ["DOMAIN,example.test"]);
        assert_eq!(parsed.skipped_count, 60);
        assert_eq!(parsed.skipped_samples.len(), 50);
    }
}
