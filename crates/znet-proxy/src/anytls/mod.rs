//! AnyTLS v2：TCP 客户端与 UoT v2 UDP。
//!
//! - [`client`]：`Transport → TLS → 认证 → 帧`，支持 `skip-cert-verify`、`alpn`、
//!   可协商填充；
//! - [`udp`]：把 UDP 包封进 AnyTLS 流（sing-box UoT v2 Connect 模式）；
//! - [`padding`]：填充方案解析与默认方案；
//! - [`session`]：帧编解码、整形写入与单流读循环。

pub mod client;
pub mod padding;
pub mod session;
pub mod udp;

pub use client::{encode_target, AnyTlsClient};
pub use padding::{PaddingScheme, Step, DEFAULT_SCHEME};
pub use session::{
    client_settings, Frame, CMD_ALERT, CMD_FIN, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS,
    CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING, CMD_WASTE, HEADER_LEN,
};
pub use udp::{
    decode_non_connect_packet, encode_connect_packet, encode_non_connect_packet,
    encode_uot_request, AnyTlsUdpSocket, UOT_MAGIC_HOST, UOT_MAGIC_PORT, UOT_MAX_PAYLOAD,
};
