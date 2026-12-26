use znet_stack::StackLimits;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineMode {
    GatewayOnly,
    ProxyOnly,
    Hybrid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineLimits {
    pub stack: StackLimits,
    pub relay_max_bytes: usize,
    pub relay_queue_depth: usize,
    pub relay_reader_buf_bytes: usize,
    pub max_udp_sessions: usize,
    pub max_dns_concurrency: usize,
    pub max_tls_handshakes: usize,
    pub packet_pool_bytes: usize,
    pub max_batch_packets: usize,
    pub max_batch_bytes: usize,
}

impl EngineLimits {
    pub const fn ios_hybrid() -> Self {
        Self {
            stack: StackLimits::ios_hybrid(),
            relay_max_bytes: 1792 * 1024,
            relay_queue_depth: 8,
            relay_reader_buf_bytes: 8192,
            max_udp_sessions: 96,
            max_dns_concurrency: 6,
            max_tls_handshakes: 3,
            packet_pool_bytes: 2 * 1024 * 1024,
            max_batch_packets: 32,
            max_batch_bytes: 65536,
        }
    }
    pub const fn ios_gateway_only() -> Self {
        Self {
            stack: StackLimits {
                socket_buf_bytes: 0,
                max_established_conns: 0,
                max_pending_listeners: 0,
                dns_max_entries: 0,
                ..StackLimits::ios_hybrid()
            },
            relay_max_bytes: 0,
            relay_queue_depth: 0,
            relay_reader_buf_bytes: 0,
            max_tls_handshakes: 0,
            max_udp_sessions: 32,
            ..Self::ios_hybrid()
        }
    }
    pub const fn ios_proxy_only() -> Self {
        Self {
            stack: StackLimits::ios_proxy_only(),
            relay_max_bytes: 2560 * 1024,
            max_udp_sessions: 128,
            max_dns_concurrency: 8,
            max_tls_handshakes: 4,
            ..Self::ios_hybrid()
        }
    }
    pub const fn android_default() -> Self {
        Self {
            stack: StackLimits::android_default(),
            relay_max_bytes: 6 * 1024 * 1024,
            relay_reader_buf_bytes: 16384,
            relay_queue_depth: 16,
            max_udp_sessions: 256,
            max_dns_concurrency: 16,
            max_tls_handshakes: 8,
            ..Self::ios_hybrid()
        }
    }
    pub const fn desktop_default() -> Self {
        Self {
            stack: StackLimits::desktop_default(),
            relay_max_bytes: 64 * 1024 * 1024,
            relay_queue_depth: 32,
            max_udp_sessions: 512,
            max_dns_concurrency: 64,
            max_tls_handshakes: usize::MAX,
            ..Self::android_default()
        }
    }
}
