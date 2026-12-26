/// Per-stack resource limits. Presets preserve the existing desktop behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackLimits {
    pub socket_buf_bytes: usize,
    pub max_established_conns: usize,
    pub max_pending_listeners: usize,
    pub device_queue_depth: usize,
    pub dns_max_entries: usize,
    pub udp_mtu: usize,
}

impl StackLimits {
    pub const fn desktop_default() -> Self {
        Self {
            socket_buf_bytes: 64 * 1024,
            max_established_conns: 2048,
            max_pending_listeners: 512,
            device_queue_depth: 1024,
            dns_max_entries: 8192,
            udp_mtu: 1472,
        }
    }
    pub const fn ios_proxy_only() -> Self {
        Self {
            socket_buf_bytes: 16 * 1024,
            max_established_conns: 112,
            max_pending_listeners: 16,
            device_queue_depth: 64,
            dns_max_entries: 2048,
            udp_mtu: 1280,
        }
    }
    pub const fn ios_hybrid() -> Self {
        Self {
            socket_buf_bytes: 12 * 1024,
            max_established_conns: 96,
            max_pending_listeners: 12,
            device_queue_depth: 48,
            dns_max_entries: 1024,
            udp_mtu: 1280,
        }
    }
    pub const fn android_default() -> Self {
        Self {
            socket_buf_bytes: 32 * 1024,
            max_established_conns: 256,
            max_pending_listeners: 32,
            device_queue_depth: 128,
            dns_max_entries: 4096,
            udp_mtu: 1280,
        }
    }
}

impl Default for StackLimits {
    fn default() -> Self {
        Self::desktop_default()
    }
}
