use boringtun::noise::{errors::WireGuardError, Tunn};
pub use boringtun::{
    noise::TunnResult,
    x25519::{PublicKey, StaticSecret},
};
use std::{net::SocketAddr, time::Duration};

pub struct WireGuardTunnel {
    inner: Tunn,
    endpoint: SocketAddr,
    // Empty decapsulation flushes plaintext queued before the handshake.
    // Keep a conservative bound for boringtun's unchecked output requirement.
    flush_size: usize,
}
#[derive(Debug)]
pub struct TunnelStats {
    pub handshake_age: Option<Duration>,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
    pub loss: f32,
    pub rtt_ms: Option<u32>,
}

impl WireGuardTunnel {
    pub fn new(
        private: StaticSecret,
        peer: PublicKey,
        psk: Option<[u8; 32]>,
        endpoint: SocketAddr,
        keepalive: Option<u16>,
        index: u32,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            inner: Tunn::new(private, peer, psk, keepalive, index, None)?,
            endpoint,
            flush_size: 148,
        })
    }
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
    /// Called by the transport after authenticating a roaming peer.
    pub fn update_endpoint(&mut self, endpoint: SocketAddr) {
        self.endpoint = endpoint
    }
    pub fn stats(&self) -> TunnelStats {
        let (handshake_age, tx_bytes, rx_bytes, loss, rtt_ms) = self.inner.stats();
        TunnelStats {
            handshake_age,
            tx_bytes,
            rx_bytes,
            loss,
            rtt_ms,
        }
    }
    pub fn encapsulate_ip<'a>(&mut self, ip_packet: &[u8], out: &'a mut [u8]) -> TunnResult<'a> {
        let needed = (ip_packet.len() + 32).max(148);
        if out.len() < needed {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        }
        self.flush_size = self.flush_size.max(needed);
        self.inner.encapsulate(ip_packet, out)
    }
    /// Repeat with an empty datagram after WriteToNetwork to drain queued data.
    pub fn decapsulate_udp<'a>(&mut self, datagram: &[u8], out: &'a mut [u8]) -> TunnResult<'a> {
        let needed = if datagram.is_empty() {
            self.flush_size
        } else {
            datagram.len().max(148)
        };
        if out.len() < needed {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        }
        self.inner
            .decapsulate(Some(self.endpoint.ip()), datagram, out)
    }
    pub fn update_timers<'a>(&mut self, out: &'a mut [u8]) -> TunnResult<'a> {
        if out.len() < 148 {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        }
        self.inner.update_timers(out)
    }
}
