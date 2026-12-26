use crate::{DnsDispatcher, EngineLimits, EngineMode, L3Classifier, RouteAction};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use znet_rules::RuleEngine;
use znet_stack::TcpTerminator;
use znet_telemetry::TrafficDeltaRing;
use znet_transport::PlatformNetwork;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum EngineState {
    Created,
    Running,
    Stopping,
    Stopped,
}
#[derive(Debug, PartialEq, Eq)]
pub enum EngineError {
    NotCreated,
    NotRunning,
    BatchTooLarge,
    Backpressure,
}

/// Owned work item for a data-plane consumer, never a raw socket payload.
/// Gateway and GatewayDns must pass through WireGuard before UDP send.
#[derive(Debug)]
pub struct RoutedPacket {
    pub action: RouteAction,
    pub packet: Vec<u8>,
}

pub struct ZnetEngine {
    engine_id: u64,
    mode: EngineMode,
    limits: EngineLimits,
    pub classifier: L3Classifier,
    pub dns: DnsDispatcher,
    #[cfg(feature = "gateway")]
    pub tunnel: Option<crate::WireGuardTunnel>,
    pub tcp: Option<TcpTerminator>,
    pub rules: RuleEngine,
    pub traffic: TrafficDeltaRing,
    pub platform: Arc<dyn PlatformNetwork>,
    network_generation: AtomicU64,
    state: EngineState,
    queue: VecDeque<VecDeque<RoutedPacket>>,
    queued_bytes: usize,
}

impl ZnetEngine {
    pub fn new(
        mode: EngineMode,
        limits: EngineLimits,
        classifier: L3Classifier,
        platform: Arc<dyn PlatformNetwork>,
    ) -> Self {
        Self {
            engine_id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            mode,
            limits,
            classifier,
            dns: DnsDispatcher::new(limits.stack),
            #[cfg(feature = "gateway")]
            tunnel: None,
            tcp: (mode != EngineMode::GatewayOnly)
                .then(|| TcpTerminator::with_limits([198, 18, 0, 1].into(), limits.stack)),
            rules: RuleEngine::empty(),
            traffic: TrafficDeltaRing::new(1024),
            network_generation: AtomicU64::new(platform.network_generation()),
            platform,
            state: EngineState::Created,
            queue: VecDeque::new(),
            queued_bytes: 0,
        }
    }
    pub fn engine_id(&self) -> u64 {
        self.engine_id
    }
    pub fn mode(&self) -> EngineMode {
        self.mode
    }
    pub fn limits(&self) -> EngineLimits {
        self.limits
    }
    pub fn state(&self) -> EngineState {
        self.state
    }
    pub fn network_generation(&self) -> u64 {
        self.network_generation.load(Ordering::Acquire)
    }
    pub fn bump_network_generation(&self) -> u64 {
        self.network_generation.fetch_add(1, Ordering::AcqRel) + 1
    }
    pub fn start(&mut self) -> Result<(), EngineError> {
        if self.state != EngineState::Created {
            return Err(EngineError::NotCreated);
        }
        self.state = EngineState::Running;
        Ok(())
    }

    /// Admit whole batches atomically. Policy drops are consumed without allocation.
    pub fn ingest_batch(&mut self, packets: &[&[u8]]) -> Result<usize, EngineError> {
        if self.state != EngineState::Running {
            return Err(EngineError::NotRunning);
        }
        if packets.len() > self.limits.max_batch_packets {
            return Err(EngineError::BatchTooLarge);
        }
        let bytes = packets
            .iter()
            .fold(0usize, |sum, p| sum.saturating_add(p.len()));
        if bytes > self.limits.max_batch_bytes {
            return Err(EngineError::BatchTooLarge);
        }
        if self.queue.len() >= 2 || bytes > self.limits.packet_pool_bytes - self.queued_bytes {
            return Err(EngineError::Backpressure);
        }
        let mut batch = VecDeque::new();
        for packet in packets {
            let action = self.classifier.classify(self.mode, packet);
            if action != RouteAction::DropFailClosed {
                batch.push_back(RoutedPacket {
                    action,
                    packet: packet.to_vec(),
                });
                self.queued_bytes += packet.len();
            }
        }
        let count = batch.len();
        if count > 0 {
            self.queue.push_back(batch)
        }
        Ok(count)
    }

    pub fn drain_outbound(&mut self, max_packets: usize) -> Vec<RoutedPacket> {
        let mut result = Vec::new();
        let mut remaining = self.limits.max_batch_bytes;
        while result.len() < max_packets.min(self.limits.max_batch_packets) {
            let Some(batch) = self.queue.front_mut() else {
                break;
            };
            if batch[0].packet.len() > remaining {
                break;
            }
            let item = batch.pop_front().unwrap();
            if batch.is_empty() {
                self.queue.pop_front();
            }
            self.queued_bytes -= item.packet.len();
            // A disconnect during queueing cannot turn an internal packet into proxy work.
            if matches!(item.action, RouteAction::Gateway | RouteAction::GatewayDns)
                && !self.classifier.gateway_online
            {
                continue;
            }
            remaining -= item.packet.len();
            result.push(item);
        }
        result
    }

    /// Hand remaining work to the owner for disposal before releasing the tunnel.
    pub fn stop(&mut self) -> Vec<RoutedPacket> {
        self.state = EngineState::Stopping;
        let mut pending = Vec::new();
        while !self.queue.is_empty() {
            pending.extend(self.drain_outbound(self.limits.max_batch_packets))
        }
        self.tcp = None;
        #[cfg(feature = "gateway")]
        {
            self.tunnel = None;
        }
        self.state = EngineState::Stopped;
        pending
    }
}
