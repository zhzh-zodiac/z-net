//! Bounded, best-effort telemetry. Only the collector and control plane lock the store.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 流存活探针抽象：解耦 `znet-diagnostics` 与 `znet-daemon::conns::Cancellation`。
pub trait FlowLiveness: Send + Sync {
    /// 流是否仍处于存活（未取消）状态。
    fn is_live(&self) -> bool;
}

/// 告警状态迁移审计日志回调。
pub type AuditSink = Arc<dyn Fn(&str) + Send + Sync>;

fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

const WINDOW: u64 = 30_000;
const COOLDOWN: u64 = 300_000;
const CAPACITY: usize = 256;
const MAX_SPRAY_REPORTS: usize = 32;
const MAX_REJECTED_PORT_SAMPLES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertCode {
    StunPathSplit,
    ConePoolPressure,
    AdfBlockedInbound,
    RouteOrDnsHijacked,
    DirectOutage,
    UdpPortSpray,
    FakeIpMappingMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertConfidence {
    Suspected,
    Confirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    Observing,
    Active,
    Recovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticsHealth {
    Healthy,
    Degraded,
    Unhealthy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SuggestedAction {
    AddFakeIpFilter { pattern: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertSummary {
    pub id: String,
    pub code: AlertCode,
    pub severity: AlertSeverity,
    pub confidence: AlertConfidence,
    pub state: AlertState,
    pub scope: String,
    pub occurrences: u32,
    pub first_seen_millis: u64,
    pub last_seen_millis: u64,
    pub summary: String,
    pub suggested_action: Option<SuggestedAction>,
    pub related_alert_id: Option<String>,
    pub last_notification_millis: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsSummary {
    pub observed_at_millis: u64,
    pub health: DiagnosticsHealth,
    pub active_count: usize,
    pub top_alerts: Vec<AlertSummary>,
}

#[derive(Debug, Serialize)]
pub struct DiagnosticsDetails {
    pub summary: DiagnosticsSummary,
    pub alerts: Vec<AlertSummary>,
    pub counters: [u64; Counter::COUNT],
    pub counter_names: [&'static str; Counter::COUNT],
    pub direct_exits: Vec<DirectExitEvidence>,
    pub dropped_observations: u64,
    pub takeover_epoch: u32,
    pub network_generation: u32,
}

#[derive(Debug, Clone, Copy)]
pub enum Counter {
    PendingLimit,
    PoolNoIdle,
    BindError,
    BindTimeout,
    AllowedIpEvicted,
    ExactCancelled,
    PermissionExpired,
    RecentlyEvicted,
    SourceIpUnpermitted,
    UdpPortSprayThrottled,
    UdpGuardTargetLimit,
}
impl Counter {
    const COUNT: usize = 11;
    const NAMES: [&str; Self::COUNT] = [
        "pending_limit",
        "pool_no_idle",
        "bind_error",
        "bind_timeout",
        "allowed_ip_evicted",
        "exact_cancelled",
        "permission_expired",
        "recently_evicted",
        "source_ip_unpermitted",
        "udp_port_spray_throttled",
        "udp_guard_target_limit",
    ];
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct DirectCounts {
    pub connected: u32,
    pub timeouts: u32,
    pub other_errors: u32,
    pub dns_success: u32,
    pub dns_negative: u32,
    pub dns_timeouts: u32,
    pub dns_errors: u32,
    pub dns_elapsed_ms: u64,
}

impl DirectCounts {
    fn add(&mut self, other: Self) {
        self.connected = self.connected.saturating_add(other.connected);
        self.timeouts = self.timeouts.saturating_add(other.timeouts);
        self.other_errors = self.other_errors.saturating_add(other.other_errors);
        self.dns_success = self.dns_success.saturating_add(other.dns_success);
        self.dns_negative = self.dns_negative.saturating_add(other.dns_negative);
        self.dns_timeouts = self.dns_timeouts.saturating_add(other.dns_timeouts);
        self.dns_errors = self.dns_errors.saturating_add(other.dns_errors);
        self.dns_elapsed_ms = self.dns_elapsed_ms.saturating_add(other.dns_elapsed_ms);
    }

    fn valid(self) -> u32 {
        self.connected.saturating_add(self.timeouts)
    }
}

#[derive(Debug, Serialize)]
pub struct DirectExitEvidence {
    pub interface: String,
    pub last_line: String,
    pub latest_window: DirectCounts,
    pub last_two_minutes: DirectCounts,
    pub last_ten_minutes: DirectCounts,
}

#[derive(Clone, Copy)]
pub enum DirectResult {
    Connected,
    TimedOut,
    OtherError,
}

pub enum DnsResult {
    Resolved,
    Negative,
    TimedOut,
    OtherError,
}

pub enum Probe {
    Healthy,
    Unverified,
    Healed(String),
    Mismatch(String),
}

pub enum Observation {
    Counter(Counter),
    AdfBurst {
        client: SocketAddr,
    },
    RoutedSent {
        client: SocketAddr,
        domain: Arc<str>,
        process: Option<Arc<str>>,
        stun: bool,
        live: Weak<dyn FlowLiveness>,
    },
    ConeSent {
        client: SocketAddr,
        socket: u64,
        live: Weak<dyn FlowLiveness>,
    },
    Health {
        scope: Arc<str>,
        probe: Probe,
    },
    DirectDns {
        scope: Arc<str>,
        line: Arc<str>,
        elapsed_ms: u64,
        result: DnsResult,
    },
    DirectDial {
        scope: Arc<str>,
        line: Arc<str>,
        target: IpAddr,
        result: DirectResult,
    },
    FakeIpMissing {
        client: SocketAddr,
        port: u16,
        is_udp: bool,
        recently_removed: bool,
    },
}

pub fn stun_packet(payload: &[u8]) -> bool {
    payload.len() >= 20
        && payload[0] & 0xc0 == 0
        && payload[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && usize::from(u16::from_be_bytes([payload[2], payload[3]])) + 20 == payload.len()
}

#[derive(Clone)]
pub struct Observer {
    collector: Arc<DiagnosticsAggregator>,
    generation: u64,
}
impl Observer {
    pub fn record(&self, observation: Observation) {
        if self.generation != self.collector.generation.load(Relaxed) {
            return;
        }
        if self
            .collector
            .tx
            .try_send((self.generation, self.collector.elapsed(), observation))
            .is_err()
        {
            self.collector.dropped.fetch_add(1, Relaxed);
        }
    }
    pub fn udp_port_throttled(
        &self,
        scope: Arc<str>,
        target: IpAddr,
        port: u16,
        process: Option<Arc<str>>,
        rejected: u32,
        port_limit: bool,
    ) {
        let collector = &self.collector;
        if !port_limit {
            collector
                .udp_guard_target_limit
                .fetch_add(u64::from(rejected), Relaxed);
            return;
        }
        collector
            .udp_port_spray_throttled
            .fetch_add(u64::from(rejected), Relaxed);
        let mut pending = collector.spray.lock().unwrap();
        if self.generation != collector.generation.load(Relaxed) {
            return;
        }
        let now = collector.elapsed();
        let key = SprayKey {
            generation: self.generation,
            window: now / WINDOW,
            scope,
            target,
        };
        if pending.len() >= MAX_SPRAY_REPORTS && !pending.contains_key(&key) {
            collector.dropped.fetch_add(1, Relaxed);
            return;
        }
        let window = pending.entry(key).or_default();
        window.rejected = window.rejected.saturating_add(rejected);
        if window.ports.len() < MAX_REJECTED_PORT_SAMPLES {
            window.ports.insert(port);
        }
        window.last_seen = now;
        if process.is_some() {
            window.process = process;
        }
    }
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct SprayKey {
    generation: u64,
    window: u64,
    scope: Arc<str>,
    target: IpAddr,
}

#[derive(Default)]
struct SprayWindow {
    rejected: u32,
    ports: std::collections::HashSet<u16>,
    last_seen: u64,
    process: Option<Arc<str>>,
}

type SprayWindows = Mutex<HashMap<SprayKey, SprayWindow>>;

type Event = (u64, u64, Observation);

pub struct DiagnosticsAggregator {
    tx: mpsc::SyncSender<Event>,
    store: Arc<Mutex<Store>>,
    generation: Arc<AtomicU64>,
    dropped: AtomicU64,
    udp_port_spray_throttled: AtomicU64,
    udp_guard_target_limit: AtomicU64,
    spray: Arc<SprayWindows>,
    started: Instant,
    audit_sink: Option<AuditSink>,
}

impl Default for DiagnosticsAggregator {
    fn default() -> Self {
        Self::new_inner(None)
    }
}

impl DiagnosticsAggregator {
    /// 构造带审计日志回调的诊断聚合器。
    pub fn with_audit_sink(sink: AuditSink) -> Self {
        Self::new_inner(Some(sink))
    }

    fn new_inner(audit_sink: Option<AuditSink>) -> Self {
        let (tx, rx) = mpsc::sync_channel(2048);
        let started = Instant::now();
        let store = Arc::new(Mutex::new(Store::new(now_unix_millis())));
        let generation = Arc::new(AtomicU64::new(0));
        let worker_store = store.clone();
        let worker_generation = generation.clone();
        let spray = Arc::new(SprayWindows::default());
        let worker_spray = spray.clone();
        let worker_audit = audit_sink.clone();
        std::thread::Builder::new()
            .name("znet-diagnostics".into())
            .spawn(move || {
                let mut reported_window = 0;
                loop {
                    let event = rx.recv_timeout(Duration::from_millis(250));
                    if matches!(event, Err(mpsc::RecvTimeoutError::Disconnected)) {
                        break;
                    }
                    let transitions = {
                        let mut store = worker_store.lock().unwrap();
                        let current = worker_generation.load(Relaxed);
                        let now = started.elapsed().as_millis() as u64;
                        store.set_generation(current, now);
                        if now / WINDOW > reported_window {
                            reported_window = now / WINDOW;
                            let mut pending = worker_spray.lock().unwrap();
                            let mut ready = Vec::new();
                            pending.retain(|key, window| {
                                if key.generation != current {
                                    return false;
                                }
                                if key.window < now / WINDOW {
                                    ready.push((key.clone(), std::mem::take(window)));
                                    return false;
                                }
                                true
                            });
                            drop(pending);
                            for (key, window) in ready {
                                if key.generation == current {
                                    store.record_spray(key, window);
                                }
                            }
                        }
                        if let Ok((generation, at, observation)) = event {
                            if generation == current {
                                store.ingest(at, observation);
                            }
                        } else {
                            store.tick(now);
                        }
                        store.take_transitions()
                    };
                    log_transitions(worker_audit.as_ref(), transitions);
                }
            })
            .expect("start diagnostics collector");
        Self {
            tx,
            store,
            generation,
            dropped: AtomicU64::new(0),
            udp_port_spray_throttled: AtomicU64::new(0),
            udp_guard_target_limit: AtomicU64::new(0),
            spray,
            started,
            audit_sink,
        }
    }
}

impl DiagnosticsAggregator {
    fn elapsed(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn observer(self: &Arc<Self>) -> Observer {
        Observer {
            collector: self.clone(),
            generation: self.generation.load(Relaxed),
        }
    }

    pub fn advance_takeover(&self) {
        self.advance_generation(1 << 32);
    }

    pub fn advance_network(&self) {
        self.advance_generation(1);
    }

    fn advance_generation(&self, increment: u64) {
        let mut store = self.store.lock().unwrap();
        let mut pending = self.spray.lock().unwrap();
        let generation = self.generation.fetch_add(increment, Relaxed) + increment;
        pending.clear();
        drop(pending);
        store.set_generation(generation, self.elapsed());
        let transitions = store.take_transitions();
        drop(store);
        log_transitions(self.audit_sink.as_ref(), transitions);
    }

    pub fn summary(&self) -> DiagnosticsSummary {
        self.store.lock().unwrap().summary(self.elapsed())
    }

    pub fn details(&self, limit: Option<usize>, alert_id: Option<&str>) -> DiagnosticsDetails {
        let store = self.store.lock().unwrap();
        let generation = store.generation;
        let mut alerts: Vec<_> = store
            .history
            .iter()
            .chain(store.rules.values().filter_map(|rule| {
                rule.alert
                    .as_ref()
                    .filter(|alert| alert.state != AlertState::Observing)
            }))
            .cloned()
            .collect();
        alerts.sort_by(alert_order);
        let summary = store.summary(self.elapsed());
        alerts.retain(|a| alert_id.is_none_or(|id| id == a.id));
        alerts.truncate(limit.unwrap_or(50).min(CAPACITY));
        let mut counters = store.counters;
        counters[Counter::UdpPortSprayThrottled as usize] =
            self.udp_port_spray_throttled.load(Relaxed);
        counters[Counter::UdpGuardTargetLimit as usize] = self.udp_guard_target_limit.load(Relaxed);
        DiagnosticsDetails {
            summary,
            alerts,
            counters,
            counter_names: Counter::NAMES,
            direct_exits: if limit != Some(0) {
                store.direct_evidence(self.elapsed())
            } else {
                Vec::new()
            },
            dropped_observations: self.dropped.load(Relaxed),
            takeover_epoch: (generation >> 32) as u32,
            network_generation: generation as u32,
        }
    }
}

fn alert_order(a: &AlertSummary, b: &AlertSummary) -> std::cmp::Ordering {
    (
        b.state == AlertState::Active,
        b.severity,
        b.last_seen_millis,
        &b.id,
    )
        .cmp(&(
            a.state == AlertState::Active,
            a.severity,
            a.last_seen_millis,
            &a.id,
        ))
}

#[derive(Default)]
struct Rule {
    transition: Option<&'static str>,
    spray_scope: Option<Arc<str>>,
    alert: Option<AlertSummary>,
    window: Window,
    window_index: u64,
    bad: u8,
    healthy: u8,
    recent_episodes: VecDeque<u64>,
    last_notification: Option<u64>,
    last_drift: Option<u64>,
    last_probe_mismatched: bool,
    direct_history: VecDeque<(u64, DirectCounts)>,
    last_line: Option<Arc<str>>,
}
#[derive(Default)]
struct Window {
    count: u32,
    direct: DirectCounts,
    buckets: Vec<IpAddr>,
    timeout_buckets: Vec<IpAddr>,
}

struct Path {
    at: u64,
    live: Weak<dyn FlowLiveness>,
}
impl Path {
    fn active(&self, now: u64) -> bool {
        now.saturating_sub(self.at) < 60_000
            && self.live.upgrade().is_some_and(|flow| flow.is_live())
    }
}

type RoutedPath = (Arc<str>, Option<Arc<str>>, bool, Path);

#[derive(Default)]
struct ClientPaths {
    routed: Option<RoutedPath>,
    cone: Option<(u64, Path)>,
}

#[derive(Debug, Serialize)]
struct AlertTransition {
    alert_id: String,
    code: AlertCode,
    scope: String,
    severity: AlertSeverity,
    state: AlertState,
    occurrences: u32,
    generation: u64,
    transition_reason: &'static str,
    related_alert_id: Option<String>,
}

impl AlertTransition {
    fn new(alert: &AlertSummary, generation: u64, reason: &'static str) -> Self {
        // The domain in STUN scopes belongs to the user's traffic.
        let scope = if alert.code == AlertCode::StunPathSplit {
            alert.scope.split('/').next().unwrap_or_default()
        } else {
            &alert.scope
        };
        let scope = scope
            .chars()
            .take(96)
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ".:_-[]/".contains(ch) {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        Self {
            alert_id: alert.id.clone(),
            code: alert.code,
            scope,
            severity: alert.severity,
            state: alert.state,
            occurrences: alert.occurrences,
            generation,
            transition_reason: reason,
            related_alert_id: alert.related_alert_id.clone(),
        }
    }
}

fn log_transitions(audit_sink: Option<&AuditSink>, transitions: Vec<AlertTransition>) {
    let Some(sink) = audit_sink else {
        return;
    };
    for transition in transitions {
        if let Ok(line) = serde_json::to_string(&transition) {
            sink(&line);
        }
    }
}

struct Store {
    transitions: Vec<AlertTransition>,
    wall_start: u64,
    generation: u64,
    stable_at: u64,
    next_id: u64,
    window_index: u64,
    rules: HashMap<(AlertCode, String), Rule>,
    history: VecDeque<AlertSummary>,
    counters: [u64; Counter::COUNT],
    paths: HashMap<SocketAddr, ClientPaths>,
}

impl Store {
    fn new(wall_start: u64) -> Self {
        Self {
            transitions: Vec::new(),
            wall_start,
            generation: 0,
            stable_at: 0,
            next_id: 0,
            window_index: 0,
            rules: HashMap::new(),
            history: VecDeque::new(),
            counters: [0; Counter::COUNT],
            paths: HashMap::new(),
        }
    }

    fn summary(&self, at: u64) -> DiagnosticsSummary {
        let mut top = Vec::with_capacity(4);
        let mut active_count = 0;
        for alert in self.rules.values().filter_map(|rule| rule.alert.as_ref()) {
            if alert.state != AlertState::Active {
                continue;
            }
            active_count += 1;
            let index =
                top.partition_point(|other: &&AlertSummary| alert_order(other, alert).is_lt());
            if index < 3 {
                top.insert(index, alert);
                top.truncate(3);
            }
        }
        DiagnosticsSummary {
            observed_at_millis: self.wall_start + at,
            health: match top.first().map(|alert| alert.severity) {
                Some(AlertSeverity::Error) => DiagnosticsHealth::Unhealthy,
                Some(_) => DiagnosticsHealth::Degraded,
                None => DiagnosticsHealth::Healthy,
            },
            active_count,
            top_alerts: top.into_iter().cloned().collect(),
        }
    }

    fn direct_evidence(&self, at: u64) -> Vec<DirectExitEvidence> {
        let index = at / WINDOW;
        let mut result: Vec<_> = self
            .rules
            .iter()
            .filter_map(|((code, scope), rule)| {
                if *code != AlertCode::DirectOutage {
                    return None;
                }
                let mut evidence = DirectExitEvidence {
                    interface: scope.clone(),
                    last_line: rule.last_line.as_ref()?.to_string(),
                    latest_window: rule.window.direct,
                    last_two_minutes: rule.window.direct,
                    last_ten_minutes: rule.window.direct,
                };
                for (window, counts) in &rule.direct_history {
                    let age = index.saturating_sub(*window);
                    if age == 1 {
                        evidence.latest_window = *counts;
                    }
                    if age < 4 {
                        evidence.last_two_minutes.add(*counts);
                    }
                    if age < 20 {
                        evidence.last_ten_minutes.add(*counts);
                    }
                }
                Some(evidence)
            })
            .collect();
        result.sort_by(|a, b| a.interface.cmp(&b.interface));
        result
    }

    fn set_generation(&mut self, generation: u64, now: u64) {
        if generation == self.generation {
            return;
        }
        self.capture_transitions();
        let previous_generation = self.generation;
        self.generation = generation;
        self.stable_at = now + 6_000;
        let previous = std::mem::take(&mut self.rules);
        for (_, rule) in previous {
            if let Some(mut alert) = rule.alert.filter(|a| a.state != AlertState::Observing) {
                if alert.state == AlertState::Active {
                    alert.state = AlertState::Recovered;
                    self.transitions.push(AlertTransition::new(
                        &alert,
                        previous_generation,
                        "generation_changed",
                    ));
                }
                if self.history.len() == CAPACITY {
                    self.history.pop_front();
                }
                self.history.push_back(alert);
            }
        }
        self.paths.clear();
    }

    fn capture_transitions(&mut self) {
        if !self.rules.values().any(|rule| rule.transition.is_some()) {
            return;
        }
        self.relate();
        for rule in self.rules.values_mut() {
            if let (Some(reason), Some(alert)) = (rule.transition.take(), &rule.alert) {
                self.transitions
                    .push(AlertTransition::new(alert, self.generation, reason));
            }
        }
    }

    fn take_transitions(&mut self) -> Vec<AlertTransition> {
        self.capture_transitions();
        std::mem::take(&mut self.transitions)
    }

    fn record_spray(&mut self, key: SprayKey, window: SprayWindow) {
        let scope = format!("{}/{}", key.scope, key.target);
        let seen = self.wall_start + window.last_seen;
        let ports = window.ports.len();
        let suffix = if ports == MAX_REJECTED_PORT_SAMPLES {
            "+"
        } else {
            ""
        };
        let process = window.process.as_deref().unwrap_or("unknown");
        let process: String = process.chars().take(128).collect();
        let at = window.last_seen.max(self.window_index * WINDOW);
        self.signal(
            (AlertCode::UdpPortSpray, scope.clone()), at, true, true, None,
            Some(format!(
                "Direct UDP to {} from {process}: {} datagrams rejected across {ports}{suffix} destination ports",
                key.target, window.rejected
            )),
        );
        if let Some(rule) = self.rules.get_mut(&(AlertCode::UdpPortSpray, scope)) {
            rule.spray_scope = Some(key.scope);
            if let Some(alert) = &mut rule.alert {
                alert.occurrences = alert
                    .occurrences
                    .saturating_add(window.rejected.saturating_sub(1));
                alert.first_seen_millis = alert.first_seen_millis.min(seen);
                alert.last_seen_millis = seen;
            }
        }
    }

    fn rule(&mut self, code: AlertCode, scope: String, at: u64) -> Option<&mut Rule> {
        let key = (code, scope);
        if self.rules.len() >= CAPACITY && !self.rules.contains_key(&key) {
            let victim = self
                .rules
                .iter()
                .filter(|(_, rule)| {
                    rule.alert
                        .as_ref()
                        .is_none_or(|a| a.state != AlertState::Active)
                })
                .min_by_key(|(_, rule)| rule.alert.as_ref().map_or(0, |a| a.last_seen_millis))
                .map(|(key, _)| key.clone())?;
            self.rules.remove(&victim);
        }
        let rule = self.rules.entry(key).or_insert_with_key(|key| {
            let last_notification = self
                .history
                .iter()
                .filter(|alert| alert.code == key.0 && alert.scope == key.1)
                .filter_map(|alert| alert.last_notification_millis)
                .max()
                .map(|wall| wall.saturating_sub(self.wall_start));
            Rule {
                window_index: at / WINDOW,
                last_notification,
                ..Rule::default()
            }
        });
        Some(rule)
    }

    fn ingest(&mut self, at: u64, event: Observation) {
        use AlertCode::*;
        if at / WINDOW < self.window_index {
            return;
        }
        self.tick(at);
        match event {
            Observation::Counter(counter) => {
                self.counters[counter as usize] += 1;
                let immediate = matches!(counter, Counter::RecentlyEvicted);
                if at >= self.stable_at
                    && (immediate || matches!(counter, Counter::PendingLimit | Counter::PoolNoIdle))
                {
                    self.signal(
                        (ConePoolPressure, "udp".into()),
                        at,
                        immediate,
                        true,
                        None,
                        None,
                    );
                }
            }
            Observation::AdfBurst { client } => {
                self.signal(
                    (AdfBlockedInbound, client.to_string()),
                    at,
                    true,
                    false,
                    None,
                    None,
                );
            }
            Observation::RoutedSent {
                client,
                domain,
                process,
                stun,
                live,
            } => {
                self.path(
                    client,
                    at,
                    Some((domain, process, stun, Path { at, live })),
                    None,
                );
            }
            Observation::ConeSent {
                client,
                socket,
                live,
            } => {
                self.path(client, at, None, Some((socket, Path { at, live })));
            }
            Observation::Health { scope, probe } => {
                let Some(rule) = self.rule(RouteOrDnsHijacked, scope.to_string(), at) else {
                    return;
                };
                let healed = matches!(probe, Probe::Healed(_));
                match probe {
                    Probe::Healthy => {
                        rule.last_probe_mismatched = false;
                        rule.healthy = rule.healthy.saturating_add(1);
                        if rule.healthy >= 2 {
                            Self::recover(rule);
                            self.relate();
                        }
                    }
                    Probe::Unverified => {
                        rule.last_probe_mismatched = false;
                        rule.healthy = 0;
                    }
                    Probe::Healed(reason) | Probe::Mismatch(reason) => {
                        let repeated = rule.last_probe_mismatched
                            || rule
                                .last_drift
                                .is_some_and(|last| at.saturating_sub(last) <= WINDOW);
                        rule.last_probe_mismatched = !healed;
                        rule.last_drift = Some(at);
                        rule.healthy = 0;
                        // Retain a verified one-off repair for inspection without notifying.
                        self.signal(
                            (RouteOrDnsHijacked, scope.to_string()),
                            at,
                            repeated,
                            true,
                            None,
                            Some(reason),
                        );
                        if healed && !repeated {
                            if let Some(rule) =
                                self.rules.get_mut(&(RouteOrDnsHijacked, scope.to_string()))
                            {
                                if let Some(alert) = &mut rule.alert {
                                    if alert.state == AlertState::Observing {
                                        alert.state = AlertState::Recovered;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Observation::DirectDns {
                scope,
                line,
                elapsed_ms,
                result,
            } => {
                if let Some(rule) = self.rule(DirectOutage, scope.to_string(), at) {
                    rule.last_line = Some(line);
                    let counts = &mut rule.window.direct;
                    counts.dns_elapsed_ms = counts.dns_elapsed_ms.saturating_add(elapsed_ms);
                    let count = match result {
                        DnsResult::Resolved => &mut counts.dns_success,
                        DnsResult::Negative => &mut counts.dns_negative,
                        DnsResult::TimedOut => &mut counts.dns_timeouts,
                        DnsResult::OtherError => &mut counts.dns_errors,
                    };
                    *count = count.saturating_add(1);
                }
            }
            Observation::DirectDial {
                scope,
                line,
                target,
                result,
            } => {
                if at < self.stable_at {
                    return;
                }
                if let Some(rule) = self.rule(DirectOutage, scope.to_string(), at) {
                    rule.last_line = Some(line);
                    let window = &mut rule.window;
                    match result {
                        DirectResult::Connected => window.direct.connected += 1,
                        DirectResult::TimedOut => window.direct.timeouts += 1,
                        DirectResult::OtherError => {
                            window.direct.other_errors += 1;
                            return;
                        }
                    }
                    let bucket = match target {
                        IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & 0xffff_ff00).into()),
                        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 64)).into()),
                    };
                    if window.buckets.len() < 3 && !window.buckets.contains(&bucket) {
                        window.buckets.push(bucket);
                    }
                    if matches!(result, DirectResult::TimedOut)
                        && window.timeout_buckets.len() < 3
                        && !window.timeout_buckets.contains(&bucket)
                    {
                        window.timeout_buckets.push(bucket);
                    }
                }
            }
            Observation::FakeIpMissing {
                client,
                port,
                is_udp,
                recently_removed,
            } if !(is_udp && port == 443) => {
                self.signal(
                    (FakeIpMappingMissing, client.ip().to_string()),
                    at,
                    false,
                    recently_removed,
                    None,
                    None,
                );
            }
            Observation::FakeIpMissing { .. } => {}
        }
    }

    fn path(
        &mut self,
        client: SocketAddr,
        at: u64,
        routed: Option<RoutedPath>,
        cone: Option<(u64, Path)>,
    ) {
        if self.paths.len() >= CAPACITY && !self.paths.contains_key(&client) {
            self.paths.retain(|_, paths| {
                paths
                    .routed
                    .as_ref()
                    .is_some_and(|(_, _, _, p)| p.active(at))
                    || paths.cone.as_ref().is_some_and(|(_, p)| p.active(at))
            });
            if self.paths.len() >= CAPACITY {
                return;
            }
        }
        let paths = self.paths.entry(client).or_default();
        if routed.is_some() {
            paths.routed = routed;
        }
        if cone.is_some() {
            paths.cone = cone;
        }
        if let (Some((domain, process, stun, routed)), Some((socket, cone))) =
            (&paths.routed, &paths.cone)
        {
            if routed.active(at) && cone.active(at) {
                let confirmed = *stun
                    || domain
                        .split(['.', '-'])
                        .any(|label| label.starts_with("stun") || label.starts_with("turn"));
                let domain = domain.to_string();
                let scope_owner = process
                    .as_deref()
                    .map_or_else(|| client.ip().to_string(), str::to_owned);
                let owner = process
                    .as_deref()
                    .map_or_else(|| client.to_string(), str::to_owned);
                let summary = format!(
                    "{owner} sent Fake-IP UDP for {domain} and used Direct Cone socket {socket}"
                );
                self.signal(
                    (AlertCode::StunPathSplit, format!("{scope_owner}/{domain}")),
                    at,
                    true,
                    confirmed,
                    confirmed.then_some(SuggestedAction::AddFakeIpFilter { pattern: domain }),
                    Some(summary),
                );
            }
        }
    }

    fn signal(
        &mut self,
        (code, scope): (AlertCode, String),
        at: u64,
        immediate: bool,
        confirmed: bool,
        action: Option<SuggestedAction>,
        summary: Option<String>,
    ) {
        let stable = at >= self.stable_at || code == AlertCode::UdpPortSpray;
        let wall = self.wall_start + at;
        self.next_id += 1;
        let id = self.next_id;
        let Some(rule) = self.rule(code, scope.clone(), at) else {
            return;
        };
        rule.window.count += 1;
        let alert = rule.alert.get_or_insert_with(|| AlertSummary {
            id: format!("health-{id}"),
            code,
            scope,
            severity: AlertSeverity::Warn,
            confidence: AlertConfidence::Suspected,
            state: AlertState::Observing,
            occurrences: 0,
            first_seen_millis: wall,
            last_seen_millis: wall,
            summary: default_summary(code).into(),
            suggested_action: None,
            related_alert_id: None,
            last_notification_millis: None,
        });
        alert.occurrences = alert.occurrences.saturating_add(1);
        alert.last_seen_millis = wall;
        let recovered = alert.state == AlertState::Recovered;
        if recovered {
            alert.state = AlertState::Observing;
        }
        if confirmed {
            alert.confidence = AlertConfidence::Confirmed;
        } else if recovered || code == AlertCode::StunPathSplit {
            alert.confidence = AlertConfidence::Suspected;
        }
        if action.is_some() || code == AlertCode::StunPathSplit {
            alert.suggested_action = action;
        }
        if let Some(summary) = summary {
            alert.summary = summary;
        }
        if stable
            && (immediate || (code == AlertCode::FakeIpMappingMissing && rule.window.count >= 3))
        {
            Self::activate(rule, at, wall, AlertSeverity::Warn);
            if matches!(
                code,
                AlertCode::RouteOrDnsHijacked
                    | AlertCode::ConePoolPressure
                    | AlertCode::AdfBlockedInbound
            ) {
                self.relate();
            }
        }
    }

    fn activate(rule: &mut Rule, at: u64, wall: u64, severity: AlertSeverity) {
        let alert = rule.alert.as_mut().unwrap();
        let new = alert.state != AlertState::Active;
        let escalated = severity > alert.severity;
        if new {
            rule.transition = Some("activated");
        } else if escalated {
            rule.transition = Some("severity_upgraded");
        }
        if escalated
            || (new
                && rule
                    .last_notification
                    .is_none_or(|last| at >= last + COOLDOWN))
        {
            rule.last_notification = Some(at);
            alert.last_notification_millis = Some(wall);
        }
        alert.state = AlertState::Active;
        alert.severity = alert.severity.max(severity);
        rule.healthy = 0;
    }

    fn recover(rule: &mut Rule) {
        if let Some(alert) = &mut rule.alert {
            if alert.state == AlertState::Active {
                alert.state = AlertState::Recovered;
                rule.transition = Some("healthy");
            }
        }
    }

    fn tick(&mut self, now: u64) {
        let index = now / WINDOW;
        if index <= self.window_index {
            return;
        }
        self.window_index = index;
        for ((code, scope), rule) in &mut self.rules {
            if index <= rule.window_index {
                continue;
            }
            let end = (rule.window_index + 1) * WINDOW;
            let window = std::mem::take(&mut rule.window);
            if *code == AlertCode::RouteOrDnsHijacked {
                rule.window_index = index;
                continue;
            }
            let direct = *code == AlertCode::DirectOutage;
            let valid = window.direct.valid();
            let enough_targets = valid >= 10 && window.buckets.len() >= 3;
            let timeout_threshold = u64::from(window.direct.timeouts) * 5 >= u64::from(valid) * 3;
            let bad = if direct {
                rule.direct_history
                    .retain(|(index, _)| now / WINDOW - *index <= 20);
                if valid > 0
                    || window.direct.other_errors > 0
                    || window.direct.dns_success > 0
                    || window.direct.dns_timeouts > 0
                    || window.direct.dns_errors > 0
                    || window.direct.dns_negative > 0
                {
                    rule.direct_history
                        .push_back((rule.window_index, window.direct));
                }
                valid >= 10 && window.timeout_buckets.len() >= 3 && timeout_threshold
            } else {
                window.count > 0
            };
            if bad {
                rule.bad = rule.bad.saturating_add(1);
                rule.healthy = 0;
                if end >= self.stable_at
                    && rule.bad >= 2
                    && matches!(code, AlertCode::DirectOutage | AlertCode::ConePoolPressure)
                {
                    let wall = self.wall_start + end;
                    if direct {
                        if rule
                            .alert
                            .as_ref()
                            .is_none_or(|a| a.state != AlertState::Active)
                        {
                            rule.recent_episodes
                                .retain(|seen| end.saturating_sub(*seen) <= 600_000);
                            if rule.recent_episodes.len() == 3 {
                                rule.recent_episodes.pop_front();
                            }
                            rule.recent_episodes.push_back(end);
                        }
                        let alert = rule.alert.get_or_insert_with(|| {
                            self.next_id += 1;
                            AlertSummary {
                                id: format!("health-{}", self.next_id),
                                code: *code,
                                severity: AlertSeverity::Warn,
                                confidence: AlertConfidence::Confirmed,
                                state: AlertState::Observing,
                                scope: scope.clone(),
                                occurrences: 0,
                                first_seen_millis: wall.saturating_sub(2 * WINDOW),
                                last_seen_millis: wall,
                                summary: default_summary(*code).into(),
                                suggested_action: None,
                                related_alert_id: None,
                                last_notification_millis: None,
                            }
                        });
                        alert.occurrences =
                            alert.occurrences.saturating_add(window.direct.timeouts);
                        alert.last_seen_millis = wall;
                        if rule.recent_episodes.len() >= 3 {
                            alert.summary = "Repeated physical Direct outages".into();
                        }
                    }
                    Self::activate(
                        rule,
                        end,
                        wall,
                        if direct {
                            AlertSeverity::Error
                        } else {
                            AlertSeverity::Warn
                        },
                    );
                }
            } else if !direct || enough_targets && !timeout_threshold {
                rule.bad = 0;
                rule.healthy = rule.healthy.saturating_add(1);
            } else if direct {
                rule.bad = 0;
                rule.healthy = 0;
            }
            let skipped = index - rule.window_index - 1;
            if skipped > 0 {
                rule.bad = 0;
                if !direct {
                    rule.healthy = rule.healthy.saturating_add(skipped.min(2) as u8);
                } else if direct {
                    rule.healthy = 0;
                }
            }
            if rule.healthy >= 2 {
                Self::recover(rule);
            }
            rule.window_index = index;
        }
        self.relate();
        self.capture_transitions();
    }

    fn relate(&mut self) {
        let roots: HashMap<_, _> = self
            .rules
            .values()
            .filter_map(|rule| rule.alert.as_ref())
            .filter_map(|alert| match (alert.code, alert.state) {
                (AlertCode::RouteOrDnsHijacked, AlertState::Active)
                | (AlertCode::DirectOutage, AlertState::Active)
                | (AlertCode::ConePoolPressure, AlertState::Active) => Some((
                    (alert.code, alert.scope.clone()),
                    (alert.id.clone(), alert.last_seen_millis),
                )),
                _ => None,
            })
            .collect();
        for rule in self.rules.values_mut() {
            let Some(alert) = &mut rule.alert else {
                continue;
            };
            if alert.state != AlertState::Active {
                continue;
            }
            if alert.code == AlertCode::UdpPortSpray {
                alert.related_alert_id = rule.spray_scope.as_ref().and_then(|scope| {
                    roots
                        .get(&(AlertCode::DirectOutage, scope.to_string()))
                        .filter(|(_, end)| {
                            let end = end.saturating_sub(self.wall_start);
                            let seen = alert.last_seen_millis.saturating_sub(self.wall_start);
                            end.saturating_sub(1) / WINDOW == seen / WINDOW
                        })
                        .map(|(id, _)| id.clone())
                });
                continue;
            }
            let key = match alert.code {
                AlertCode::DirectOutage => (AlertCode::RouteOrDnsHijacked, alert.scope.clone()),
                AlertCode::AdfBlockedInbound => (AlertCode::ConePoolPressure, "udp".into()),
                _ => continue,
            };
            if alert.related_alert_id.take().is_some() {
                alert.summary =
                    if alert.code == AlertCode::DirectOutage && rule.recent_episodes.len() >= 3 {
                        "Repeated physical Direct outages"
                    } else {
                        default_summary(alert.code)
                    }
                    .into();
            }
            if let Some((id, _)) = roots
                .get(&key)
                .filter(|_| alert.state == AlertState::Active)
                .filter(|(_, at)| alert.last_seen_millis.abs_diff(*at) <= 2 * WINDOW)
            {
                alert.related_alert_id = Some(id.clone());
                if alert.code == AlertCode::DirectOutage {
                    alert.summary =
                        "Direct TCP timeouts coincide with system route or DNS drift".into();
                }
            }
        }
    }
}

fn default_summary(code: AlertCode) -> &'static str {
    match code {
        AlertCode::StunPathSplit => "Fake-IP UDP and Direct Cone paths overlap",
        AlertCode::ConePoolPressure => {
            "Direct Cone pool rejected new flows or evicted an IP with returning traffic"
        }
        AlertCode::AdfBlockedInbound => {
            "Address-dependent filtering blocked repeated UDP replies from an unpermitted IP"
        }
        AlertCode::RouteOrDnsHijacked => "System route or DNS drift detected",
        AlertCode::DirectOutage => "Widespread TCP timeouts on the physical Direct exit",
        AlertCode::UdpPortSpray => "Direct UDP destination-port fan-out throttled",
        AlertCode::FakeIpMappingMissing => {
            "Repeated missing Fake-IP mappings; restart the affected app or flush its DNS cache"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_snapshots_distinguish_activation_upgrade_and_recovery() {
        let mut store = Store::new(0);
        store.signal(
            (AlertCode::ConePoolPressure, "udp".into()),
            0,
            true,
            true,
            None,
            None,
        );
        let events = store.take_transitions();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].transition_reason, "activated");
        assert_eq!(events[0].state, AlertState::Active);
        let rule = store
            .rule(AlertCode::ConePoolPressure, "udp".into(), 1)
            .unwrap();
        Store::activate(rule, 1, 1, AlertSeverity::Error);
        let events = store.take_transitions();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].transition_reason, "severity_upgraded");
        assert_eq!(events[0].severity, AlertSeverity::Error);

        store.tick(WINDOW * 3);
        let events = store.take_transitions();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].transition_reason, "healthy");
        assert_eq!(events[0].state, AlertState::Recovered);

        store.signal(
            (AlertCode::ConePoolPressure, "udp".into()),
            WINDOW * 3,
            true,
            true,
            None,
            None,
        );
        assert_eq!(store.take_transitions().len(), 1);
        store.set_generation(1, WINDOW * 3 + 1);
        let events = store.take_transitions();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].transition_reason, "generation_changed");
        assert_eq!(events[0].generation, 0);
        assert_eq!(events[0].state, AlertState::Recovered);
        assert!(store.take_transitions().is_empty());
    }

    #[test]
    fn observer_counts_datagrams_and_aggregates_ports_per_generation() {
        let collector = Arc::new(DiagnosticsAggregator::default());
        let observer = collector.observer();
        let ip = "8.8.8.8".parse().unwrap();
        for (port, count) in [(100, 3), (100, 2), (101, 4)] {
            observer.udp_port_throttled(Arc::from("en8"), ip, port, None, count, true);
        }
        {
            let pending = collector.spray.lock().unwrap();
            assert_eq!(pending.len(), 1);
            let window = pending.values().next().unwrap();
            assert_eq!(window.rejected, 9);
            assert_eq!(window.ports.len(), 2);
        }
        collector.advance_network();
        observer.udp_port_throttled(Arc::from("en8"), ip, 200, None, 1, true);
        assert!(collector.spray.lock().unwrap().is_empty());
        assert_eq!(
            collector.details(None, None).counters[Counter::UdpPortSprayThrottled as usize],
            10
        );
    }

    #[test]
    fn udp_spray_snapshot_relates_only_to_a_concurrent_outage_on_the_same_exit() {
        let mut store = Store::new(3000);
        send_dials(&mut store, 6000, 15, 15, 3);
        send_dials(&mut store, WINDOW + 1000, 15, 15, 3);
        // Feed both aggregates before closing the shared Direct window.
        for (scope, target, at) in [
            ("en8", "8.8.8.8", WINDOW + 2000),
            ("en9", "8.8.8.8", WINDOW + 2000),
            ("en8", "9.9.9.9", WINDOW - 1),
        ] {
            store.record_spray(
                SprayKey {
                    generation: 0,
                    window: at / WINDOW,
                    scope: Arc::from(scope),
                    target: target.parse().unwrap(),
                },
                SprayWindow {
                    rejected: 7,
                    last_seen: at,
                    ports: [100, 200].into(),
                    process: Some(Arc::from("app")),
                },
            );
        }
        store.tick(WINDOW * 2);
        let events = store.take_transitions();
        let matching = events
            .iter()
            .find(|event| event.scope == "en8/8.8.8.8")
            .unwrap();
        assert_eq!(matching.occurrences, 7);
        assert_eq!(
            matching.related_alert_id.as_deref(),
            Some(alert(&store, AlertCode::DirectOutage).id.as_str())
        );
        for scope in ["en9/8.8.8.8", "en8/9.9.9.9"] {
            assert!(events
                .iter()
                .find(|event| event.scope == scope)
                .unwrap()
                .related_alert_id
                .is_none());
        }
        store.set_generation(1, WINDOW * 2 + 1);
        assert!(store.rules.is_empty());
    }

    fn send_dials(store: &mut Store, at: u64, count: u8, timeouts: u8, buckets: u8) {
        for i in 0..count {
            store.ingest(
                at + u64::from(i),
                Observation::DirectDial {
                    scope: Arc::from("en8"),
                    line: Arc::from("direct"),
                    target: IpAddr::from([192, 0, i % buckets, i]),
                    result: if i < timeouts {
                        DirectResult::TimedOut
                    } else {
                        DirectResult::Connected
                    },
                },
            );
        }
    }

    fn alert(store: &Store, code: AlertCode) -> &AlertSummary {
        store
            .rules
            .values()
            .filter_map(|rule| rule.alert.as_ref())
            .find(|alert| alert.code == code)
            .unwrap()
    }

    fn health(store: &mut Store, at: u64, probe: Probe) {
        store.ingest(
            at,
            Observation::Health {
                scope: Arc::from("en8"),
                probe,
            },
        );
    }

    #[test]
    fn verified_repairs_repeat_and_recover_with_cooldown() {
        use AlertCode::RouteOrDnsHijacked;
        let mut store = Store::new(1_000);
        health(&mut store, 1_000, Probe::Healed("restored route".into()));
        assert_eq!(
            alert(&store, RouteOrDnsHijacked).state,
            AlertState::Recovered
        );
        assert_eq!(
            alert(&store, RouteOrDnsHijacked).last_notification_millis,
            None
        );
        health(&mut store, 3_000, Probe::Healed("restored DNS".into()));
        assert_eq!(alert(&store, RouteOrDnsHijacked).state, AlertState::Active);
        assert_eq!(
            alert(&store, RouteOrDnsHijacked).last_notification_millis,
            Some(4_000)
        );
        health(&mut store, 5_000, Probe::Healthy);
        assert_eq!(alert(&store, RouteOrDnsHijacked).state, AlertState::Active);
        health(&mut store, 7_000, Probe::Healthy);
        assert_eq!(
            alert(&store, RouteOrDnsHijacked).state,
            AlertState::Recovered
        );
        health(&mut store, 9_000, Probe::Mismatch("DNS drift".into()));
        assert_eq!(alert(&store, RouteOrDnsHijacked).state, AlertState::Active);
        assert_eq!(
            alert(&store, RouteOrDnsHijacked).last_notification_millis,
            Some(4_000)
        );
        health(&mut store, 11_000, Probe::Healthy);
        health(&mut store, 13_000, Probe::Healthy);
        health(&mut store, 305_000, Probe::Mismatch("DNS drift".into()));
        health(&mut store, 307_000, Probe::Mismatch("DNS drift".into()));
        assert_eq!(
            alert(&store, RouteOrDnsHijacked).last_notification_millis,
            Some(308_000)
        );
    }

    #[test]
    fn generation_change_discards_partial_evidence_and_delays_promotion() {
        use AlertCode::RouteOrDnsHijacked;
        let mut store = Store::new(0);
        health(&mut store, 1_000, Probe::Mismatch("old network".into()));
        store.set_generation(1, 2_000);
        health(&mut store, 3_000, Probe::Mismatch("switching".into()));
        health(&mut store, 5_000, Probe::Mismatch("switching".into()));
        assert_eq!(
            alert(&store, RouteOrDnsHijacked).state,
            AlertState::Observing
        );
        health(&mut store, 9_000, Probe::Mismatch("persistent".into()));
        assert_eq!(alert(&store, RouteOrDnsHijacked).state, AlertState::Active);
        store.set_generation(1 << 32 | 1, 10_000);
        assert!(store.rules.is_empty());
        assert_eq!(store.history[0].state, AlertState::Recovered);
    }

    #[test]
    fn pool_rejects_need_two_windows_and_eviction_requires_dropped_reply() {
        use AlertCode::ConePoolPressure;
        let mut store = Store::new(0);
        store.ingest(1, Observation::Counter(Counter::AllowedIpEvicted));
        assert!(store.rules.is_empty());
        store.ingest(2, Observation::Counter(Counter::PendingLimit));
        assert_eq!(alert(&store, ConePoolPressure).state, AlertState::Observing);
        store.tick(WINDOW);
        store.ingest(WINDOW + 1, Observation::Counter(Counter::BindTimeout));
        store.ingest(WINDOW + 2, Observation::Counter(Counter::BindError));
        store.tick(2 * WINDOW);
        assert_eq!(alert(&store, ConePoolPressure).state, AlertState::Observing);
        store.ingest(2 * WINDOW + 1, Observation::Counter(Counter::PendingLimit));
        store.ingest(3 * WINDOW + 1, Observation::Counter(Counter::PoolNoIdle));
        store.tick(4 * WINDOW);
        assert_eq!(alert(&store, ConePoolPressure).state, AlertState::Active);
        store.tick(6 * WINDOW);
        assert_eq!(alert(&store, ConePoolPressure).state, AlertState::Recovered);
        store.ingest(
            6 * WINDOW + 1,
            Observation::Counter(Counter::RecentlyEvicted),
        );
        assert_eq!(alert(&store, ConePoolPressure).state, AlertState::Active);
        let client = "10.0.0.2:9876".parse().unwrap();
        store.ingest(6 * WINDOW + 2, Observation::AdfBurst { client });
        assert_eq!(
            alert(&store, AlertCode::AdfBlockedInbound)
                .related_alert_id
                .as_deref(),
            Some(alert(&store, ConePoolPressure).id.as_str())
        );
        assert_eq!(
            alert(&store, AlertCode::AdfBlockedInbound).confidence,
            AlertConfidence::Suspected
        );
    }

    #[test]
    fn direct_requires_coverage_volume_ratio_and_consecutive_windows() {
        use AlertCode::DirectOutage;
        let mut store = Store::new(0);
        send_dials(&mut store, 1, 9, 9, 3);
        send_dials(&mut store, WINDOW + 1, 10, 10, 2);
        send_dials(&mut store, 2 * WINDOW + 1, 10, 5, 3);
        send_dials(&mut store, 3 * WINDOW + 1, 10, 6, 3);
        store.tick(4 * WINDOW);
        assert!(!store.rules.values().any(|rule| rule.alert.is_some()));
        send_dials(&mut store, 4 * WINDOW + 1, 10, 6, 3);
        health(
            &mut store,
            5 * WINDOW - 2_000,
            Probe::Mismatch("route".into()),
        );
        health(&mut store, 5 * WINDOW - 1, Probe::Mismatch("route".into()));
        store.tick(5 * WINDOW);
        let direct = alert(&store, DirectOutage);
        assert_eq!(direct.state, AlertState::Active);
        assert_eq!(direct.severity, AlertSeverity::Error);
        assert_eq!(
            direct.related_alert_id.as_deref(),
            Some(alert(&store, AlertCode::RouteOrDnsHijacked).id.as_str())
        );
        health(&mut store, 5 * WINDOW + 1, Probe::Healthy);
        health(&mut store, 5 * WINDOW + 2, Probe::Healthy);
        let direct = alert(&store, DirectOutage);
        assert_eq!(direct.related_alert_id, None);
        assert_eq!(direct.summary, default_summary(DirectOutage));
        store.tick(7 * WINDOW);
        assert_eq!(
            alert(&store, DirectOutage).state,
            AlertState::Active,
            "silence is not proof of direct recovery"
        );
        send_dials(&mut store, 7 * WINDOW + 1, 10, 0, 3);
        send_dials(&mut store, 8 * WINDOW + 1, 10, 0, 3);
        store.tick(9 * WINDOW);
        assert_eq!(alert(&store, DirectOutage).state, AlertState::Recovered);
    }

    #[test]
    fn successful_dials_do_not_supply_timeout_buckets() {
        let mut store = Store::new(0);
        for start in [0, WINDOW] {
            send_dials(&mut store, start + 1, 6, 6, 2);
            for i in 0..4 {
                store.ingest(
                    start + 10 + u64::from(i),
                    Observation::DirectDial {
                        scope: Arc::from("en8"),
                        line: Arc::from("direct"),
                        target: IpAddr::from([192, 0, 2, i]),
                        result: DirectResult::Connected,
                    },
                );
            }
        }
        store.tick(2 * WINDOW);
        assert!(!store.rules.values().any(|rule| rule.alert.is_some()));
    }

    #[test]
    fn network_stabilization_samples_do_not_seed_pressure_or_outage() {
        let mut store = Store::new(0);
        store.set_generation(1, WINDOW - 2_000);
        send_dials(&mut store, WINDOW - 1_000, 10, 10, 3);
        store.ingest(WINDOW - 1, Observation::Counter(Counter::PendingLimit));
        send_dials(&mut store, WINDOW + 1, 10, 10, 3);
        store.ingest(WINDOW + 20, Observation::Counter(Counter::RecentlyEvicted));
        assert!(store.rules.is_empty());
        send_dials(&mut store, WINDOW + 5_000, 10, 10, 3);
        store.ingest(WINDOW + 5_020, Observation::Counter(Counter::PendingLimit));
        store.tick(2 * WINDOW);
        assert!(!store.rules.values().any(|rule| {
            rule.alert
                .as_ref()
                .is_some_and(|alert| alert.state == AlertState::Active)
        }));
        send_dials(&mut store, 2 * WINDOW + 1, 10, 10, 3);
        store.ingest(2 * WINDOW + 20, Observation::Counter(Counter::PoolNoIdle));
        store.tick(3 * WINDOW);
        assert_eq!(
            alert(&store, AlertCode::DirectOutage).state,
            AlertState::Active
        );
        assert_eq!(
            alert(&store, AlertCode::ConePoolPressure).state,
            AlertState::Active
        );
    }

    struct TestFlow(std::sync::atomic::AtomicBool);

    impl TestFlow {
        fn new() -> Arc<Self> {
            Arc::new(Self(std::sync::atomic::AtomicBool::new(true)))
        }

        fn cancel(&self) {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl FlowLiveness for TestFlow {
        fn is_live(&self) -> bool {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn ordinary_fake_ip_path_has_no_filter_action_until_it_shows_stun_evidence() {
        let mut store = Store::new(0);
        let real = TestFlow::new();
        let fake = TestFlow::new();
        let client = "10.0.0.2:9876".parse().unwrap();
        store.ingest(
            1,
            Observation::ConeSent {
                client,
                socket: 1,
                live: Arc::downgrade(&real) as Weak<dyn FlowLiveness>,
            },
        );
        let routed = |stun| Observation::RoutedSent {
            client,
            domain: Arc::from("business.example"),
            process: None,
            stun,
            live: Arc::downgrade(&fake) as Weak<dyn FlowLiveness>,
        };
        store.ingest(2, routed(false));
        let split = alert(&store, AlertCode::StunPathSplit);
        assert_eq!(split.confidence, AlertConfidence::Suspected);
        assert_eq!(split.suggested_action, None);
        store.ingest(3, routed(true));
        let split = alert(&store, AlertCode::StunPathSplit);
        assert_eq!(split.confidence, AlertConfidence::Confirmed);
        assert_eq!(
            split.suggested_action,
            Some(SuggestedAction::AddFakeIpFilter {
                pattern: "business.example".into(),
            })
        );
    }

    #[test]
    fn direct_marks_three_completed_fault_starts_as_recurrent() {
        let mut store = Store::new(0);
        for cycle in 0..3 {
            let start = cycle * 4 * WINDOW;
            for window in 0..4 {
                send_dials(
                    &mut store,
                    start + window * WINDOW + 1,
                    10,
                    if window < 2 { 6 } else { 0 },
                    3,
                );
            }
        }
        store.tick(12 * WINDOW);
        assert!(alert(&store, AlertCode::DirectOutage)
            .summary
            .contains("Repeated"));
    }

    #[test]
    fn split_requires_live_sends_from_same_client_and_generation() {
        let mut store = Store::new(0);
        let real = TestFlow::new();
        let fake = TestFlow::new();
        let client = "10.0.0.2:9876".parse().unwrap();
        let other = "10.0.0.2:9877".parse().unwrap();
        let routed = || Observation::RoutedSent {
            client,
            domain: Arc::from("stun.example"),
            process: None,
            stun: false,
            live: Arc::downgrade(&fake) as Weak<dyn FlowLiveness>,
        };
        let cone = |client| Observation::ConeSent {
            client,
            socket: 1,
            live: Arc::downgrade(&real) as Weak<dyn FlowLiveness>,
        };
        store.ingest(1, routed());
        store.ingest(2, cone(other));
        assert!(store.rules.is_empty());
        store.set_generation(1, 3);
        store.ingest(6_100, cone(client));
        assert!(store.rules.is_empty());
        store.ingest(6_200, routed());
        let split = alert(&store, AlertCode::StunPathSplit);
        assert_eq!(split.state, AlertState::Active);
        assert_eq!(split.confidence, AlertConfidence::Confirmed);
        assert_eq!(
            split.suggested_action,
            Some(SuggestedAction::AddFakeIpFilter {
                pattern: "stun.example".into()
            })
        );
        store.set_generation(2, 6_250);
        real.cancel();
        store.ingest(12_300, cone(client));
        store.ingest(12_400, routed());
        assert!(store.rules.is_empty());
    }

    #[test]
    fn split_aggregates_ephemeral_ports_for_same_owner_and_domain() {
        let mut store = Store::new(0);
        let real_a = TestFlow::new();
        let fake_a = TestFlow::new();
        let real_b = TestFlow::new();
        let fake_b = TestFlow::new();
        let client_a: SocketAddr = "100.127.255.1:50001".parse().unwrap();
        let client_b: SocketAddr = "100.127.255.1:50002".parse().unwrap();

        store.ingest(
            1,
            Observation::ConeSent {
                client: client_a,
                socket: 1,
                live: Arc::downgrade(&real_a) as Weak<dyn FlowLiveness>,
            },
        );
        store.ingest(
            2,
            Observation::RoutedSent {
                client: client_a,
                domain: Arc::from("stun1.l.google.com"),
                process: None,
                stun: true,
                live: Arc::downgrade(&fake_a) as Weak<dyn FlowLiveness>,
            },
        );
        store.ingest(
            3,
            Observation::ConeSent {
                client: client_b,
                socket: 2,
                live: Arc::downgrade(&real_b) as Weak<dyn FlowLiveness>,
            },
        );
        store.ingest(
            4,
            Observation::RoutedSent {
                client: client_b,
                domain: Arc::from("stun1.l.google.com"),
                process: None,
                stun: true,
                live: Arc::downgrade(&fake_b) as Weak<dyn FlowLiveness>,
            },
        );

        let splits: Vec<_> = store
            .rules
            .values()
            .filter_map(|rule| rule.alert.as_ref())
            .filter(|a| a.code == AlertCode::StunPathSplit)
            .collect();
        assert_eq!(splits.len(), 1);
        assert_eq!(splits[0].scope, "100.127.255.1/stun1.l.google.com");
        assert_eq!(splits[0].occurrences, 2);
    }

    #[test]
    fn fake_ip_missing_ignores_quic_and_promotes_repeated_evidence() {
        let mut store = Store::new(0);
        let client = "10.0.0.2:9876".parse().unwrap();
        for _ in 0..4 {
            store.ingest(
                1,
                Observation::FakeIpMissing {
                    client,
                    port: 443,
                    is_udp: true,
                    recently_removed: true,
                },
            );
        }
        assert!(store.rules.is_empty());
        for at in 1..=3 {
            store.ingest(
                at,
                Observation::FakeIpMissing {
                    client,
                    port: 443,
                    is_udp: false,
                    recently_removed: at == 3,
                },
            );
        }
        let missing = alert(&store, AlertCode::FakeIpMappingMissing);
        assert_eq!(missing.state, AlertState::Active);
        assert_eq!(missing.occurrences, 3);
        assert_eq!(missing.confidence, AlertConfidence::Confirmed);
        store.tick(3 * WINDOW);
        assert_eq!(
            alert(&store, AlertCode::FakeIpMappingMissing).state,
            AlertState::Recovered
        );
    }

    #[test]
    fn fake_ip_missing_resets_confidence_after_recovery() {
        use AlertCode::FakeIpMappingMissing;

        let mut store = Store::new(0);
        let missing = |recently_removed| Observation::FakeIpMissing {
            client: "10.0.0.2:9876".parse().unwrap(),
            port: 443,
            is_udp: false,
            recently_removed,
        };
        for at in 1..=3 {
            store.ingest(at, missing(at == 1));
        }
        let first = alert(&store, FakeIpMappingMissing);
        assert_eq!(first.state, AlertState::Active);
        assert_eq!(first.confidence, AlertConfidence::Confirmed);
        store.tick(3 * WINDOW);
        assert_eq!(
            alert(&store, FakeIpMappingMissing).state,
            AlertState::Recovered
        );

        store.ingest(3 * WINDOW + 1, missing(false));
        let observing = alert(&store, FakeIpMappingMissing);
        assert_eq!(observing.state, AlertState::Observing);
        assert_eq!(observing.confidence, AlertConfidence::Suspected);
        store.ingest(3 * WINDOW + 2, missing(false));
        store.ingest(3 * WINDOW + 3, missing(false));
        let next = alert(&store, FakeIpMappingMissing);
        assert_eq!(next.state, AlertState::Active);
        assert_eq!(next.confidence, AlertConfidence::Suspected);
    }

    #[test]
    fn collector_drops_late_worker_events() {
        let diagnostics = Arc::new(DiagnosticsAggregator::default());
        let old = diagnostics.observer();
        diagnostics.advance_network();
        old.record(Observation::Counter(Counter::BindError));
        diagnostics.advance_takeover();
        let details = diagnostics.details(None, None);
        assert_eq!(details.takeover_epoch, 1);
        assert_eq!(details.network_generation, 1);
        assert_eq!(details.counters[Counter::BindError as usize], 0);
    }
}
