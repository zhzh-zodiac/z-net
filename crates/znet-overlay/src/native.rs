//! EasyTier v2.7.1 in-process adapter.
use crate::{
    EasyTierConfig, EasyTierProvider, OverlayDataPlane, OverlayStatus, PeerCost, PeerInfo,
    SubnetRoute,
};
use easytier::instance::factory::{native_instance_manager_with_runtime, NativeInstanceManager};
use easytier_core::{
    config::toml::TomlConfig,
    gateway::{DataPlaneTcpListener, DataPlaneTcpStream, DataPlaneUdpSocket},
    instance::manager::ConfigFileControl,
};
use easytier_proto::api::manage::NetworkInstanceRunningInfo;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Handle,
};
use uuid::Uuid;
use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{
    BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, ReadHalfConn,
    StreamAcceptor, StreamConn, WriteHalfConn,
};

pub const EASYTIER_LOCKED_TAG: &str = "v2.7.1";
pub const EASYTIER_LOCKED_COMMIT: &str = "0d9c52b169dc2112687ddefcf571cd01d383193c";
pub const NATIVE_WIRED: bool = true;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);

fn io_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
fn quoted(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization")
}

fn toml_config(config: &EasyTierConfig) -> NetResult<TomlConfig> {
    config.validate()?;
    if !config.no_tun {
        return Err(NetError::Config("embedded EasyTier requires no_tun".into()));
    }
    if !config.ipv4.addr().is_ipv4() {
        return Err(NetError::Config("EasyTier native IPv4 must be IPv4".into()));
    }
    let mut source = format!(
        "instance_name = {}\nhostname = {}\nipv4 = {}\nlisteners = [{}]\n",
        quoted(&config.instance_name),
        quoted(&config.instance_name),
        quoted(&config.ipv4.to_string()),
        config
            .listeners
            .iter()
            .map(|s| quoted(s))
            .collect::<Vec<_>>()
            .join(", ")
    );
    for peer in &config.peers {
        source.push_str(&format!("[[peer]]\nuri = {}\n", quoted(&peer.to_uri())));
    }
    for subnet in &config.subnets {
        if !subnet.addr().is_ipv4() {
            return Err(NetError::Config(format!(
                "EasyTier proxy subnet must be IPv4: {subnet}"
            )));
        }
        source.push_str(&format!(
            "[[proxy_network]]\ncidr = {}\n",
            quoted(&subnet.to_string())
        ));
    }
    source.push_str(&format!(
        "[network_identity]\nnetwork_name = {}\nnetwork_secret = {}\n[flags]\nbind_device = true\nno_tun = true\nuse_smoltcp = true\ndisable_sym_hole_punching = {}\nenable_exit_node = {}\nproxy_forward_by_system = false\nmtu = {}\n",
        quoted(&config.network_name), quoted(&config.network_secret), config.disable_sym_hole_punching, config.enable_exit_node, config.mtu
    ));
    // The native manager has no RPC portal; none is opened.
    TomlConfig::new_from_str(&source).map_err(|e| NetError::Config(e.to_string()))
}

struct State {
    id: Option<Uuid>,
    config: Option<EasyTierConfig>,
}

/// Owns one EasyTier instance in the daemon process.
pub struct NativeEasyTierProvider {
    manager: Arc<NativeInstanceManager>,
    runtime: Handle,
    state: Mutex<State>,
}

impl NativeEasyTierProvider {
    pub fn new(runtime: Handle) -> Self {
        Self {
            manager: Arc::new(native_instance_manager_with_runtime(runtime.clone())),
            runtime,
            state: Mutex::new(State {
                id: None,
                config: None,
            }),
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn info(&self) -> NetResult<Option<NetworkInstanceRunningInfo>> {
        let Some(id) = self.lock().id else {
            return Ok(None);
        };
        let manager = Arc::clone(&self.manager);
        let runtime = self.runtime.clone();
        let infos = std::thread::scope(|scope| {
            scope
                .spawn(move || runtime.block_on(manager.collect_network_infos()))
                .join()
                .map_err(|_| NetError::Other("EasyTier snapshot thread panicked".into()))?
                .map_err(|e| NetError::Other(e.to_string()))
        })?;
        Ok(infos.get(&id).cloned())
    }
}

impl EasyTierProvider for NativeEasyTierProvider {
    fn name(&self) -> &str {
        "easytier-native"
    }
    fn start(&self, config: &EasyTierConfig) -> NetResult<()> {
        let toml = toml_config(config)?;
        let mut state = self.lock();
        if state.id.is_some() {
            return Err(NetError::Config("EasyTier instance already running".into()));
        }
        let id = self
            .manager
            .run_network_instance(toml, ConfigFileControl::STATIC_CONFIG)
            .map_err(|e| NetError::Other(e.to_string()))?;
        state.id = Some(id);
        state.config = Some(config.clone());
        Ok(())
    }
    fn stop(&self) -> NetResult<()> {
        let Some(id) = self.lock().id else {
            return Ok(());
        };
        let manager = Arc::clone(&self.manager);
        let runtime = self.runtime.clone();
        std::thread::scope(|scope| {
            scope
                .spawn(move || runtime.block_on(manager.delete_network_instances([id])))
                .join()
                .map_err(|_| NetError::Other("EasyTier stop thread panicked".into()))?
                .map_err(|e| NetError::Other(e.to_string()))
        })?;
        let mut state = self.lock();
        if state.id == Some(id) {
            state.id = None;
            state.config = None;
        }
        Ok(())
    }
    fn status(&self) -> NetResult<OverlayStatus> {
        let config = self.lock().config.clone();
        let info = self.info()?;
        Ok(OverlayStatus {
            running: info.as_ref().is_some_and(|i| i.running),
            virtual_ipv4: config.map(|c| c.ipv4),
            peer_count: info.as_ref().map_or(0, |i| {
                i.routes
                    .iter()
                    .filter(|r| {
                        i.my_node_info
                            .as_ref()
                            .is_none_or(|me| r.peer_id != me.peer_id)
                    })
                    .count()
            }),
            subnet_route_count: info.as_ref().map_or(0, |i| {
                i.routes
                    .iter()
                    .filter(|r| {
                        i.my_node_info
                            .as_ref()
                            .is_none_or(|me| r.peer_id != me.peer_id)
                    })
                    .map(|r| r.proxy_cidrs.len())
                    .sum()
            }),
        })
    }
    fn peers(&self) -> NetResult<Vec<PeerInfo>> {
        let Some(info) = self.info()? else {
            return Ok(Vec::new());
        };
        Ok(info
            .routes
            .iter()
            .filter(|route| {
                info.my_node_info
                    .as_ref()
                    .is_none_or(|me| route.peer_id != me.peer_id)
            })
            .map(|route| {
                let mut peer = PeerInfo::new(route.peer_id as u64, &route.hostname);
                peer.vip = route
                    .ipv4_addr
                    .as_ref()
                    .and_then(|inet| inet.address.as_ref())
                    .map(|addr| IpAddr::V4(Ipv4Addr::from(addr.addr.to_be_bytes())));
                let conn = info.peers.iter().find(|p| p.peer_id == route.peer_id);
                peer.cost = if conn.is_some_and(|p| !p.directly_connected_conns.is_empty()) {
                    PeerCost::P2p
                } else {
                    PeerCost::Relay
                };
                let hop = route.next_hop_peer_id;
                if peer.cost == PeerCost::Relay
                    && hop != 0
                    && hop != route.peer_id
                    && info
                        .my_node_info
                        .as_ref()
                        .is_none_or(|me| hop != me.peer_id)
                {
                    peer.next_hop_peer_id = Some(hop as u64);
                    peer.next_hop_hostname =
                        info.routes.iter().find(|r| r.peer_id == hop).and_then(|r| {
                            (!r.hostname.trim().is_empty()).then(|| r.hostname.clone())
                        });
                }
                peer.latency_ms =
                    (route.path_latency >= 0).then_some(route.path_latency.max(0) as u32);
                peer.loss_rate = conn
                    .and_then(|p| p.conns.iter().find(|c| !c.is_closed))
                    .map(|c| c.loss_rate);
                peer.version = Some(route.version.clone());
                peer.subnet_routes = route
                    .proxy_cidrs
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                peer.is_exit_node = peer.subnet_routes.iter().any(|c| c.prefix_len() <= 1);
                peer
            })
            .collect())
    }
    fn subnet_routes(&self) -> NetResult<Vec<SubnetRoute>> {
        Ok(self
            .peers()?
            .iter()
            .flat_map(|p| {
                p.subnet_routes
                    .iter()
                    .map(|cidr| SubnetRoute::new(*cidr, p.peer_id, p.vip))
                    .collect::<Vec<_>>()
            })
            .collect())
    }
    fn data_plane(&self) -> Option<Arc<dyn OverlayDataPlane>> {
        let id = self.lock().id?;
        Some(Arc::new(NativeDataPlane {
            manager: Arc::clone(&self.manager),
            id,
        }))
    }
}

/// Direct virtual TCP and UDP sockets.
pub struct NativeDataPlane {
    manager: Arc<NativeInstanceManager>,
    id: Uuid,
}
impl NativeDataPlane {
    pub fn is_wired(&self) -> bool {
        true
    }
}
impl OverlayDataPlane for NativeDataPlane {
    fn connect_tcp(&self, dst: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamConn>> {
        Box::pin(async move {
            let stream = self
                .manager
                .data_plane_tcp_connect(&self.id, dst, SOCKET_TIMEOUT)
                .await
                .map_err(io_error)?;
            Ok(Box::new(NativeTcpConn(stream)) as BoxStreamConn)
        })
    }
    fn listen_tcp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamAcceptor>> {
        Box::pin(async move {
            let listener = self
                .manager
                .data_plane_tcp_bind(&self.id, local.port(), SOCKET_TIMEOUT)
                .await
                .map_err(io_error)?;
            Ok(Box::new(NativeTcpAcceptor(listener)) as BoxStreamAcceptor)
        })
    }
    fn bind_udp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxDatagram>> {
        Box::pin(async move {
            let socket = self
                .manager
                .data_plane_udp_bind(&self.id, local.port(), SOCKET_TIMEOUT)
                .await
                .map_err(io_error)?;
            Ok(Box::new(NativeUdpDatagram(socket)) as BoxDatagram)
        })
    }
}

struct NativeTcpConn(DataPlaneTcpStream);
impl StreamConn for NativeTcpConn {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.0.read(buf).await })
    }
    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.0.write_all(buf).await })
    }
    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.0.shutdown().await })
    }
    fn into_split(
        self: Box<Self>,
    ) -> Option<(
        Box<dyn tokio::io::AsyncRead + Send + Unpin>,
        Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    )> {
        let (read, write) = tokio::io::split(self.0);
        Some((Box::new(read), Box::new(write)))
    }
    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let (read, write) = tokio::io::split(self.0);
        Some((Box::new(ReadHalfConn(read)), Box::new(WriteHalfConn(write))))
    }
}

struct NativeTcpAcceptor(DataPlaneTcpListener);
impl StreamAcceptor for NativeTcpAcceptor {
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, Target)>> {
        Box::pin(async move {
            let (stream, peer) = self.0.accept().await?;
            Ok((
                Box::new(NativeTcpConn(stream)) as BoxStreamConn,
                Target::Ip(peer),
            ))
        })
    }
    fn local_endpoint(&self) -> Option<Endpoint> {
        let addr = self.0.local_addr();
        Some(Endpoint::overlay(addr.ip(), addr.port()))
    }
}

struct NativeUdpDatagram(DataPlaneUdpSocket);
impl Datagram for NativeUdpDatagram {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let Endpoint::Overlay { ip, port } = dst else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "EasyTier UDP needs overlay endpoint",
                ));
            };
            self.0.send_to(buf, SocketAddr::new(ip, port)).await
        })
    }
    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            let (len, peer) = self.0.recv_from(buf).await?;
            Ok((len, Endpoint::overlay(peer.ip(), peer.port())))
        })
    }
    fn local_endpoint(&self) -> Option<Endpoint> {
        let addr = self.0.local_addr();
        Some(Endpoint::overlay(addr.ip(), addr.port()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use easytier_core::config::toml::ConfigLoader as _;

    #[test]
    fn native_config_round_trips_symmetric_hole_punching_policy() {
        let mut config = EasyTierConfig::new("node-a", "mesh", "10.144.0.3/24".parse().unwrap());
        config.no_tun = true;
        assert!(
            toml_config(&config)
                .unwrap()
                .get_flags()
                .disable_sym_hole_punching
        );
        config.disable_sym_hole_punching = false;
        assert!(
            !toml_config(&config)
                .unwrap()
                .get_flags()
                .disable_sym_hole_punching
        );
    }

    #[test]
    fn native_config_keeps_no_tun_and_proxy_networks() {
        let mut config = EasyTierConfig::new("node-a", "mesh", "10.144.0.3/24".parse().unwrap());
        config.no_tun = true;
        config.network_secret = "secret".into();
        config.subnets.push("192.168.5.0/24".parse().unwrap());
        config.enable_exit_node = true;
        let native = toml_config(&config).unwrap();
        let flags = native.get_flags();
        assert!(flags.no_tun);
        assert!(flags.bind_device);
        assert!(flags.use_smoltcp);
        assert!(flags.enable_exit_node);
        assert!(!flags.proxy_forward_by_system);
        assert_eq!(native.get_inst_name(), "node-a");
        assert_eq!(native.get_network_identity().network_name, "mesh");
        assert_eq!(
            native.get_proxy_cidrs()[0].cidr.to_string(),
            "192.168.5.0/24"
        );

        config.no_tun = false;
        assert!(toml_config(&config).is_err());
    }
}
