use super::*;
use std::sync::atomic::Ordering;

pub(super) struct Grant {
    id: String,
    ip: IpAddr,
    peer_id: u64,
    stamp: Stamp,
    selection: HashSet<String>,
    hash: String,
    time: Instant,
    created: SystemTime,
}

impl Grant {
    fn remaining(&self) -> Duration {
        TTL.saturating_sub(
            self.time
                .elapsed()
                .max(self.created.elapsed().unwrap_or(TTL)),
        )
    }
    fn summary(&self) -> Value {
        json!({"id":self.id,"peer":self.ip,"items":self.selection.len(),"expires_in":self.remaining().as_secs()})
    }
}

impl DaemonState {
    pub fn invalidate_sync_transport(&self) {
        self.sync.network.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn sync_direct_peer(&self, ip: IpAddr) -> Option<u64> {
        let rt = self.runtime()?;
        let network = &rt.config().network;
        if !cfg!(any(test, windows, target_os = "macos"))
            || !network.enabled
            || network.raw_toml.is_some()
            || network.network_secret.trim().is_empty()
            || self
                .overlay_transport()
                .is_none_or(|t| t.name() != "overlay-os")
        {
            return None;
        }
        let (peer, supervised) = self.sync_peer_snapshot(ip)?;
        // Supervised snapshots already handle older CLI versions. Unknown
        // here may mean conflicting routes and cannot authorize a transfer.
        let direct = match peer.mesh_route {
            znet_overlay::MeshRoute::Direct => true,
            znet_overlay::MeshRoute::Relay(_) => false,
            znet_overlay::MeshRoute::Unknown => !supervised && !network.latency_first,
        };
        (direct
            && matches!(peer.cost, znet_overlay::PeerCost::P2p)
            && peer.next_hop_peer_id.is_none_or(|id| id == peer.peer_id))
        .then_some(peer.peer_id)
    }

    fn eligible(&self, ip: IpAddr) -> Option<u64> {
        let rt = self.runtime()?;
        let control = &rt.config().daemon.remote_control;
        if !self.remote_control_running()
            || !control.enabled
            || !control.allowed_peers.iter().any(|n| n.contains(&ip))
        {
            return None;
        }
        self.sync_direct_peer(ip)
    }

    pub(super) fn sync_sources(&self) -> Vec<Value> {
        self.peers().into_iter().filter_map(|peer|{
            let ip=peer.vip?;
            let id=self.sync_direct_peer(ip)?;
            Some(json!({"vip":ip,"peer_id":peer.peer_id,"peer_id_text":peer.peer_id.to_string(),"name":peer.hostname,"version":peer.version,
                "can_grant":self.eligible(ip)==Some(id)}))
        }).collect()
    }

    pub(super) fn current_grant(&self) -> Option<Value> {
        let mut guard = self.sync.grant.lock().unwrap();
        if guard.as_ref().is_some_and(|g| !self.live_grant(g)) {
            *guard = None;
        }
        guard.as_ref().map(Grant::summary)
    }

    pub fn sync_grant(
        &self,
        ip: IpAddr,
        expected: u64,
        session: &(String, (u64, u64)),
        selection: &HashSet<String>,
        confirmed: &Value,
    ) -> NetResult<Value> {
        let _lock = self.mutation.lock().unwrap();
        let peer_id = self.eligible(ip).ok_or_else(|| {
            bad("仅可授权已加密组网内、获准远控并已直连的桌面设备，请使用文件同步")
        })?;
        let rt = self.sync_runtime()?;
        let base = self.effective_config(&rt);
        let (stamp, _) = disk_stamp(self, &rt, &base, self.sync_path()?)?;
        let bundle = packet::export(&rt, selection)?;
        if json!(bundle) != *confirmed
            || expected != peer_id
            || session.0 != self.instance_id
            || session.1 != (stamp.overlay, stamp.network)
            || self.sync_session() != session.1
        {
            return Err(stale());
        }
        let grant = Grant {
            id: crate::private_state::new_id()?,
            ip,
            peer_id,
            stamp,
            selection: selection.clone(),
            hash: fingerprint(&bundle)?,
            time: Instant::now(),
            created: SystemTime::now(),
        };
        let summary = grant.summary();
        *self.sync.grant.lock().unwrap() = Some(grant);
        Ok(summary)
    }

    pub fn sync_revoke(&self, id: &str) -> NetResult<Value> {
        let mut current = self.sync.grant.lock().unwrap();
        if current.as_ref().is_some_and(|g| g.id != id) {
            return Err(stale());
        }
        *current = None;
        Ok(json!({"revoked":true}))
    }

    fn live_grant(&self, g: &Grant) -> bool {
        !g.remaining().is_zero()
            && g.stamp.epoch == self.epoch()
            && g.stamp.takeover_active == self.takeover_active()
            && self
                .runtime()
                .is_some_and(|rt| g.stamp.links == rt.links().revision())
            && g.stamp.overlay == self.overlay_session()
            && g.stamp.network == self.sync.network.load(Ordering::Acquire)
            && self.eligible(g.ip) == Some(g.peer_id)
    }

    pub(crate) fn sync_ticket(&self, ip: IpAddr) -> Option<String> {
        let current = self.sync.grant.lock().unwrap();
        current
            .as_ref()
            .filter(|g| g.ip == ip && self.live_grant(g))
            .map(|g| g.id.clone())
    }

    /// Only called on a verified, non-gateway connection after the second
    /// challenge. Consume before sending. A lost response needs a fresh grant.
    pub(crate) fn consume_sync(&self, ip: IpAddr, ticket: &str) -> NetResult<Value> {
        let _lock = self.mutation.lock().unwrap();
        let g = {
            let mut current = self.sync.grant.lock().unwrap();
            if !current
                .as_ref()
                .is_some_and(|g| g.ip == ip && g.id == ticket)
            {
                return Err(bad("sync_not_granted"));
            }
            current.take().unwrap()
        };
        let rt = self.sync_runtime()?;
        let base = self.effective_config(&rt);
        if !self.live_grant(&g) || disk_stamp(self, &rt, &base, self.sync_path()?)?.0 != g.stamp {
            return Err(stale());
        }
        let bundle = packet::export(&rt, &g.selection)?;
        if fingerprint(&bundle)? != g.hash || !self.live_grant(&g) {
            return Err(stale());
        }
        Ok(json!(bundle))
    }
}
#[cfg(test)]
impl Grant {
    pub(super) fn expire(&mut self) {
        self.created -= TTL;
    }
}
