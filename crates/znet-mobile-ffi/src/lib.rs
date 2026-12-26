//! # Safety
//! All exports require the lifetime, serialization and ownership contract in
//! znet_mobile.h. Non-null pointers must be aligned and valid for their lengths.
//! Output storage must be writable, disjoint and free of live allocations.
use std::{
    ffi::{c_char, CString},
    net::IpAddr,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr, slice,
    sync::Arc,
};
use znet_engine::{
    EngineError, EngineLimits, EngineMode, L3Classifier, RouteAction, RoutedPacket, ZnetEngine,
};
use znet_transport::NoopPlatformNetwork;
const INVALID: i32 = -1;
const STATE: i32 = -2;
const LIMIT: i32 = -3;
const BUSY: i32 = -4;
fn guard(f: impl FnOnce() -> Result<(), i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e,
        Err(_) => -5,
    }
}
fn code(e: EngineError) -> i32 {
    match e {
        EngineError::BatchTooLarge => LIMIT,
        EngineError::Backpressure => BUSY,
        _ => STATE,
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    mode: EngineMode,
    #[serde(default)]
    internal_dns_suffixes: Vec<String>,
    gateway_dns_addr: Option<IpAddr>,
    local_dns_addr: Option<IpAddr>,
    #[serde(default)]
    protected_cidrs: Vec<ipnet::IpNet>,
    #[serde(default)]
    route_default_via_gateway: bool,
}
pub struct ZnetMobileEngine {
    inner: ZnetEngine,
    leases: Arc<()>,
    #[cfg(feature = "proxy-lite")]
    proxy: proxy::Flows,
}
#[repr(C)]
pub struct ZnetPacketSlice {
    pub data: *const u8,
    pub len: usize,
}
#[repr(C)]
pub struct ZnetRoutedPacket {
    pub packet: ZnetPacketSlice,
    pub action: u32,
}
struct BatchOwner {
    _lease: Arc<()>,
    _payload: Vec<RoutedPacket>,
    views: Vec<ZnetRoutedPacket>,
}
#[repr(C)]
#[derive(Default)]
pub struct ZnetOutboundBatch {
    pub engine_id: u64,
    pub packets: *const ZnetRoutedPacket,
    pub count: usize,
    owner: *mut BatchOwner,
}

/// # Safety
/// Follow the module pointer contract. Destroy the returned handle once.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_create(
    data: *const u8,
    len: usize,
    id: *mut u64,
    out: *mut *mut ZnetMobileEngine,
) -> i32 {
    guard(|| unsafe {
        if out.is_null() || id.is_null() {
            return Err(INVALID);
        }
        out.write(ptr::null_mut());
        id.write(0);
        if data.is_null() || len > 1024 * 1024 {
            return Err(INVALID);
        }
        let c: Config =
            serde_json::from_slice(slice::from_raw_parts(data, len)).map_err(|_| INVALID)?;
        let limits = match c.mode {
            EngineMode::Hybrid => EngineLimits::ios_hybrid(),
            EngineMode::GatewayOnly => EngineLimits::ios_gateway_only(),
            EngineMode::ProxyOnly => EngineLimits::ios_proxy_only(),
        };
        let classifier = L3Classifier {
            gateway_dns_addr: c.gateway_dns_addr,
            local_dns_addr: c.local_dns_addr,
            protected_cidrs: c.protected_cidrs,
            route_default_via_gateway: c.route_default_via_gateway,
            gateway_online: false,
        };
        let mut inner = ZnetEngine::new(c.mode, limits, classifier, Arc::new(NoopPlatformNetwork));
        inner.dns.internal_suffixes.extend(c.internal_dns_suffixes);
        id.write(inner.engine_id());
        out.write(Box::into_raw(Box::new(ZnetMobileEngine {
            inner,
            leases: Arc::new(()),
            #[cfg(feature = "proxy-lite")]
            proxy: proxy::Flows::default(),
        })));
        Ok(())
    })
}

/// # Safety
/// Requires exclusive access to a live handle.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_start(e: *mut ZnetMobileEngine) -> i32 {
    guard(|| unsafe { e.as_mut().ok_or(INVALID)?.inner.start().map_err(code) })
}
/// # Safety
/// Follow the module contract for the array and each borrowed packet.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_ingest_batch(
    e: *mut ZnetMobileEngine,
    p: *const ZnetPacketSlice,
    n: usize,
    out: *mut usize,
) -> i32 {
    guard(|| unsafe {
        if out.is_null() {
            return Err(INVALID);
        }
        out.write(0);
        let engine = &mut e.as_mut().ok_or(INVALID)?.inner;
        if p.is_null() {
            return Err(INVALID);
        }
        let limits = engine.limits();
        if n > limits.max_batch_packets {
            return Err(LIMIT);
        }
        let mut remaining = limits.max_batch_bytes;
        let mut packets = Vec::with_capacity(n);
        for s in slice::from_raw_parts(p, n) {
            if s.data.is_null() {
                return Err(INVALID);
            }
            remaining = remaining.checked_sub(s.len).ok_or(LIMIT)?;
            packets.push(slice::from_raw_parts(s.data, s.len));
        }
        out.write(engine.ingest_batch(&packets).map_err(code)?);
        Ok(())
    })
}
/// # Safety
/// Follow the module contract. Release output with znet_mobile_batch_free.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_drain_outbound(
    e: *mut ZnetMobileEngine,
    max: usize,
    out: *mut ZnetOutboundBatch,
) -> i32 {
    guard(|| unsafe {
        if out.is_null() {
            return Err(INVALID);
        }
        out.write(Default::default());
        let engine = e.as_mut().ok_or(INVALID)?;
        if Arc::strong_count(&engine.leases) > 2 {
            return Err(BUSY);
        }
        let payload = engine.inner.drain_outbound(max);
        if payload.is_empty() {
            return Ok(());
        }
        let views = payload
            .iter()
            .map(|p| ZnetRoutedPacket {
                packet: ZnetPacketSlice {
                    data: p.packet.as_ptr(),
                    len: p.packet.len(),
                },
                action: match p.action {
                    RouteAction::GatewayDns => 1,
                    RouteAction::Gateway => 2,
                    RouteAction::LocalDns => 3,
                    RouteAction::Proxy => 4,
                    RouteAction::DropFailClosed => 0,
                },
            })
            .collect();
        let owner = Box::new(BatchOwner {
            _lease: engine.leases.clone(),
            _payload: payload,
            views,
        });
        out.write(ZnetOutboundBatch {
            engine_id: engine.inner.engine_id(),
            packets: owner.views.as_ptr(),
            count: owner.views.len(),
            owner: Box::into_raw(owner),
        });
        Ok(())
    })
}
/// # Safety
/// Pass only the original unmodified batch or NULL.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_batch_free(b: *mut ZnetOutboundBatch) {
    guard(|| unsafe {
        if let Some(batch) = b.as_mut() {
            let owner = std::mem::take(batch).owner;
            if !owner.is_null() {
                drop(Box::from_raw(owner))
            }
        }
        Ok(())
    });
}
/// # Safety
/// Follow the module pointer contract.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_bump_network_generation(
    e: *mut ZnetMobileEngine,
    out: *mut u64,
) -> i32 {
    guard(|| unsafe {
        if out.is_null() {
            return Err(INVALID);
        }
        out.write(e.as_ref().ok_or(INVALID)?.inner.bump_network_generation());
        Ok(())
    })
}
/// # Safety
/// Follow the module contract. Release output with znet_mobile_string_free.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_status_json(
    e: *mut ZnetMobileEngine,
    out: *mut *mut c_char,
) -> i32 {
    guard(|| unsafe {
        if out.is_null() {
            return Err(INVALID);
        }
        out.write(ptr::null_mut());
        let engine = &e.as_ref().ok_or(INVALID)?.inner;
        let json = serde_json::json!({"engine_id":engine.engine_id(),"mode":engine.mode(),"network_generation":engine.network_generation(),"state":format!("{:?}",engine.state()).to_lowercase()});
        out.write(
            CString::new(json.to_string())
                .map_err(|_| INVALID)?
                .into_raw(),
        );
        Ok(())
    })
}
/// # Safety
/// Pass a live status string once or NULL.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_string_free(p: *mut c_char) {
    guard(|| unsafe {
        if !p.is_null() {
            drop(CString::from_raw(p))
        }
        Ok(())
    });
}
/// # Safety
/// Requires exclusive access to a live handle.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_stop(e: *mut ZnetMobileEngine) -> i32 {
    guard(|| unsafe {
        e.as_mut().ok_or(INVALID)?.inner.stop();
        Ok(())
    })
}
/// # Safety
/// Pass a live handle once after quiescing callers or NULL.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_engine_destroy(e: *mut ZnetMobileEngine) {
    guard(|| unsafe {
        if !e.is_null() {
            let mut engine = Box::from_raw(e);
            engine.inner.stop();
        }
        Ok(())
    });
}

#[cfg(test)]
mod tests;

#[cfg(feature = "gateway")]
mod gateway;
#[cfg(feature = "proxy-lite")]
mod proxy;
