//! The caller owns the UDP socket and serializes these calls with the packet pump.
use super::*;
use znet_engine::{PublicKey, StaticSecret, TunnResult, WireGuardTunnel};

/// # Safety
/// Live engine, readable endpoint and 32-byte keys. PSK may be null.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_gateway_open(
    e: *mut ZnetMobileEngine,
    endpoint: *const c_char,
    private: *const [u8; 32],
    peer: *const [u8; 32],
    psk: *const [u8; 32],
) -> i32 {
    guard(|| unsafe {
        let engine = &mut e.as_mut().ok_or(INVALID)?.inner;
        if endpoint.is_null() || engine.mode() == EngineMode::ProxyOnly {
            return Err(INVALID);
        }
        let addr = std::ffi::CStr::from_ptr(endpoint)
            .to_str()
            .map_err(|_| INVALID)?
            .parse()
            .map_err(|_| INVALID)?;
        let tunnel = WireGuardTunnel::new(
            StaticSecret::from(*private.as_ref().ok_or(INVALID)?),
            PublicKey::from(*peer.as_ref().ok_or(INVALID)?),
            psk.as_ref().copied(),
            addr,
            Some(25),
            engine.engine_id() as u32 & 0xffffff,
        )
        .map_err(|_| INVALID)?;
        engine.tunnel = Some(tunnel);
        // Encapsulation can queue the first packet while negotiating. No plaintext fallback.
        engine.classifier.gateway_online = true;
        Ok(())
    })
}

/// # Safety
/// Live engine and disjoint, valid input, 65600-byte output and result slots.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_gateway_step(
    e: *mut ZnetMobileEngine,
    op: u32,
    input: *const u8,
    len: usize,
    out: *mut u8,
    written: *mut usize,
    kind: *mut u32,
) -> i32 {
    guard(|| unsafe {
        let t = e
            .as_mut()
            .ok_or(INVALID)?
            .inner
            .tunnel
            .as_mut()
            .ok_or(STATE)?;
        if len > 65535
            || (len > 0 && input.is_null())
            || out.is_null()
            || written.is_null()
            || kind.is_null()
        {
            return Err(INVALID);
        }
        let data = if len == 0 {
            &[]
        } else {
            slice::from_raw_parts(input, len)
        };
        let buf = slice::from_raw_parts_mut(out, 65600);
        let result = match op {
            1 if len >= 20 => t.encapsulate_ip(data, buf),
            2 => t.decapsulate_udp(data, buf),
            3 => t.update_timers(buf),
            _ => return Err(INVALID),
        };
        let (k, n) = match result {
            TunnResult::Done => (0, 0),
            TunnResult::WriteToNetwork(p) => (1, p.len()),
            TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => (2, p.len()),
            TunnResult::Err(_) => return Err(STATE),
        };
        written.write(n);
        kind.write(k);
        Ok(())
    })
}
