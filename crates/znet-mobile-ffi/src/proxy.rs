use super::*;
use std::collections::HashMap;
use znet_stack::{SocketHandle, TcpEvent};
#[derive(Default)]
pub(super) struct Flows {
    next: u64,
    handles: HashMap<SocketHandle, u64>,
}
type Emit = extern "C" fn(*mut std::ffi::c_void, u32, u64, *const u8, usize);

/// # Safety
/// Live, serialized engine. Callback must copy borrowed data and never reenter.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_proxy_poll(
    e: *mut ZnetMobileEngine,
    data: *const u8,
    len: usize,
    now: i64,
    ctx: *mut std::ffi::c_void,
    emit: Option<Emit>,
) -> i32 {
    guard(|| unsafe {
        let e = e.as_mut().ok_or(INVALID)?;
        let tcp = e.inner.tcp.as_mut().ok_or(STATE)?;
        let emit = emit.ok_or(INVALID)?;
        let send = |op, id, b: &[u8]| emit(ctx, op, id, b.as_ptr(), b.len());
        if len > 0 {
            if data.is_null() || len > 65535 {
                return Err(INVALID);
            }
            let packet = slice::from_raw_parts(data, len);
            if let Ok(d) = znet_stack::parse_udp(packet) {
                if d.dst.port() == 53 && d.payload.len() <= 1232 {
                    if let Ok((decision, answer)) = e.inner.dns.dispatch(&d.payload, now) {
                        if decision == znet_engine::DnsDecision::ForwardGatewayDns {
                            if e.inner.classifier.gateway_dns_addr == Some(d.dst.ip())
                                && e.inner.classifier.gateway_online
                            {
                                send(5, 0, packet);
                            }
                        } else if let Some(response) = answer.as_ref().and_then(|a| a.response()) {
                            if let Ok(bytes) = znet_stack::build_udp(d.dst, d.src, response) {
                                send(0, 0, &bytes);
                            }
                        }
                    }
                }
                return Ok(());
            }
            tcp.feed(packet.to_vec());
        }
        let mut budget = 65536;
        let flows = &mut e.proxy;
        for event in tcp.poll_with_budget(now, |_, n| {
            if budget >= n {
                budget -= n;
                true
            } else {
                false
            }
        }) {
            match event {
                TcpEvent::Established { handle, tuple } => {
                    flows.next += 1;
                    flows.handles.insert(handle, flows.next);
                    let ip = tuple.server.ip();
                    if let Some(domain) = e.inner.dns.cache().lookup_domain(ip) {
                        send(
                            1,
                            flows.next,
                            format!("{}:{}", domain, tuple.server.port()).as_bytes(),
                        )
                    } else if znet_stack::dns::is_fake_ip(ip) {
                        flows.handles.remove(&handle);
                        tcp.abort(handle);
                    } else {
                        send(1, flows.next, tuple.server.to_string().as_bytes())
                    }
                }
                TcpEvent::Data { handle, data } => {
                    if let Some(&id) = flows.handles.get(&handle) {
                        send(2, id, &data)
                    }
                }
                TcpEvent::ReadClosed { handle } => {
                    if let Some(&id) = flows.handles.get(&handle) {
                        send(3, id, &[])
                    }
                }
                TcpEvent::Closed { handle } => {
                    if let Some(id) = flows.handles.remove(&handle) {
                        send(4, id, &[])
                    }
                }
            }
        }
        for p in tcp.take_outgoing() {
            send(0, 0, &p)
        }
        Ok(())
    })
}

/// # Safety
/// Live, serialized engine. Data must be readable for len bytes.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_proxy_reply(
    e: *mut ZnetMobileEngine,
    id: u64,
    op: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    let mut sent = 0;
    let code = guard(|| unsafe {
        let e = e.as_mut().ok_or(INVALID)?;
        let tcp = e.inner.tcp.as_mut().ok_or(STATE)?;
        let h = e
            .proxy
            .handles
            .iter()
            .find_map(|(h, i)| (*i == id).then_some(*h))
            .ok_or(STATE)?;
        match op {
            0 if !data.is_null() && len <= 65536 => {
                sent = tcp.send_to(h, slice::from_raw_parts(data, len))
            }
            1 => tcp.close(h),
            2 => {
                tcp.abort(h);
                e.proxy.handles.remove(&h);
            }
            _ => return Err(INVALID),
        }
        Ok(())
    });
    if code == 0 {
        sent as i32
    } else {
        code
    }
}

/// # Safety
/// Live, serialized engine.
#[no_mangle]
pub unsafe extern "C" fn znet_mobile_flush_dns(e: *mut ZnetMobileEngine, now: i64) -> i32 {
    guard(|| unsafe {
        e.as_mut().ok_or(INVALID)?.inner.dns.flush(now);
        Ok(())
    })
}
