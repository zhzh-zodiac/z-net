//! # Safety
//! See znet_host.h. All non-null pointers must be aligned and valid for
//! the specified length. Outputs are disjoint writable slots, never live owners.
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CString},
    panic::{catch_unwind, AssertUnwindSafe},
    ptr, slice,
};
use znet_profile::{
    compile_profile, decode_and_verify_generation, detect_conflicts, encode_generation,
    MobileProfile,
};
#[repr(C)]
#[derive(Default)]
pub struct ZnetHostBuffer {
    pub data: *const u8,
    pub len: usize,
}

fn error(e: impl std::fmt::Display) -> Value {
    json!({"error":e.to_string()})
}
fn guard(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(-5)
}

// SAFETY: the exporting functions forward their caller's pointer contract.
unsafe fn call(
    data: *const u8,
    len: usize,
    out: *mut *mut c_char,
    f: impl FnOnce(&[u8]) -> Result<Value, Value>,
) -> i32 {
    guard(|| unsafe {
        if out.is_null() {
            return -1;
        }
        out.write(ptr::null_mut());
        if data.is_null() || len > isize::MAX as usize {
            return -1;
        }
        let (code, report) = match f(slice::from_raw_parts(data, len)) {
            Ok(v) => (0, v),
            Err(e) => (-2, e),
        };
        let Ok(s) = CString::new(report.to_string()) else {
            return -2;
        };
        out.write(s.into_raw());
        code
    })
}
/// # Safety
/// Follow the module contract. Release both outputs separately.
#[no_mangle]
pub unsafe extern "C" fn znet_host_compile_profile(
    data: *const u8,
    len: usize,
    buf: *mut ZnetHostBuffer,
    out: *mut *mut c_char,
) -> i32 {
    if buf.is_null() {
        return -1;
    }
    unsafe {
        buf.write(Default::default());
        call(data, len, out, |bytes| {
            let mut input: Value = serde_json::from_slice(bytes).map_err(error)?;
            let wifi = input
                .as_object_mut()
                .and_then(|o| o.remove("physical_wifi_cidr"))
                .map(serde_json::from_value)
                .transpose()
                .map_err(error)?
                .flatten();
            let profile: MobileProfile = serde_json::from_value(input).map_err(error)?;
            let compiled = compile_profile(profile.clone(), wifi).map_err(|e| {
                if !e.starts_with("CIDR conflict:") {
                    return error(e);
                }
                let conflicts = detect_conflicts(&profile, wifi)
                    .conflicts
                    .into_iter()
                    .map(|c| {
                        json!({
                        "left":{"kind":format!("{:?}",c.left.0),"cidr":c.left.1},
                        "right":{"kind":format!("{:?}",c.right.0),"cidr":c.right.1}
                        })
                    })
                    .collect::<Vec<_>>();
                json!({"error":"CIDR conflict","conflicts":conflicts})
            })?;
            let report = json!({"filename":compiled.filename(),"digest":compiled.digest_hex(),"excluded_cidrs":compiled.profile().excluded_cidrs});
            let bytes = encode_generation(&compiled)
                .map_err(error)?
                .into_boxed_slice();
            let len = bytes.len();
            buf.write(ZnetHostBuffer {
                data: Box::into_raw(bytes).cast(),
                len,
            });
            Ok(report)
        })
    }
}
/// # Safety
/// Follow the module pointer contract.
#[no_mangle]
pub unsafe extern "C" fn znet_host_verify_generation(
    data: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> i32 {
    unsafe {
        call(data, len, out, |bytes| {
            let generation = decode_and_verify_generation(bytes).map_err(error)?;
            let c = generation.classifier(None);
            Ok(
                json!({"profile":generation.profile(),"digest":generation.digest_hex(),"engine_config":{
                "mode":generation.profile().mode,"gateway_dns_addr":c.gateway_dns_addr,"protected_cidrs":c.protected_cidrs,"route_default_via_gateway":c.route_default_via_gateway
                }}),
            )
        })
    }
}
/// # Safety
/// Follow the module pointer contract.
#[no_mangle]
pub unsafe extern "C" fn znet_host_parse_subscription(
    data: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> i32 {
    unsafe {
        call(data, len, out, |bytes| {
            if bytes.len() > znet_sub::MAX_BODY {
                return Err(error("subscription too large"));
            }
            let body = std::str::from_utf8(bytes).map_err(error)?;
            let cache = znet_sub::parse_subscription(
                &znet_sub::SubscriptionConfig {
                    id: "local".into(),
                    ..Default::default()
                },
                body,
            )
            .map_err(error)?;
            serde_json::to_value(cache).map_err(error)
        })
    }
}
#[derive(serde::Deserialize)]
struct History {
    path: String,
    scope_type: String,
    scope_key: String,
    range: znet_metrics::TimeRange,
    now_ts: u64,
}
/// # Safety
/// Follow the module contract and supply a trusted app-owned database path.
#[no_mangle]
pub unsafe extern "C" fn znet_host_metrics_history(
    data: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> i32 {
    unsafe {
        call(data, len, out, |bytes| {
            let q: History = serde_json::from_slice(bytes).map_err(error)?;
            let store = znet_metrics::MetricsStore::open(q.path).map_err(error)?;
            let (interval, points) = store
                .query_history(&q.scope_type, &q.scope_key, q.range, q.now_ts)
                .map_err(error)?;
            Ok(json!({"interval":interval,"points":points}))
        })
    }
}
/// # Safety
/// Only pass the original buffer from compile or NULL.
#[no_mangle]
pub unsafe extern "C" fn znet_host_buffer_free(buf: *mut ZnetHostBuffer) {
    guard(|| unsafe {
        if let Some(b) = buf.as_mut() {
            let old = std::mem::take(b);
            if !old.data.is_null() {
                drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                    old.data.cast_mut(),
                    old.len,
                )))
            }
        }
        0
    });
}
/// # Safety
/// Only pass a live Host output string once or NULL.
#[no_mangle]
pub unsafe extern "C" fn znet_host_string_free(s: *mut c_char) {
    guard(|| unsafe {
        if !s.is_null() {
            drop(CString::from_raw(s))
        }
        0
    });
}

#[cfg(test)]
mod tests;
