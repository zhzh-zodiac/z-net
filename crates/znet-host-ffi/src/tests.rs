use super::*;
use ptr::{null, null_mut};
use std::ffi::CStr;
unsafe fn take(s: *mut c_char) -> Value {
    unsafe {
        assert!(!s.is_null());
        let v = serde_json::from_slice(CStr::from_ptr(s).to_bytes()).unwrap();
        znet_host_string_free(s);
        v
    }
}
#[test]
fn round_trip_and_conflict() {
    unsafe {
        let mut p = MobileProfile::new(7, znet_profile::EngineMode::ProxyOnly);
        p.excluded_cidrs = vec!["10.1.0.2/24".parse().unwrap()];
        let mut buf = ZnetHostBuffer::default();
        let mut out = null_mut();
        let data = serde_json::to_vec(&p).unwrap();
        assert_eq!(
            znet_host_compile_profile(data.as_ptr(), data.len(), &mut buf, &mut out),
            0
        );
        let report = take(out);
        assert_eq!(report["filename"], "generation-7.bin");
        assert_eq!(report["excluded_cidrs"][0], "10.1.0.0/24");
        assert_eq!(znet_host_verify_generation(buf.data, buf.len, &mut out), 0);
        let verified = take(out);
        assert_eq!(verified["digest"], report["digest"]);
        assert_eq!(verified["engine_config"]["mode"], "proxy-only");
        assert_eq!(
            znet_host_verify_generation(buf.data, buf.len - 1, &mut out),
            -2
        );
        assert!(take(out)["error"].is_string());
        znet_host_buffer_free(&mut buf);
        znet_host_buffer_free(&mut buf);
        assert!(buf.data.is_null() && buf.len == 0);
        let mut bad = json!(p);
        bad["physical_wifi_cidr"] = json!("198.18.1.0/24");
        let data = bad.to_string();
        assert_eq!(
            znet_host_compile_profile(data.as_ptr(), data.len(), &mut buf, &mut out),
            -2
        );
        assert_eq!(take(out)["conflicts"][0]["left"]["kind"], "PhysicalWifi");
        assert!(buf.data.is_null());
    }
}
#[test]
fn local_text_and_history() {
    unsafe {
        let mut out = null_mut();
        let body = b"trojan://password@example.org:443#test";
        assert_eq!(
            znet_host_parse_subscription(body.as_ptr(), body.len(), &mut out),
            0
        );
        assert_eq!(take(out)["nodes"].as_array().unwrap().len(), 1);
        let q=br#"{"path":":memory:","scope_type":"global","scope_key":"","range":"1h","now_ts":90000}"#;
        assert_eq!(znet_host_metrics_history(q.as_ptr(), q.len(), &mut out), 0);
        assert!(take(out)["points"].is_array());
    }
}
#[test]
fn invalid_inputs() {
    unsafe {
        let mut out = null_mut();
        let mut buf = ZnetHostBuffer::default();
        assert_eq!(znet_host_compile_profile(null(), 0, &mut buf, &mut out), -1);
        assert_eq!(
            znet_host_compile_profile(null(), 0, null_mut(), null_mut()),
            -1
        );
        assert_eq!(
            znet_host_compile_profile(b"{".as_ptr(), 1, &mut buf, &mut out),
            -2
        );
        take(out);
        for f in [
            znet_host_verify_generation,
            znet_host_parse_subscription,
            znet_host_metrics_history,
        ] {
            assert_eq!(f(null(), 1, &mut out), -1);
            assert!(out.is_null());
            assert_eq!(f(b"x".as_ptr(), 1, null_mut()), -1);
            assert_eq!(f(b"\xff".as_ptr(), 1, &mut out), -2);
            take(out);
        }
        znet_host_buffer_free(null_mut());
        znet_host_string_free(null_mut());
    }
}
