use super::*;
use ptr::{null, null_mut};
use std::ffi::CStr;
unsafe fn create() -> (*mut ZnetMobileEngine, u64) {
    unsafe {
        let c = br#"{"mode":"proxy-only"}"#;
        let (mut e, mut id) = (null_mut(), 0);
        assert_eq!(
            znet_mobile_engine_create(c.as_ptr(), c.len(), &mut id, &mut e),
            0
        );
        assert!(id > 0);
        (e, id)
    }
}
#[test]
fn lifecycle_and_owned_batches() {
    unsafe {
        let (e, id) = create();
        let (other, next) = create();
        assert!(next > id);
        assert_eq!(znet_mobile_engine_start(e), 0);
        assert_eq!(znet_mobile_engine_start(e), STATE);
        let mut generation = 0;
        assert_eq!(
            znet_mobile_engine_bump_network_generation(e, &mut generation),
            0
        );
        assert_eq!(generation, 1);
        let mut status = null_mut();
        assert_eq!(znet_mobile_engine_status_json(e, &mut status), 0);
        let v: serde_json::Value =
            serde_json::from_slice(CStr::from_ptr(status).to_bytes()).unwrap();
        znet_mobile_string_free(status);
        assert_eq!(v["engine_id"], id);
        assert_eq!(v["state"], "running");
        assert_eq!(v["network_generation"], 1);
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[3] = 20;
        bytes[9] = 1;
        let packet = ZnetPacketSlice {
            data: bytes.as_ptr(),
            len: bytes.len(),
        };
        let mut n = 0;
        assert_eq!(
            znet_mobile_engine_ingest_batch(other, &packet, 1, &mut n),
            STATE
        );
        for _ in 0..2 {
            assert_eq!(znet_mobile_engine_ingest_batch(e, &packet, 1, &mut n), 0);
            assert_eq!(n, 1);
        }
        assert_eq!(znet_mobile_engine_ingest_batch(e, &packet, 1, &mut n), BUSY);
        assert_eq!(n, 0);
        let mut a = ZnetOutboundBatch::default();
        let mut b = ZnetOutboundBatch::default();
        let mut c = ZnetOutboundBatch::default();
        assert_eq!(znet_mobile_engine_drain_outbound(e, 1, &mut a), 0);
        assert_eq!(znet_mobile_engine_drain_outbound(e, 1, &mut b), 0);
        assert_eq!(znet_mobile_engine_ingest_batch(e, &packet, 1, &mut n), 0);
        bytes.fill(0);
        assert_eq!(znet_mobile_engine_drain_outbound(e, 1, &mut c), BUSY);
        znet_mobile_batch_free(&mut b);
        znet_mobile_batch_free(&mut b);
        assert_eq!(znet_mobile_engine_stop(e), 0);
        assert_eq!(
            znet_mobile_engine_ingest_batch(e, &packet, 1, &mut n),
            STATE
        );
        assert_eq!(znet_mobile_engine_drain_outbound(e, 32, &mut c), 0);
        assert_eq!(c.count, 0);
        znet_mobile_engine_destroy(e);
        znet_mobile_engine_destroy(other);
        assert_eq!((a.engine_id, a.count), (id, 1));
        let view = &*a.packets;
        assert_eq!(view.action, 4);
        assert_eq!(*view.packet.data, 0x45);
        znet_mobile_batch_free(&mut a);
        assert!(a.packets.is_null() && a.count == 0);
    }
}
#[test]
fn rejects_invalid_inputs() {
    unsafe {
        let mut id = 0;
        let mut e = null_mut();
        for c in ["{", "{}", "null", r#"{"mode":"invalid"}"#] {
            assert_eq!(
                znet_mobile_engine_create(c.as_ptr(), c.len(), &mut id, &mut e),
                INVALID
            );
            assert!(e.is_null())
        }
        assert_eq!(
            znet_mobile_engine_create(null(), 0, &mut id, &mut e),
            INVALID
        );
        assert_eq!(
            znet_mobile_engine_create(null(), 0, null_mut(), null_mut()),
            INVALID
        );
        assert_eq!(znet_mobile_engine_start(e), INVALID);
        assert_eq!(znet_mobile_engine_stop(e), INVALID);
        assert_eq!(
            znet_mobile_engine_ingest_batch(e, null(), 0, null_mut()),
            INVALID
        );
        assert_eq!(znet_mobile_engine_drain_outbound(e, 1, null_mut()), INVALID);
        assert_eq!(
            znet_mobile_engine_bump_network_generation(e, &mut id),
            INVALID
        );
        assert_eq!(znet_mobile_engine_status_json(e, null_mut()), INVALID);
        znet_mobile_batch_free(null_mut());
        znet_mobile_string_free(null_mut());
        znet_mobile_engine_destroy(e);
        let (e, _) = create();
        let mut n = 0;
        let mut packet = ZnetPacketSlice {
            data: null(),
            len: 1,
        };
        assert_eq!(
            znet_mobile_engine_ingest_batch(e, null(), 1, &mut n),
            INVALID
        );
        assert_eq!(
            znet_mobile_engine_ingest_batch(e, &packet, 1, &mut n),
            INVALID
        );
        let big = vec![0u8; 65537];
        packet.data = big.as_ptr();
        packet.len = big.len();
        assert_eq!(
            znet_mobile_engine_ingest_batch(e, &packet, 1, &mut n),
            LIMIT
        );
        let many = [const {
            ZnetPacketSlice {
                data: null(),
                len: 0,
            }
        }; 33];
        assert_eq!(
            znet_mobile_engine_ingest_batch(e, many.as_ptr(), 33, &mut n),
            LIMIT
        );
        znet_mobile_engine_destroy(e);
    }
}

#[cfg(feature = "proxy-lite")]
#[test]
fn dns_response_is_inbound_and_internal_queries_do_not_escape() {
    extern "C" fn collect(ctx: *mut std::ffi::c_void, op: u32, _: u64, ptr: *const u8, n: usize) {
        if op == 0 && !ptr.is_null() {
            unsafe { *(ctx as *mut Vec<u8>) = slice::from_raw_parts(ptr, n).to_vec() }
        }
    }
    unsafe {
        let (e, _) = create();
        assert_eq!(znet_mobile_engine_start(e), 0);
        for (domain, expected) in [("www.example.org", true), ("nas.et.net", false)] {
            let query = znet_stack::dns::build_a_query(7, domain);
            let src = "198.18.0.1:31000".parse().unwrap();
            let dst = "198.18.0.2:53".parse().unwrap();
            let input = znet_stack::build_udp(src, dst, &query).unwrap();
            let mut result = Vec::<u8>::new();
            assert_eq!(
                proxy::znet_mobile_proxy_poll(
                    e,
                    input.as_ptr(),
                    input.len(),
                    100,
                    ptr::addr_of_mut!(result).cast(),
                    Some(collect)
                ),
                0
            );
            assert_eq!(!result.is_empty(), expected);
            if expected {
                let reply = znet_stack::parse_udp(&result).unwrap();
                assert_eq!((reply.src, reply.dst), (dst, src));
                assert_eq!(&reply.payload[..2], &[0, 7]);
            }
        }
        assert_eq!(proxy::znet_mobile_flush_dns(e, 101), 0);
        znet_mobile_engine_destroy(e);
    }
}

#[cfg(feature = "gateway")]
#[test]
fn gateway_output_is_encrypted_handshake() {
    unsafe {
        let config = br#"{"mode":"gateway-only"}"#;
        let (mut e, mut id) = (null_mut(), 0);
        assert_eq!(
            znet_mobile_engine_create(config.as_ptr(), config.len(), &mut id, &mut e),
            0
        );
        assert_eq!(znet_mobile_engine_start(e), 0);
        let peer = znet_engine::PublicKey::from(&znet_engine::StaticSecret::from([2; 32]));
        assert_eq!(
            gateway::znet_mobile_gateway_open(
                e,
                c"127.0.0.1:51820".as_ptr(),
                &[1; 32],
                peer.as_bytes(),
                null()
            ),
            0
        );
        let mut buf = vec![0u8; 65600];
        let (mut len, mut kind) = (0, 0);
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[3] = 20;
        assert_eq!(
            gateway::znet_mobile_gateway_step(
                e,
                1,
                ip.as_ptr(),
                ip.len(),
                buf.as_mut_ptr(),
                &mut len,
                &mut kind
            ),
            0
        );
        assert_eq!((kind, len), (1, 148));
        assert_eq!(&buf[..4], &[1, 0, 0, 0]);
        znet_mobile_engine_destroy(e);
    }
}
