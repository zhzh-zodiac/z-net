#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct ZnetMobileEngine ZnetMobileEngine;
typedef struct { const uint8_t *data; size_t len; } ZnetPacketSlice;
enum { ZNET_GATEWAY_DNS=1, ZNET_GATEWAY=2, ZNET_LOCAL_DNS=3, ZNET_PROXY=4 };
typedef struct { ZnetPacketSlice packet; uint32_t action; } ZnetRoutedPacket;
typedef struct {
    uint64_t engine_id;
    const ZnetRoutedPacket *packets;
    size_t count;
    void *owner;
} ZnetOutboundBatch;
enum { ZNET_OK=0, ZNET_INVALID=-1, ZNET_STATE=-2, ZNET_LIMIT=-3,
       ZNET_BUSY=-4, ZNET_PANIC=-5 };

// Serialize calls per engine, including destroy. Discard callbacks for stale ids
// before using the handle. Pass valid disjoint outputs, UTF-8 JSON engine_config
// from host verification (max 1 MiB). Gateway starts offline.
int32_t znet_mobile_engine_create(const uint8_t *, size_t, uint64_t *, ZnetMobileEngine **);
int32_t znet_mobile_engine_start(ZnetMobileEngine *);
// Input borrowed until return, <=32 packets and <=65536 bytes. Accepted excludes policy drops.
int32_t znet_mobile_engine_ingest_batch(ZnetMobileEngine *, const ZnetPacketSlice *, size_t, size_t *);
// Routed work, NOT raw socket payload. Gateway traffic requires WireGuard.
// Return each nonempty batch once, unmodified, even after stop/destroy. Never
// copy ownership or reuse an occupied output. At most two outstanding batches.
int32_t znet_mobile_engine_drain_outbound(ZnetMobileEngine *, size_t, ZnetOutboundBatch *);
void znet_mobile_batch_free(ZnetOutboundBatch *);
int32_t znet_mobile_engine_bump_network_generation(ZnetMobileEngine *, uint64_t *);
int32_t znet_mobile_engine_status_json(ZnetMobileEngine *, char **);
void znet_mobile_string_free(char *);
int32_t znet_mobile_engine_stop(ZnetMobileEngine *);
void znet_mobile_engine_destroy(ZnetMobileEngine *);
// proxy-lite. Synchronous borrowed events: IP, open, data, FIN, close, UDP DNS.
// Never reenter the engine from the callback. Null input with len 0 polls timers.
typedef void (*ZnetEmit)(void *,uint32_t,uint64_t,const uint8_t *,size_t);
int32_t znet_mobile_proxy_poll(ZnetMobileEngine *,const uint8_t *,size_t,int64_t,void *,ZnetEmit);
// op 0 send (returns consumed length), 1 FIN, 2 abort.
int32_t znet_mobile_proxy_reply(ZnetMobileEngine *,uint64_t,uint32_t,const uint8_t *,size_t);
int32_t znet_mobile_flush_dns(ZnetMobileEngine *,int64_t);
// Serialized like all engine calls. Numeric endpoint, 32-byte keys, nullable PSK.
int32_t znet_mobile_gateway_open(ZnetMobileEngine *, const char *, const uint8_t *, const uint8_t *, const uint8_t *);
// op 1 encapsulate, 2 receive or drain, 3 timer. Output capacity >= 65600.
// kind 0 done, 1 encrypted UDP, 2 authenticated inner IP.
int32_t znet_mobile_gateway_step(ZnetMobileEngine *, uint32_t, const uint8_t *, size_t, uint8_t *, size_t *, uint32_t *);
#ifdef __cplusplus
}
#endif
