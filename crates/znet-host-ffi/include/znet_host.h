#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct { const uint8_t *data; size_t len; } ZnetHostBuffer;
// Borrow inputs for this call only. Outputs must be writable, disjoint and
// unoccupied. Return each unmodified buffer/string once to its matching free.
// 0 success, -1 invalid pointer/size, -2 domain error (JSON error), -5 panic.
// Compile accepts MobileProfile JSON with optional physical_wifi_cidr field.
// Output is generation-N.bin plus JSON filename, digest and normalized CIDRs.
// A CIDR conflict returns a JSON conflicts array with network kinds and ranges.
int32_t znet_host_compile_profile(const uint8_t *, size_t, ZnetHostBuffer *, char **);
// Returns JSON profile, digest and engine_config for znet_mobile_engine_create.
int32_t znet_host_verify_generation(const uint8_t *, size_t, char **);
// Local UTF-8 subscription text only. Returned cache JSON may contain secrets.
int32_t znet_host_parse_subscription(const uint8_t *, size_t, char **);
// Trusted Host JSON: path, scope_type, scope_key, range, now_ts (Unix seconds).
int32_t znet_host_metrics_history(const uint8_t *, size_t, char **);
void znet_host_buffer_free(ZnetHostBuffer *);
void znet_host_string_free(char *);
#ifdef __cplusplus
}
#endif
