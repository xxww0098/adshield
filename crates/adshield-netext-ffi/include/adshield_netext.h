#ifndef ADSHIELD_NETEXT_H
#define ADSHIELD_NETEXT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NetExtEngine NetExtEngine;

/* FlowGateDecision values returned by adshield_netext_evaluate_tcp_flow */
enum {
    ADSHIELD_FLOW_BYPASS_NATIVE = 0,
    ADSHIELD_FLOW_INTERCEPT_DNS = 1,
    ADSHIELD_FLOW_INTERCEPT_PROXY = 2,
    ADSHIELD_FLOW_BLOCK_RESET = 3,
    ADSHIELD_FLOW_NULL_IP_RESET = 4
};

/* UDP datagram classification values returned by adshield_netext_classify_udp_datagram */
enum {
    ADSHIELD_UDP_PASSTHROUGH_RAW = 0,
    ADSHIELD_UDP_DISPATCH_DNS = 1,
    ADSHIELD_UDP_DROP = 2,
    ADSHIELD_UDP_BUFFER_QUIC_MORE = 3,
    ADSHIELD_UDP_MITM_HTTP3 = 4
};

NetExtEngine *adshield_netext_create(const char *container_dir_utf8);
void adshield_netext_destroy(NetExtEngine *handle);
void adshield_netext_string_free(char *ptr);

char *adshield_netext_apply_config_json(
    const NetExtEngine *handle,
    const char *cfg_json,
    const char *host_ctx_json
);

int adshield_netext_reload_snapshot(
    const NetExtEngine *handle,
    const char *staged_path_utf8
);

int adshield_netext_evaluate_tcp_flow(
    const NetExtEngine *handle,
    const char *dst_ip_utf8,
    uint16_t dst_port,
    const char *bundle_id_utf8,
    const char *exec_path_utf8,
    int32_t pid
);

int adshield_netext_classify_udp_datagram(
    const NetExtEngine *handle,
    const char *dst_ip_utf8,
    uint16_t dst_port,
    const uint8_t *payload_ptr,
    size_t payload_len,
    const char *bundle_id_utf8,
    const char *exec_path_utf8
);

int adshield_netext_resolve_dns_wire(
    const NetExtEngine *handle,
    const uint8_t *query_ptr,
    size_t query_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
);

#ifdef __cplusplus
}
#endif

#endif /* ADSHIELD_NETEXT_H */
