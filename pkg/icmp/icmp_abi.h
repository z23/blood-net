/* Shared C11 ABI between Blood `pkg/icmp/ffi.blood` and the OS-specific ICMP shims
 * (`icmp_linux.c`, `icmp_darwin.c`, `icmp_windows.c`).
 *
 * Temporary FFI shim tracked for future removal under `anomalyco/blood#1848`,
 * `GAP-NET-07`, and `GAP-NET-08` in `docs/UPSTREAM_BLOOD_GAPS.md`.
 *
 * Every struct is explicitly padded with natural alignment and verified with `_Static_assert`
 * so field layouts match `@repr(C)` in `ffi.blood` across Linux, macOS, and Windows. */
#ifndef BLOOD_ICMP_ABI_H
#define BLOOD_ICMP_ABI_H

#include <stddef.h>
#include <stdint.h>

_Static_assert(sizeof(void *) <= sizeof(int64_t), "pointer must fit in int64_t handle");

#define BLOOD_ICMP_FAM_NONE 0u
#define BLOOD_ICMP_FAM_V4   4u
#define BLOOD_ICMP_FAM_V6   6u

#define BLOOD_ICMP_MODE_DGRAM        0u
#define BLOOD_ICMP_MODE_RAW          1u
#define BLOOD_ICMP_MODE_DGRAM_OR_RAW 2u

#define BLOOD_ICMP_RX_NONE       0u
#define BLOOD_ICMP_RX_PACKET     1u
#define BLOOD_ICMP_RX_ERRQUEUE   2u
#define BLOOD_ICMP_RX_WIN_REPLY  3u
#define BLOOD_ICMP_RX_WIN_ERROR  4u

#define BLOOD_ICMP_ORIGIN_NONE     0u
#define BLOOD_ICMP_ORIGIN_ICMP4    1u
#define BLOOD_ICMP_ORIGIN_ICMP6    2u
#define BLOOD_ICMP_ORIGIN_LOCAL    3u
#define BLOOD_ICMP_ORIGIN_IPHELPER 4u

#define BLOOD_ICMP_WIN_CLASS_OTHER         0u
#define BLOOD_ICMP_WIN_CLASS_TIME_EXCEEDED 1u
#define BLOOD_ICMP_WIN_CLASS_TOO_BIG       2u
#define BLOOD_ICMP_WIN_CLASS_FILTERED      3u
#define BLOOD_ICMP_WIN_CLASS_UNREACHABLE   4u

typedef struct {
    uint8_t  ip[16];
    uint32_t scope_id;
    uint8_t  family;
    uint8_t  pad0;
    uint8_t  pad1;
    uint8_t  pad2;
} blood_icmp_addr_t;

typedef struct {
    blood_icmp_addr_t source;
    uint32_t recv_buf_bytes;
    uint32_t send_buf_bytes;
    uint32_t if_index;
    uint8_t  family;
    uint8_t  dscp;
    uint8_t  dont_fragment;
    uint8_t  mode;
} blood_icmp_open_opts_t;

typedef struct {
    int64_t  sent_mono_ns;
    int64_t  sent_wall_ns;
    uint64_t bytes_sent;
    uint16_t local_id;
    uint16_t pad0;
    uint32_t pad1;
} blood_icmp_send_info_t;

typedef struct {
    blood_icmp_addr_t peer;
    blood_icmp_addr_t target;
    int64_t  rx_mono_ns;
    int64_t  rx_wall_ns;
    int64_t  rtt_ns_override;
    uint64_t packet_len;
    uint32_t mtu;
    int32_t  os_errno;
    uint16_t ident;
    uint16_t seq;
    uint8_t  kind;
    uint8_t  origin;
    uint8_t  icmp_type;
    uint8_t  icmp_code;
    uint8_t  has_kernel_ts;
    uint8_t  has_outer_ipv4;
    uint8_t  win_class;
    uint8_t  pad0;
    uint32_t pad1;
} blood_icmp_rx_t;

_Static_assert(sizeof(blood_icmp_addr_t) == 24, "blood_icmp_addr_t size mismatch");
_Static_assert(sizeof(blood_icmp_open_opts_t) == 40, "blood_icmp_open_opts_t size mismatch");
_Static_assert(sizeof(blood_icmp_send_info_t) == 32, "blood_icmp_send_info_t size mismatch");
_Static_assert(sizeof(blood_icmp_rx_t) == 104, "blood_icmp_rx_t size mismatch");

int32_t blood_icmp_open(
    const blood_icmp_open_opts_t *opts,
    const uint8_t *iface_ptr,
    size_t iface_len,
    int64_t *out_handle,
    int32_t *out_fd,
    uint16_t *out_local_id,
    int32_t *out_is_raw
);

int32_t blood_icmp_close(int64_t handle);

int32_t blood_icmp_send_echo(
    int64_t handle,
    const blood_icmp_addr_t *dst,
    uint8_t ttl,
    uint16_t ident,
    uint16_t seq,
    uint32_t timeout_ms,
    const uint8_t *packet_ptr,
    size_t packet_len,
    blood_icmp_send_info_t *out_info
);

int32_t blood_icmp_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    blood_icmp_rx_t *out_rx
);

int32_t blood_icmp_wait(
    int64_t handle,
    int32_t timeout_ms,
    int32_t *out_ready
);

int32_t blood_icmp_route_source(
    const blood_icmp_addr_t *dst,
    const uint8_t *iface_ptr,
    size_t iface_len,
    blood_icmp_addr_t *out_src,
    uint32_t *out_if_index,
    uint8_t *out_if_name,
    size_t out_if_name_len,
    uint64_t *out_if_name_written
);

int32_t blood_icmp_if_index(
    const uint8_t *name_ptr,
    size_t name_len,
    uint32_t *out_index
);

int32_t blood_icmp_if_name(
    uint32_t index,
    uint8_t *out_ptr,
    size_t out_len,
    uint64_t *out_written
);

int32_t blood_icmp_now_ns(int64_t *out_mono_ns, int64_t *out_wall_ns);

#endif /* BLOOD_ICMP_ABI_H */
