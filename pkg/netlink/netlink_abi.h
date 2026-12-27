/* Shared C11 ABI between Blood `pkg/netlink/ffi.blood` and the OS shims
 * (`netlink_linux.c` on Linux; `netlink_stub.c` on macOS/Windows).
 *
 * Variable-length dumps serialize fixed-stride little-endian records into a
 * caller-supplied byte buffer so Blood never needs `std.Unsafe` pointer
 * arithmetic and can handle arbitrarily large routing/interface tables via a
 * clean size-negotiation retry. */
#ifndef BLOOD_NETLINK_ABI_H
#define BLOOD_NETLINK_ABI_H

#include <stddef.h>
#include <stdint.h>

#define BLOOD_NL_OK              0
#define BLOOD_NL_ERR_TOO_SMALL  (-1)
#define BLOOD_NL_ERR_UNSUPPORTED (-2)
#define BLOOD_NL_ERR_PERM       (-3)
#define BLOOD_NL_ERR_NOT_FOUND  (-4)
#define BLOOD_NL_ERR_INVAL      (-5)
#define BLOOD_NL_ERR_PROTO      (-6)

#define BLOOD_NL_FAM_UNSPEC 0u
#define BLOOD_NL_FAM_V4     4u
#define BLOOD_NL_FAM_V6     6u

#define BLOOD_NL_ROUTE_REC_LEN 88u
#define BLOOD_NL_LINK_REC_LEN  112u
#define BLOOD_NL_ADDR_REC_LEN  28u
#define BLOOD_NL_NEIGH_REC_LEN 32u

typedef struct {
    uint8_t  dst_ip[16];
    uint32_t oif_index;
    uint32_t mark;
    uint16_t dst_port;
    uint8_t  family;
    uint8_t  dscp;
    uint8_t  ip_proto;
    uint8_t  pad0;
    uint8_t  pad1;
    uint8_t  pad2;
} blood_nl_route_query_t;

_Static_assert(sizeof(blood_nl_route_query_t) == 32, "blood_nl_route_query_t size mismatch");

int32_t blood_nl_route_lookup(
    const blood_nl_route_query_t *query,
    uint8_t *out_rec,
    size_t out_rec_len
);

int32_t blood_nl_list_routes(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
);

int32_t blood_nl_list_links(
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
);

int32_t blood_nl_list_addrs(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
);

int32_t blood_nl_list_neighbors(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
);

int32_t blood_nl_if_index(
    const uint8_t *name_ptr,
    size_t name_len,
    uint32_t *out_index
);

int32_t blood_nl_if_name(
    uint32_t index,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_written
);

#endif /* BLOOD_NETLINK_ABI_H */
