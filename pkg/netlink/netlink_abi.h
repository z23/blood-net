/* Shared C11 ABI between Blood `pkg/netlink/ffi.blood` and the OS shims
 * (`netlink_linux.c` on Linux; `netlink_stub.c` on macOS/Windows).
 *
 * Variable-length records (routes with ECMP/MPLS/SRv6 encap, links with linkinfo,
 * nexthop groups, multicast events) use length-prefixed little-endian serialization
 * so Blood never needs `std.Unsafe` pointer arithmetic and handles arbitrarily large
 * routing tables via clean size-negotiation retry. */
#ifndef BLOOD_NETLINK_ABI_H
#define BLOOD_NETLINK_ABI_H

#include <stddef.h>
#include <stdint.h>

_Static_assert(sizeof(void *) <= sizeof(int64_t), "pointer must fit in int64_t handle");

#define BLOOD_NL_OK              0
#define BLOOD_NL_ERR_TOO_SMALL  (-1)
#define BLOOD_NL_ERR_UNSUPPORTED (-2)
#define BLOOD_NL_ERR_PERM       (-3)
#define BLOOD_NL_ERR_NOT_FOUND  (-4)
#define BLOOD_NL_ERR_INVAL      (-5)
#define BLOOD_NL_ERR_PROTO      (-6)
#define BLOOD_NL_ERR_DUMP_INTR  (-7)
#define BLOOD_NL_ERR_EXISTS     (-8)
#define BLOOD_NL_ERR_AGAIN      (-9)

#define BLOOD_NL_FAM_UNSPEC 0u
#define BLOOD_NL_FAM_V4     4u
#define BLOOD_NL_FAM_V6     6u

#define BLOOD_NL_ADDR_REC_LEN  28u
#define BLOOD_NL_NEIGH_REC_LEN 32u
#define BLOOD_NL_RULE_REC_LEN  100u

#define BLOOD_NL_ENCAP_NONE 0u
#define BLOOD_NL_ENCAP_MPLS 1u
#define BLOOD_NL_ENCAP_SEG6 5u

#define BLOOD_NL_EV_NONE       0u
#define BLOOD_NL_EV_NEW_ROUTE  1u
#define BLOOD_NL_EV_DEL_ROUTE  2u
#define BLOOD_NL_EV_NEW_LINK   3u
#define BLOOD_NL_EV_DEL_LINK   4u
#define BLOOD_NL_EV_NEW_ADDR   5u
#define BLOOD_NL_EV_DEL_ADDR   6u
#define BLOOD_NL_EV_NEW_NEIGH  7u
#define BLOOD_NL_EV_DEL_NEIGH  8u
#define BLOOD_NL_EV_NEW_RULE   9u
#define BLOOD_NL_EV_DEL_RULE   10u

typedef struct {
    uint8_t  dst_ip[16];
    uint8_t  src_ip[16];
    uint32_t oif_index;
    uint32_t iif_index;
    uint32_t mark;
    uint16_t dst_port;
    uint16_t src_port;
    uint8_t  family;
    uint8_t  has_src;
    uint8_t  dscp;
    uint8_t  ip_proto;
    uint8_t  fib_match;
    uint8_t  pad0;
    uint8_t  pad1;
    uint8_t  pad2;
} blood_nl_route_query_t;

_Static_assert(sizeof(blood_nl_route_query_t) == 56, "blood_nl_route_query_t size mismatch");

int32_t blood_nl_route_lookup(
    const blood_nl_route_query_t *query,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_needed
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

int32_t blood_nl_list_rules(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
);

int32_t blood_nl_list_nexthops(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
);

int32_t blood_nl_route_modify(
    int32_t is_delete,
    int32_t replace,
    const uint8_t *spec_buf,
    size_t spec_len
);

int32_t blood_nl_addr_modify(
    int32_t is_delete,
    int32_t replace,
    uint32_t if_index,
    uint8_t family,
    uint8_t prefix_len,
    const uint8_t *ip_ptr,
    size_t ip_len
);

int32_t blood_nl_link_set_up(uint32_t if_index, int32_t up);
int32_t blood_nl_link_set_mtu(uint32_t if_index, uint32_t mtu);

int32_t blood_nl_neigh_modify(
    int32_t is_delete,
    int32_t replace,
    int32_t permanent,
    uint32_t if_index,
    uint8_t family,
    const uint8_t *ip_ptr,
    size_t ip_len,
    const uint8_t *mac_ptr,
    size_t mac_len
);

int32_t blood_nl_rule_modify(
    int32_t is_delete,
    const uint8_t *rule_rec,
    size_t rule_rec_len
);

int32_t blood_nl_monitor_open(uint32_t groups, int64_t *out_handle, int32_t *out_fd);
int32_t blood_nl_monitor_wait(int64_t handle, int32_t timeout_ms, int32_t *out_ready);
int32_t blood_nl_monitor_recv(
    int64_t handle,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint16_t *out_event_kind,
    uint64_t *out_written
);
int32_t blood_nl_monitor_close(int64_t handle);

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
