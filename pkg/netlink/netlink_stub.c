/* Non-Linux stub for `net.netlink`: returns `BLOOD_NL_ERR_UNSUPPORTED` on
 * macOS/Windows while keeping `net.netlink.Mock` and cross-platform workspaces
 * building and passing tests everywhere. */
#include "netlink_abi.h"

int32_t blood_nl_route_lookup(const blood_nl_route_query_t *q, uint8_t *b, size_t l, uint64_t *n) {
    (void)q; (void)b; (void)l;
    if (n) *n = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_routes(uint8_t f, uint8_t *b, size_t l, uint32_t *c, uint64_t *n) {
    (void)f; (void)b; (void)l;
    if (c) *c = 0;
    if (n) *n = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_links(uint8_t *b, size_t l, uint32_t *c, uint64_t *n) {
    (void)b; (void)l;
    if (c) *c = 0;
    if (n) *n = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_addrs(uint8_t f, uint8_t *b, size_t l, uint32_t *c, uint64_t *n) {
    (void)f; (void)b; (void)l;
    if (c) *c = 0;
    if (n) *n = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_neighbors(uint8_t f, uint8_t *b, size_t l, uint32_t *c, uint64_t *n) {
    (void)f; (void)b; (void)l;
    if (c) *c = 0;
    if (n) *n = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_rules(uint8_t f, uint8_t *b, size_t l, uint32_t *c, uint64_t *n) {
    (void)f; (void)b; (void)l;
    if (c) *c = 0;
    if (n) *n = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_nexthops(uint8_t f, uint8_t *b, size_t l, uint32_t *c, uint64_t *n) {
    (void)f; (void)b; (void)l;
    if (c) *c = 0;
    if (n) *n = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_route_modify(int32_t d, int32_t r, const uint8_t *b, size_t l) {
    (void)d; (void)r; (void)b; (void)l;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_addr_modify(int32_t d, int32_t r, uint32_t idx, uint8_t fam, uint8_t plen, const uint8_t *ip, size_t il) {
    (void)d; (void)r; (void)idx; (void)fam; (void)plen; (void)ip; (void)il;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_link_set_up(uint32_t idx, int32_t up) {
    (void)idx; (void)up;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_link_set_mtu(uint32_t idx, uint32_t mtu) {
    (void)idx; (void)mtu;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_neigh_modify(int32_t d, int32_t r, int32_t p, uint32_t idx, uint8_t fam, const uint8_t *ip, size_t il, const uint8_t *m, size_t ml) {
    (void)d; (void)r; (void)p; (void)idx; (void)fam; (void)ip; (void)il; (void)m; (void)ml;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_rule_modify(int32_t d, const uint8_t *b, size_t l) {
    (void)d; (void)b; (void)l;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_monitor_open(uint32_t g, int64_t *h, int32_t *fd) {
    (void)g;
    if (h) *h = 0;
    if (fd) *fd = -1;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_monitor_wait(int64_t h, int32_t t, int32_t *r) {
    (void)h; (void)t;
    if (r) *r = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_monitor_recv(int64_t h, uint8_t *b, size_t l, uint16_t *k, uint64_t *w) {
    (void)h; (void)b; (void)l;
    if (k) *k = BLOOD_NL_EV_NONE;
    if (w) *w = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_monitor_close(int64_t h) {
    (void)h;
    return BLOOD_NL_OK;
}

int32_t blood_nl_if_index(const uint8_t *name_ptr, size_t name_len, uint32_t *out_index) {
    (void)name_ptr; (void)name_len;
    if (out_index) *out_index = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_if_name(uint32_t index, uint8_t *out_buf, size_t out_buf_len, uint64_t *out_written) {
    (void)index; (void)out_buf; (void)out_buf_len;
    if (out_written) *out_written = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}
