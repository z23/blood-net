/* Non-Linux stub for `net.netlink`: returns `BLOOD_NL_ERR_UNSUPPORTED` on
 * macOS/Windows while keeping `net.netlink.Mock` and cross-platform workspaces
 * building and passing tests everywhere. */
#include "netlink_abi.h"

int32_t blood_nl_route_lookup(
    const blood_nl_route_query_t *query,
    uint8_t *out_rec,
    size_t out_rec_len
) {
    (void)query;
    (void)out_rec;
    (void)out_rec_len;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_routes(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    (void)family;
    (void)out_buf;
    (void)out_buf_len;
    if (out_count) *out_count = 0;
    if (out_needed) *out_needed = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_links(
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    (void)out_buf;
    (void)out_buf_len;
    if (out_count) *out_count = 0;
    if (out_needed) *out_needed = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_addrs(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    (void)family;
    (void)out_buf;
    (void)out_buf_len;
    if (out_count) *out_count = 0;
    if (out_needed) *out_needed = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_list_neighbors(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    (void)family;
    (void)out_buf;
    (void)out_buf_len;
    if (out_count) *out_count = 0;
    if (out_needed) *out_needed = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_if_index(
    const uint8_t *name_ptr,
    size_t name_len,
    uint32_t *out_index
) {
    (void)name_ptr;
    (void)name_len;
    if (out_index) *out_index = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}

int32_t blood_nl_if_name(
    uint32_t index,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_written
) {
    (void)index;
    (void)out_buf;
    (void)out_buf_len;
    if (out_written) *out_written = 0;
    return BLOOD_NL_ERR_UNSUPPORTED;
}
