/* Windows temporary C11 FFI stub for `net.tuntap`.
 *
 * TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Windows lacks a built-in kernel TUN/TAP driver; native Windows TUN requires
 * dynamically loading Wintun (`wintun.dll`) or TAP-Windows, which is deferred
 * until Blood's standard library provides cross-platform TUN support natively.
 * All entry points return `-ENOSYS` (mapped to `Error.Unsupported` in Blood). */
#include "tuntap_abi.h"

#include <errno.h>

#ifndef ENOSYS
#define ENOSYS 40
#endif

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): Windows Wintun gap stub. */
int64_t blood_tuntap_open(
    uint8_t mode,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t *out_name_buf,
    size_t out_name_cap,
    uint64_t *out_name_len
) {
    (void)mode;
    (void)name_ptr;
    (void)name_len;
    (void)out_name_buf;
    (void)out_name_cap;
    (void)out_name_len;
    return -(int64_t)ENOSYS;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): Windows Wintun gap stub. */
int64_t blood_tuntap_read(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
) {
    (void)handle;
    (void)buf_ptr;
    (void)buf_cap;
    (void)timeout_ms;
    return -(int64_t)ENOSYS;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): Windows Wintun gap stub. */
int64_t blood_tuntap_write(
    int64_t handle,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
) {
    (void)handle;
    (void)buf_ptr;
    (void)buf_len;
    (void)timeout_ms;
    return -(int64_t)ENOSYS;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): Windows Wintun gap stub. */
int32_t blood_tuntap_raw_fd(int64_t handle) {
    (void)handle;
    return -ENOSYS;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): Windows Wintun gap stub. */
int32_t blood_tuntap_mtu(const uint8_t *name_ptr, size_t name_len) {
    (void)name_ptr;
    (void)name_len;
    return -ENOSYS;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): Windows Wintun gap stub. */
int32_t blood_tuntap_close(int64_t handle) {
    (void)handle;
    return -ENOSYS;
}
