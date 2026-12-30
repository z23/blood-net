/* Temporary C11 ABI for `net.tuntap` (zero `std.Unsafe` in Blood).
 *
 * TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Isolated for removal once Blood's standard library exposes OS TUN/TAP
 * virtual network interfaces natively. */
#ifndef BLOOD_TUNTAP_ABI_H
#define BLOOD_TUNTAP_ABI_H

#include <stddef.h>
#include <stdint.h>

#define BLOOD_TUNTAP_MODE_TUN   0u
#define BLOOD_TUNTAP_MODE_TAP   1u
#define BLOOD_TUNTAP_ERR_CLOSED (-1000001)

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Opens a TUN (`mode == 0`) or TAP (`mode == 1`) device, writes the assigned
 * kernel interface name into `out_name_buf` (setting `*out_name_len`), and
 * returns a positive opaque generational handle or `-errno` on failure. */
int64_t blood_tuntap_open(
    uint8_t mode,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t *out_name_buf,
    size_t out_name_cap,
    uint64_t *out_name_len
);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Waits up to `timeout_ms` (`< 0` indefinite, `0` non-blocking, `> 0` ms) with
 * a cumulative monotonic deadline and reads one packet/frame into `buf_ptr`.
 * Returns bytes read (`> 0`), `0` on timeout / EAGAIN, `BLOOD_TUNTAP_ERR_CLOSED`
 * if closed/invalid, or `-errno` on error. */
int64_t blood_tuntap_read(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Waits up to `timeout_ms` (`< 0` indefinite, `0` non-blocking, `> 0` ms) with
 * a cumulative monotonic deadline and writes one packet/frame from `buf_ptr`.
 * Returns bytes written (`>= 0`), `BLOOD_TUNTAP_ERR_CLOSED` if closed/invalid,
 * or `-errno` on timeout / error. */
int64_t blood_tuntap_write(
    int64_t handle,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Returns the underlying non-negative OS file descriptor for inspection while
 * the handle is open, or `BLOOD_TUNTAP_ERR_CLOSED` if closed/invalid. */
int32_t blood_tuntap_raw_fd(int64_t handle);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Queries the interface MTU via `SIOCGIFMTU`, returning `> 0` or `-errno`. */
int32_t blood_tuntap_mtu(
    const uint8_t *name_ptr,
    size_t name_len
);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Wakes any concurrent pollers, waits for in-flight operations to drain, and
 * closes the TUN/TAP handle, returning `0`, `BLOOD_TUNTAP_ERR_CLOSED`, or `-errno`. */
int32_t blood_tuntap_close(int64_t handle);

#endif /* BLOOD_TUNTAP_ABI_H */
