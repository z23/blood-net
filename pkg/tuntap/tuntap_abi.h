/* Temporary C11 ABI for `net.tuntap` (zero `std.Unsafe` in Blood).
 *
 * TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Isolated for removal once Blood's standard library exposes OS TUN/TAP
 * virtual network interfaces natively. */
#ifndef BLOOD_TUNTAP_ABI_H
#define BLOOD_TUNTAP_ABI_H

#include <stddef.h>
#include <stdint.h>

#define BLOOD_TUNTAP_MODE_TUN 0u
#define BLOOD_TUNTAP_MODE_TAP 1u

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Opens a TUN (`mode == 0`) or TAP (`mode == 1`) device, writes the assigned
 * kernel interface name into `out_name_buf` (setting `*out_name_len`), and
 * returns a non-negative file descriptor or `-errno` on failure. */
int32_t blood_tuntap_open(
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
 * Returns bytes read (`> 0`), `0` on timeout / EAGAIN, or `-errno` on error. */
int64_t blood_tuntap_read(
    int32_t fd,
    uint8_t mode,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Waits up to `timeout_ms` (`< 0` indefinite, `0` non-blocking, `> 0` ms) with
 * a cumulative monotonic deadline and writes one packet/frame from `buf_ptr`.
 * Returns bytes written (`>= 0`) or `-errno` on timeout / error. */
int64_t blood_tuntap_write(
    int32_t fd,
    uint8_t mode,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Queries the interface MTU via `SIOCGIFMTU`, returning `> 0` or `-errno`. */
int32_t blood_tuntap_mtu(
    const uint8_t *name_ptr,
    size_t name_len
);

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Closes a TUN/TAP file descriptor, returning `0` or `-errno`. */
int32_t blood_tuntap_close(int32_t fd);

#endif /* BLOOD_TUNTAP_ABI_H */
