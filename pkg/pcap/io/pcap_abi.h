/* Temporary C11 ABI for `net.pcap.io` live L2 packet capture & injection (zero `std.Unsafe`).
 *
 * TEMPORARY SHIM (GAP-NET-07): Isolated for removal once Blood's standard library exposes
 * raw Layer-2 packet sockets (`AF_PACKET` on Linux / `/dev/bpf*` on macOS) natively. */
#ifndef BLOOD_PCAP_ABI_H
#define BLOOD_PCAP_ABI_H

#include <stddef.h>
#include <stdint.h>

#define BLOOD_PCAP_OK          0
#define BLOOD_PCAP_ERR_PERM    (-1) /* EPERM / EACCES */
#define BLOOD_PCAP_ERR_NOENT   (-2) /* ENODEV / ENOENT / ENXIO */
#define BLOOD_PCAP_ERR_INVAL   (-3) /* EINVAL / EBADF / ENAMETOOLONG / EMSGSIZE */
#define BLOOD_PCAP_ERR_AGAIN   (-4) /* EAGAIN / EWOULDBLOCK / ETIMEDOUT */
#define BLOOD_PCAP_ERR_NOSYS   (-5) /* ENOSYS / ENOTSUP / EAFNOSUPPORT */
#define BLOOD_PCAP_ERR_NOMEM   (-6) /* ENOMEM / ENOBUFS */
#define BLOOD_PCAP_ERR_NETDOWN (-7) /* ENETDOWN / ENETRESET */
#define BLOOD_PCAP_ERR_CLOSED  (-8) /* closed or invalid generational handle */

#define BLOOD_PCAP_MAX_SNAPLEN 262144u

typedef struct {
    uint64_t ts_sec;
    uint32_t ts_nsec;
    uint32_t orig_len;
    uint32_t cap_len;
    uint32_t pad0;
} blood_pcap_rx_meta_t;

_Static_assert(sizeof(blood_pcap_rx_meta_t) == 24, "blood_pcap_rx_meta_t size mismatch");

/* TEMPORARY SHIM (GAP-NET-07): Opens a live L2 capture handle bound to `iface`. */
int32_t blood_pcap_open(
    const uint8_t *iface_ptr,
    size_t iface_len,
    uint32_t snaplen,
    uint8_t promisc,
    int64_t *out_handle
);

/* TEMPORARY SHIM (GAP-NET-07): Receives one L2 frame with monotonic millisecond timeout. */
int32_t blood_pcap_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
);

/* TEMPORARY SHIM (GAP-NET-07): Injects one raw L2 frame onto the bound interface. */
int32_t blood_pcap_inject(
    int64_t handle,
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint64_t *out_sent
);

/* TEMPORARY SHIM (GAP-NET-07): Returns the PCAP LINKTYPE_* of an open handle. */
int32_t blood_pcap_linktype(int64_t handle, uint32_t *out_linktype);

/* TEMPORARY SHIM (GAP-NET-07): Returns the configured snaplen of an open handle. */
int32_t blood_pcap_snaplen(int64_t handle, uint32_t *out_snaplen);

/* TEMPORARY SHIM (GAP-NET-07): Returns the underlying OS file descriptor for poll integration. */
int32_t blood_pcap_fd(int64_t handle, int32_t *out_fd);

/* TEMPORARY SHIM (GAP-NET-07): Closes the handle and releases all OS/heap resources. */
int32_t blood_pcap_close(int64_t handle);

#endif /* BLOOD_PCAP_ABI_H */
