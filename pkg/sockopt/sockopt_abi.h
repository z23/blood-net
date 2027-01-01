/* Temporary C11 ABI for `net.sockopt` (zero `std.Unsafe` in Blood).
 * Socket handles are widened to `uint64_t` so both POSIX `int` fds and 64-bit Windows
 * Winsock `SOCKET` handles (obtained via `std.os.with_win32_socket`) cross losslessly.
 * Every entry point maps 1:1 to `docs/UPSTREAM_BLOOD_GAPS.md` / `anomalyco/blood` issues
 * and is marked for removal once Blood's stdlib exposes it natively. */
#ifndef BLOOD_SOCKOPT_ABI_H
#define BLOOD_SOCKOPT_ABI_H

#include <stddef.h>
#include <stdint.h>

#define BLOOD_SO_OK              0
#define BLOOD_SO_ERR_UNSUPPORTED (-1)
#define BLOOD_SO_ERR_PERM        (-2)
#define BLOOD_SO_ERR_INVAL       (-3)
#define BLOOD_SO_ERR_AGAIN       (-4)
#define BLOOD_SO_ERR_NOENT       (-6)

#define BLOOD_SO_FAM_NONE 0u
#define BLOOD_SO_FAM_V4   4u
#define BLOOD_SO_FAM_V6   6u

typedef struct {
    uint8_t  ip[16];
    uint32_t scope_id;
    uint16_t port;
    uint8_t  family;
    uint8_t  pad0;
} blood_so_addr_t;

_Static_assert(sizeof(blood_so_addr_t) == 24, "blood_so_addr_t size mismatch");

typedef struct {
    blood_so_addr_t peer;
    int64_t         rx_wall_ns;
    uint64_t        bytes_read;
    uint8_t         ttl;
    uint8_t         has_ttl;
    uint8_t         has_timestamp;
    uint8_t         truncated;
    uint32_t        pad0;
} blood_so_rx_meta_t;

_Static_assert(sizeof(blood_so_rx_meta_t) == 48, "blood_so_rx_meta_t size mismatch");

/* GAP-NET-01: Unicast TTL/Hop-Limit, GTSM min TTL, inbound TTL, DSCP. */
int32_t blood_sockopt_set_ttl(uint64_t sock, uint8_t family, uint8_t ttl);
int32_t blood_sockopt_set_min_ttl(uint64_t sock, uint8_t family, uint8_t min_ttl);
int32_t blood_sockopt_set_recv_ttl(uint64_t sock, uint8_t family, uint8_t on);
int32_t blood_sockopt_set_dscp(uint64_t sock, uint8_t family, uint8_t dscp);

/* GAP-NET-02 / #1589: Interface binding (`SO_BINDTODEVICE` / `IP_BOUND_IF`). */
int32_t blood_sockopt_set_bind_device(
    uint64_t sock, uint8_t family, const uint8_t *iface_ptr, size_t iface_len
);

/* GAP-NET-03: UDP/TCP `SO_REUSEADDR` and `SO_REUSEPORT`. */
int32_t blood_sockopt_set_reuse_addr(uint64_t sock, uint8_t on);
int32_t blood_sockopt_set_reuse_port(uint64_t sock, uint8_t on);

/* #9795: Socket read/write timeouts (`SO_RCVTIMEO` / `SO_SNDTIMEO`). */
int32_t blood_sockopt_set_recv_timeout_ms(uint64_t sock, uint64_t timeout_ms);
int32_t blood_sockopt_set_send_timeout_ms(uint64_t sock, uint64_t timeout_ms);

/* GAP-NET-08 & GAP-NET-01: Kernel RX timestamps + `recvmsg` TTL/timestamp metadata. */
int32_t blood_sockopt_set_timestampns(uint64_t sock, uint8_t on);
int32_t blood_sockopt_recv_from_meta(
    uint64_t sock,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_so_rx_meta_t *out_meta
);

/* GAP-NET-09 (#3836) & #9062: Socket peer and local address queries. */
int32_t blood_sockopt_peer_addr(uint64_t sock, blood_so_addr_t *out_addr);
int32_t blood_sockopt_local_addr(uint64_t sock, blood_so_addr_t *out_addr);

/* GAP-NET-04: Linux `TCP_MD5SIG` / `TCP_MD5SIG_EXT` (RFC 2385). */
int32_t blood_sockopt_set_tcp_md5sig(
    uint64_t sock,
    const blood_so_addr_t *peer,
    uint8_t prefix_len,
    const uint8_t *key_ptr,
    size_t key_len
);

/* #12183: IPv4/IPv6 multicast membership and IPv4/IPv6 multicast TTL/loop options. */
int32_t blood_sockopt_multicast_v4_membership(
    uint64_t sock, const uint8_t *group_ptr, size_t group_len,
    const uint8_t *iface_ptr, size_t iface_len, uint8_t join
);
int32_t blood_sockopt_multicast_v6_membership(
    uint64_t sock, const uint8_t *group_ptr, size_t group_len, uint32_t if_index, uint8_t join
);
int32_t blood_sockopt_set_multicast_ttl(uint64_t sock, uint8_t family, uint8_t ttl);
int32_t blood_sockopt_set_multicast_loop(uint64_t sock, uint8_t family, uint8_t on);

/* GAP-NET-05: `AF_UNIX` `SOCK_DGRAM` sockets (e.g., `/dev/log`). */
int32_t blood_sockopt_unix_dgram_open(int32_t *out_fd);
int32_t blood_sockopt_unix_dgram_bind(
    int32_t fd, const uint8_t *path_ptr, size_t path_len
);
int32_t blood_sockopt_unix_dgram_send_to(
    int32_t fd,
    const uint8_t *path_ptr,
    size_t path_len,
    const uint8_t *data_ptr,
    size_t data_len,
    uint64_t *out_sent
);
int32_t blood_sockopt_unix_dgram_recv(
    int32_t fd,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    uint64_t *out_read
);
int32_t blood_sockopt_unix_dgram_close(int32_t fd);

#endif /* BLOOD_SOCKOPT_ABI_H */
