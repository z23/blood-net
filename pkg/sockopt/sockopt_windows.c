/* Windows temporary C11 shim for `net.sockopt`.
 * Receives 64-bit Winsock `SOCKET` handles via `std.os.with_win32_socket`, implements portable
 * Winsock2 socket options, and returns `BLOOD_SO_ERR_UNSUPPORTED` for POSIX/Linux-only options.
 * Every function maps 1:1 to `docs/UPSTREAM_BLOOD_GAPS.md` / `anomalyco/blood` issues. */
#include "sockopt_abi.h"

#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>

static SOCKET win_sock_from_u64(uint64_t sock) {
    return (SOCKET)(uintptr_t)sock;
}

static int32_t map_wsa_err(int err) {
    switch (err) {
        case 0:                return BLOOD_SO_OK;
        case WSAEOPNOTSUPP:
        case WSAENOPROTOOPT:
        case WSAEAFNOSUPPORT:  return BLOOD_SO_ERR_UNSUPPORTED;
        case WSAEACCES:        return BLOOD_SO_ERR_PERM;
        case WSAEINVAL:
        case WSAENOTSOCK:      return BLOOD_SO_ERR_INVAL;
        case WSAEWOULDBLOCK:
        case WSAETIMEDOUT:     return BLOOD_SO_ERR_AGAIN;
        default:               return err > 0 ? err : BLOOD_SO_ERR_INVAL;
    }
}

static int32_t decode_sockaddr(const struct sockaddr_storage *ss, blood_so_addr_t *out) {
    memset(out, 0, sizeof(*out));
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        out->family = BLOOD_SO_FAM_V4;
        memcpy(out->ip, &s4->sin_addr, 4);
        out->port = ntohs(s4->sin_port);
        return BLOOD_SO_OK;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        out->family = BLOOD_SO_FAM_V6;
        memcpy(out->ip, &s6->sin6_addr, 16);
        out->port = ntohs(s6->sin6_port);
        out->scope_id = s6->sin6_scope_id;
        return BLOOD_SO_OK;
    }
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [GAP-NET-01]: IP_TTL / IPV6_UNICAST_HOPS */
int32_t blood_sockopt_set_ttl(uint64_t sock, uint8_t family, uint8_t ttl) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET || ttl == 0u) return BLOOD_SO_ERR_INVAL;
    DWORD val = (DWORD)ttl;
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        rc = setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&val, (int)sizeof(val));
    } else if (family == BLOOD_SO_FAM_V6) {
        rc = setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char *)&val, (int)sizeof(val));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [GAP-NET-01]: GTSM min TTL (unsupported on Windows) */
int32_t blood_sockopt_set_min_ttl(uint64_t sock, uint8_t family, uint8_t min_ttl) {
    (void)sock; (void)family; (void)min_ttl;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [GAP-NET-01]: Inbound TTL ancillary data (unsupported on Windows) */
int32_t blood_sockopt_set_recv_ttl(uint64_t sock, uint8_t family, uint8_t on) {
    (void)sock; (void)family; (void)on;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [GAP-NET-01]: DSCP marking (unsupported on Windows without qWAVE) */
int32_t blood_sockopt_set_dscp(uint64_t sock, uint8_t family, uint8_t dscp) {
    (void)sock; (void)family; (void)dscp;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [GAP-NET-02, anomalyco/blood#1589]: Interface binding */
int32_t blood_sockopt_set_bind_device(
    uint64_t sock, uint8_t family, const uint8_t *iface_ptr, size_t iface_len
) {
    (void)sock; (void)family; (void)iface_ptr; (void)iface_len;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [GAP-NET-03]: SO_REUSEADDR */
int32_t blood_sockopt_set_reuse_addr(uint64_t sock, uint8_t on) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET) return BLOOD_SO_ERR_INVAL;
    BOOL val = on ? TRUE : FALSE;
    int rc = setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&val, (int)sizeof(val));
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [GAP-NET-03]: SO_REUSEPORT (unsupported on Windows) */
int32_t blood_sockopt_set_reuse_port(uint64_t sock, uint8_t on) {
    (void)sock; (void)on;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [anomalyco/blood#9795]: SO_RCVTIMEO */
int32_t blood_sockopt_set_recv_timeout_ms(uint64_t sock, uint64_t timeout_ms) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET) return BLOOD_SO_ERR_INVAL;
    DWORD val = timeout_ms > 0xffffffffu ? 0xffffffffu : (DWORD)timeout_ms;
    int rc = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&val, (int)sizeof(val));
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [anomalyco/blood#9795]: SO_SNDTIMEO */
int32_t blood_sockopt_set_send_timeout_ms(uint64_t sock, uint64_t timeout_ms) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET) return BLOOD_SO_ERR_INVAL;
    DWORD val = timeout_ms > 0xffffffffu ? 0xffffffffu : (DWORD)timeout_ms;
    int rc = setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&val, (int)sizeof(val));
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [GAP-NET-08]: Kernel RX timestamps (unsupported on Windows) */
int32_t blood_sockopt_set_timestampns(uint64_t sock, uint8_t on) {
    (void)sock; (void)on;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [GAP-NET-01, GAP-NET-08]: recvmsg metadata (unsupported on Windows) */
int32_t blood_sockopt_recv_from_meta(
    uint64_t sock, uint8_t *buf_ptr, size_t buf_len, int32_t timeout_ms, blood_so_rx_meta_t *out_meta
) {
    (void)sock; (void)buf_ptr; (void)buf_len; (void)timeout_ms; (void)out_meta;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [GAP-NET-09, anomalyco/blood#3836]: getpeername */
int32_t blood_sockopt_peer_addr(uint64_t sock, blood_so_addr_t *out_addr) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET || out_addr == NULL) return BLOOD_SO_ERR_INVAL;
    struct sockaddr_storage ss;
    int slen = (int)sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getpeername(s, (struct sockaddr *)&ss, &slen) != 0) {
        return map_wsa_err(WSAGetLastError());
    }
    return decode_sockaddr(&ss, out_addr);
}

/* TEMPORARY SHIM [anomalyco/blood#9062]: getsockname */
int32_t blood_sockopt_local_addr(uint64_t sock, blood_so_addr_t *out_addr) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET || out_addr == NULL) return BLOOD_SO_ERR_INVAL;
    struct sockaddr_storage ss;
    int slen = (int)sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getsockname(s, (struct sockaddr *)&ss, &slen) != 0) {
        return map_wsa_err(WSAGetLastError());
    }
    return decode_sockaddr(&ss, out_addr);
}

/* TEMPORARY SHIM [GAP-NET-04]: TCP_MD5SIG (Linux-only) */
int32_t blood_sockopt_set_tcp_md5sig(
    uint64_t sock, const blood_so_addr_t *peer, uint8_t prefix_len, const uint8_t *key_ptr, size_t key_len
) {
    (void)sock; (void)peer; (void)prefix_len; (void)key_ptr; (void)key_len;
    return BLOOD_SO_ERR_UNSUPPORTED;
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: IPv4 multicast membership */
int32_t blood_sockopt_multicast_v4_membership(
    uint64_t sock, const uint8_t *group_ptr, size_t group_len,
    const uint8_t *iface_ptr, size_t iface_len, uint8_t join
) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET || group_ptr == NULL || group_len != 4u || iface_ptr == NULL || iface_len != 4u) {
        return BLOOD_SO_ERR_INVAL;
    }
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    memcpy(&mreq.imr_multiaddr, group_ptr, 4u);
    memcpy(&mreq.imr_interface, iface_ptr, 4u);
    int opt = join ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP;
    int rc = setsockopt(s, IPPROTO_IP, opt, (const char *)&mreq, (int)sizeof(mreq));
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: IPv6 multicast membership */
int32_t blood_sockopt_multicast_v6_membership(
    uint64_t sock, const uint8_t *group_ptr, size_t group_len, uint32_t if_index, uint8_t join
) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET || group_ptr == NULL || group_len != 16u) return BLOOD_SO_ERR_INVAL;
    struct ipv6_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    memcpy(&mreq.ipv6mr_multiaddr, group_ptr, 16u);
    mreq.ipv6mr_interface = if_index;
    int opt = join ? IPV6_ADD_MEMBERSHIP : IPV6_DROP_MEMBERSHIP;
    int rc = setsockopt(s, IPPROTO_IPV6, opt, (const char *)&mreq, (int)sizeof(mreq));
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: Multicast TTL / Hop-Limit */
int32_t blood_sockopt_set_multicast_ttl(uint64_t sock, uint8_t family, uint8_t ttl) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET) return BLOOD_SO_ERR_INVAL;
    DWORD val = (DWORD)ttl;
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        rc = setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&val, (int)sizeof(val));
    } else if (family == BLOOD_SO_FAM_V6) {
        rc = setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, (const char *)&val, (int)sizeof(val));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: Multicast loopback */
int32_t blood_sockopt_set_multicast_loop(uint64_t sock, uint8_t family, uint8_t on) {
    SOCKET s = win_sock_from_u64(sock);
    if (s == INVALID_SOCKET) return BLOOD_SO_ERR_INVAL;
    DWORD val = on ? 1u : 0u;
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        rc = setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, (const char *)&val, (int)sizeof(val));
    } else if (family == BLOOD_SO_FAM_V6) {
        rc = setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, (const char *)&val, (int)sizeof(val));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_wsa_err(WSAGetLastError());
}

/* TEMPORARY SHIM [GAP-NET-05]: AF_UNIX SOCK_DGRAM (unsupported on Windows) */
int32_t blood_sockopt_unix_dgram_open(int32_t *out_fd) { (void)out_fd; return BLOOD_SO_ERR_UNSUPPORTED; }
int32_t blood_sockopt_unix_dgram_bind(int32_t fd, const uint8_t *p, size_t l) { (void)fd; (void)p; (void)l; return BLOOD_SO_ERR_UNSUPPORTED; }
int32_t blood_sockopt_unix_dgram_send_to(int32_t fd, const uint8_t *p, size_t l, const uint8_t *d, size_t dl, uint64_t *o) { (void)fd; (void)p; (void)l; (void)d; (void)dl; (void)o; return BLOOD_SO_ERR_UNSUPPORTED; }
int32_t blood_sockopt_unix_dgram_recv(int32_t fd, uint8_t *b, size_t l, int32_t t, uint64_t *o) { (void)fd; (void)b; (void)l; (void)t; (void)o; return BLOOD_SO_ERR_UNSUPPORTED; }
int32_t blood_sockopt_unix_dgram_close(int32_t fd) { (void)fd; return BLOOD_SO_OK; }
