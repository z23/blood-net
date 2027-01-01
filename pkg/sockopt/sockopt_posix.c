/* POSIX (Linux + macOS) temporary C11 shim for `net.sockopt`.
 * Every function maps 1:1 to `docs/UPSTREAM_BLOOD_GAPS.md` / `anomalyco/blood` issues
 * and is marked for removal once Blood's `std.sys.Net` / `std.sys.Unix` adds them natively. */
#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#ifndef __APPLE_USE_RFC_3542
#define __APPLE_USE_RFC_3542 1
#endif
#elif defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "sockopt_abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/tcp.h>
#endif

static int posix_fd_from_u64(uint64_t sock) {
    if (sock > (uint64_t)INT_MAX) return -1;
    return (int)sock;
}

static int64_t mono_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int32_t map_errno(int err) {
    switch (err) {
        case 0:             return BLOOD_SO_OK;
        case ENOTSUP:
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
        case EOPNOTSUPP:
#endif
        case ENOPROTOOPT:
        case EAFNOSUPPORT:  return BLOOD_SO_ERR_UNSUPPORTED;
        case EACCES:
        case EPERM:         return BLOOD_SO_ERR_PERM;
        case EINVAL:
        case EBADF:
        case ENOTSOCK:
        case EDOM:
        case ENAMETOOLONG:  return BLOOD_SO_ERR_INVAL;
        case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
        case EWOULDBLOCK:
#endif
        case ETIMEDOUT:     return BLOOD_SO_ERR_AGAIN;
        case ENOENT:
        case ENODEV:        return BLOOD_SO_ERR_NOENT;
        default:            return err > 0 ? err : BLOOD_SO_ERR_INVAL;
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

/* Waits until `fd` is readable using a cumulative monotonic deadline (`deadline_ms`).
 * Returns `BLOOD_SO_OK` if ready, `BLOOD_SO_ERR_AGAIN` on timeout, or mapped errno. */
static int32_t wait_readable_until(int fd, int32_t timeout_ms, int64_t deadline_ms) {
    for (;;) {
        int wait_ms;
        if (timeout_ms < 0) {
            wait_ms = -1;
        } else if (timeout_ms == 0) {
            wait_ms = 0;
        } else {
            int64_t rem = deadline_ms - mono_ms_now();
            if (rem <= 0) return BLOOD_SO_ERR_AGAIN;
            wait_ms = rem > (int64_t)INT_MAX ? INT_MAX : (int)rem;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc > 0) return BLOOD_SO_OK;
        if (prc == 0) return BLOOD_SO_ERR_AGAIN;
        if (errno == EINTR) {
            if (timeout_ms == 0) return BLOOD_SO_ERR_AGAIN;
            continue;
        }
        return map_errno(errno);
    }
}

/* TEMPORARY SHIM [GAP-NET-01]: IP_TTL / IPV6_UNICAST_HOPS */
int32_t blood_sockopt_set_ttl(uint64_t sock, uint8_t family, uint8_t ttl) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || ttl == 0u) return BLOOD_SO_ERR_INVAL;
    int val = (int)ttl;
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        rc = setsockopt(fd, IPPROTO_IP, IP_TTL, &val, sizeof(val));
    } else if (family == BLOOD_SO_FAM_V6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &val, sizeof(val));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [GAP-NET-01]: IP_MINTTL / IPV6_MINHOPCOUNT (RFC 5082 / 5881 GTSM) */
int32_t blood_sockopt_set_min_ttl(uint64_t sock, uint8_t family, uint8_t min_ttl) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    int val = (int)min_ttl;
    if (family == BLOOD_SO_FAM_V4) {
#ifdef IP_MINTTL
        int rc = setsockopt(fd, IPPROTO_IP, IP_MINTTL, &val, sizeof(val));
        return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
#else
        (void)val;
        return BLOOD_SO_ERR_UNSUPPORTED;
#endif
    }
    if (family == BLOOD_SO_FAM_V6) {
#ifdef IPV6_MINHOPCOUNT
        int rc = setsockopt(fd, IPPROTO_IPV6, IPV6_MINHOPCOUNT, &val, sizeof(val));
        return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
#else
        (void)val;
        return BLOOD_SO_ERR_UNSUPPORTED;
#endif
    }
    return BLOOD_SO_ERR_INVAL;
}

/* TEMPORARY SHIM [GAP-NET-01]: IP_RECVTTL / IPV6_RECVHOPLIMIT */
int32_t blood_sockopt_set_recv_ttl(uint64_t sock, uint8_t family, uint8_t on) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    int val = on ? 1 : 0;
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        rc = setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &val, sizeof(val));
    } else if (family == BLOOD_SO_FAM_V6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &val, sizeof(val));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [GAP-NET-01]: IP_TOS / IPV6_TCLASS (DSCP << 2) */
int32_t blood_sockopt_set_dscp(uint64_t sock, uint8_t family, uint8_t dscp) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || dscp > 63u) return BLOOD_SO_ERR_INVAL;
    int val = (int)(dscp << 2u);
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        rc = setsockopt(fd, IPPROTO_IP, IP_TOS, &val, sizeof(val));
    } else if (family == BLOOD_SO_FAM_V6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &val, sizeof(val));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [GAP-NET-02, anomalyco/blood#1589]: SO_BINDTODEVICE / IP_BOUND_IF */
int32_t blood_sockopt_set_bind_device(
    uint64_t sock, uint8_t family, const uint8_t *iface_ptr, size_t iface_len
) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || iface_len >= IF_NAMESIZE) return BLOOD_SO_ERR_INVAL;
    char ifname[IF_NAMESIZE];
    memset(ifname, 0, sizeof(ifname));
    if (iface_len > 0) {
        if (iface_ptr == NULL) return BLOOD_SO_ERR_INVAL;
        for (size_t i = 0; i < iface_len; i++) {
            if (iface_ptr[i] == 0) return BLOOD_SO_ERR_INVAL;
        }
        memcpy(ifname, iface_ptr, iface_len);
    }
#if defined(__linux__)
    (void)family;
    int rc = setsockopt(
        fd,
        SOL_SOCKET,
        SO_BINDTODEVICE,
        ifname,
        iface_len == 0 ? 0u : (socklen_t)(iface_len + 1u)
    );
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
#elif defined(__APPLE__)
    unsigned int idx = 0;
    if (iface_len > 0) {
        idx = if_nametoindex(ifname);
        if (idx == 0) return BLOOD_SO_ERR_NOENT;
    }
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        rc = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
    } else if (family == BLOOD_SO_FAM_V6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
#else
    (void)family;
    return BLOOD_SO_ERR_UNSUPPORTED;
#endif
}

/* TEMPORARY SHIM [GAP-NET-03]: SO_REUSEADDR */
int32_t blood_sockopt_set_reuse_addr(uint64_t sock, uint8_t on) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    int val = on ? 1 : 0;
    int rc = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [GAP-NET-03]: SO_REUSEPORT */
int32_t blood_sockopt_set_reuse_port(uint64_t sock, uint8_t on) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
#ifdef SO_REUSEPORT
    int val = on ? 1 : 0;
    int rc = setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &val, sizeof(val));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
#else
    (void)on;
    return BLOOD_SO_ERR_UNSUPPORTED;
#endif
}

/* TEMPORARY SHIM [anomalyco/blood#9795]: SO_RCVTIMEO */
int32_t blood_sockopt_set_recv_timeout_ms(uint64_t sock, uint64_t timeout_ms) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    int rc = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [anomalyco/blood#9795]: SO_SNDTIMEO */
int32_t blood_sockopt_set_send_timeout_ms(uint64_t sock, uint64_t timeout_ms) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    int rc = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [GAP-NET-08]: SO_TIMESTAMPNS (Linux) / SO_TIMESTAMP (macOS) */
int32_t blood_sockopt_set_timestampns(uint64_t sock, uint8_t on) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    int val = on ? 1 : 0;
#ifdef SO_TIMESTAMPNS
    int rc = setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &val, sizeof(val));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
#elif defined(SO_TIMESTAMP)
    int rc = setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &val, sizeof(val));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
#else
    (void)val;
    return BLOOD_SO_ERR_UNSUPPORTED;
#endif
}

/* TEMPORARY SHIM [GAP-NET-01, GAP-NET-08]: recvmsg with cumulative deadline, MSG_DONTWAIT,
 * inbound TTL/hop-limit, and kernel RX timestamp. */
int32_t blood_sockopt_recv_from_meta(
    uint64_t sock,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_so_rx_meta_t *out_meta
) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || out_meta == NULL || (buf_len > 0u && buf_ptr == NULL)) {
        return BLOOD_SO_ERR_INVAL;
    }
    memset(out_meta, 0, sizeof(*out_meta));

    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;
    int recv_flags = timeout_ms >= 0 ? MSG_DONTWAIT : 0;

    for (;;) {
        if (timeout_ms >= 0) {
            int32_t wrc = wait_readable_until(fd, timeout_ms, deadline_ms);
            if (wrc != BLOOD_SO_OK) return wrc;
        }

        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        struct iovec iov;
        iov.iov_base = buf_ptr;
        iov.iov_len = buf_len;

        union {
            struct cmsghdr align;
            uint8_t        raw[256];
        } cbuf;
        memset(&cbuf, 0, sizeof(cbuf));

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &ss;
        msg.msg_namelen = sizeof(ss);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.raw;
        msg.msg_controllen = sizeof(cbuf.raw);

        ssize_t n = recvmsg(fd, &msg, recv_flags);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return BLOOD_SO_ERR_AGAIN;
                continue;
            }
            if ((err == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                 || err == EWOULDBLOCK
#endif
                ) && timeout_ms > 0) {
                if (mono_ms_now() >= deadline_ms) return BLOOD_SO_ERR_AGAIN;
                continue;
            }
            return map_errno(err);
        }

        out_meta->bytes_read = (uint64_t)n;
        out_meta->truncated = (msg.msg_flags & MSG_TRUNC) ? 1u : 0u;
        if (msg.msg_namelen > 0) {
            (void)decode_sockaddr(&ss, &out_meta->peer);
        }

        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == IPPROTO_IP &&
                (cm->cmsg_type == IP_TTL
#ifdef IP_RECVTTL
                 || cm->cmsg_type == IP_RECVTTL
#endif
                )) {
                if (cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    int v = 0;
                    memcpy(&v, CMSG_DATA(cm), sizeof(int));
                    if (v >= 0 && v <= 255) {
                        out_meta->ttl = (uint8_t)v;
                        out_meta->has_ttl = 1u;
                    }
                } else if (cm->cmsg_len >= CMSG_LEN(sizeof(uint8_t))) {
                    uint8_t v = 0;
                    memcpy(&v, CMSG_DATA(cm), sizeof(uint8_t));
                    out_meta->ttl = v;
                    out_meta->has_ttl = 1u;
                }
            } else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_HOPLIMIT) {
                if (cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    int v = 0;
                    memcpy(&v, CMSG_DATA(cm), sizeof(int));
                    if (v >= 0 && v <= 255) {
                        out_meta->ttl = (uint8_t)v;
                        out_meta->has_ttl = 1u;
                    }
                }
            } else if (cm->cmsg_level == SOL_SOCKET) {
#ifdef SCM_TIMESTAMPNS
                if (cm->cmsg_type == SCM_TIMESTAMPNS &&
                    cm->cmsg_len >= CMSG_LEN(sizeof(struct timespec))) {
                    struct timespec ts;
                    memcpy(&ts, CMSG_DATA(cm), sizeof(ts));
                    out_meta->rx_wall_ns =
                        (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
                    out_meta->has_timestamp = 1u;
                }
#endif
#ifdef SCM_TIMESTAMP
                if (!out_meta->has_timestamp && cm->cmsg_type == SCM_TIMESTAMP &&
                    cm->cmsg_len >= CMSG_LEN(sizeof(struct timeval))) {
                    struct timeval tv;
                    memcpy(&tv, CMSG_DATA(cm), sizeof(tv));
                    out_meta->rx_wall_ns =
                        (int64_t)tv.tv_sec * 1000000000LL + (int64_t)tv.tv_usec * 1000LL;
                    out_meta->has_timestamp = 1u;
                }
#endif
            }
        }
        return BLOOD_SO_OK;
    }
}

/* TEMPORARY SHIM [GAP-NET-09, anomalyco/blood#3836]: getpeername */
int32_t blood_sockopt_peer_addr(uint64_t sock, blood_so_addr_t *out_addr) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || out_addr == NULL) return BLOOD_SO_ERR_INVAL;
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getpeername(fd, (struct sockaddr *)&ss, &slen) != 0) {
        return map_errno(errno);
    }
    return decode_sockaddr(&ss, out_addr);
}

/* TEMPORARY SHIM [anomalyco/blood#9062]: getsockname */
int32_t blood_sockopt_local_addr(uint64_t sock, blood_so_addr_t *out_addr) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || out_addr == NULL) return BLOOD_SO_ERR_INVAL;
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getsockname(fd, (struct sockaddr *)&ss, &slen) != 0) {
        return map_errno(errno);
    }
    return decode_sockaddr(&ss, out_addr);
}

/* TEMPORARY SHIM [GAP-NET-04]: Linux TCP_MD5SIG / TCP_MD5SIG_EXT (RFC 2385) */
int32_t blood_sockopt_set_tcp_md5sig(
    uint64_t sock,
    const blood_so_addr_t *peer,
    uint8_t prefix_len,
    const uint8_t *key_ptr,
    size_t key_len
) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || peer == NULL) return BLOOD_SO_ERR_INVAL;
#if defined(__linux__) && defined(TCP_MD5SIG)
    if (key_len > TCP_MD5SIG_MAXKEYLEN) return BLOOD_SO_ERR_INVAL;
    if (key_len > 0 && key_ptr == NULL) return BLOOD_SO_ERR_INVAL;
    int opt = TCP_MD5SIG;
#if defined(TCP_MD5SIG_EXT) && defined(TCP_MD5SIG_FLAG_PREFIX)
    if (prefix_len > 0u) {
        opt = TCP_MD5SIG_EXT;
    }
#else
    if (prefix_len > 0u) return BLOOD_SO_ERR_UNSUPPORTED;
#endif
    struct tcp_md5sig sig;
    memset(&sig, 0, sizeof(sig));
    if (peer->family == BLOOD_SO_FAM_V4) {
        if (prefix_len > 32u) return BLOOD_SO_ERR_INVAL;
        struct sockaddr_in s4;
        memset(&s4, 0, sizeof(s4));
        s4.sin_family = AF_INET;
        memcpy(&s4.sin_addr, peer->ip, 4);
        memcpy(&sig.tcpm_addr, &s4, sizeof(s4));
    } else if (peer->family == BLOOD_SO_FAM_V6) {
        if (prefix_len > 128u) return BLOOD_SO_ERR_INVAL;
        struct sockaddr_in6 s6;
        memset(&s6, 0, sizeof(s6));
        s6.sin6_family = AF_INET6;
        memcpy(&s6.sin6_addr, peer->ip, 16);
        s6.sin6_scope_id = peer->scope_id;
        memcpy(&sig.tcpm_addr, &s6, sizeof(s6));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
#if defined(TCP_MD5SIG_EXT) && defined(TCP_MD5SIG_FLAG_PREFIX)
    if (prefix_len > 0u) {
        sig.tcpm_flags = TCP_MD5SIG_FLAG_PREFIX;
        sig.tcpm_prefixlen = prefix_len;
    }
#endif
    sig.tcpm_keylen = (uint16_t)key_len;
    if (key_len > 0) {
        memcpy(sig.tcpm_key, key_ptr, key_len);
    }
    int rc = setsockopt(fd, IPPROTO_TCP, opt, &sig, sizeof(sig));
    int saved_errno = rc == 0 ? 0 : errno;
    volatile uint8_t *kp = (volatile uint8_t *)sig.tcpm_key;
    for (size_t i = 0; i < sizeof(sig.tcpm_key); i++) kp[i] = 0u;
    return rc == 0 ? BLOOD_SO_OK : map_errno(saved_errno);
#else
    (void)prefix_len;
    (void)key_ptr;
    (void)key_len;
    return BLOOD_SO_ERR_UNSUPPORTED;
#endif
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: IPv4 multicast join/leave */
int32_t blood_sockopt_multicast_v4_membership(
    uint64_t sock, const uint8_t *group_ptr, size_t group_len,
    const uint8_t *iface_ptr, size_t iface_len, uint8_t join
) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || group_ptr == NULL || group_len != 4u || iface_ptr == NULL || iface_len != 4u) {
        return BLOOD_SO_ERR_INVAL;
    }
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    memcpy(&mreq.imr_multiaddr, group_ptr, 4u);
    memcpy(&mreq.imr_interface, iface_ptr, 4u);
    int opt = join ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP;
    int rc = setsockopt(fd, IPPROTO_IP, opt, &mreq, sizeof(mreq));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: IPv6 multicast join/leave */
int32_t blood_sockopt_multicast_v6_membership(
    uint64_t sock, const uint8_t *group_ptr, size_t group_len, uint32_t if_index, uint8_t join
) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0 || group_ptr == NULL || group_len != 16u) return BLOOD_SO_ERR_INVAL;
    struct ipv6_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    memcpy(&mreq.ipv6mr_multiaddr, group_ptr, 16u);
    mreq.ipv6mr_interface = if_index;
#ifdef IPV6_JOIN_GROUP
    int opt = join ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP;
#elif defined(IPV6_ADD_MEMBERSHIP)
    int opt = join ? IPV6_ADD_MEMBERSHIP : IPV6_DROP_MEMBERSHIP;
#else
    (void)join;
    return BLOOD_SO_ERR_UNSUPPORTED;
#endif
    int rc = setsockopt(fd, IPPROTO_IPV6, opt, &mreq, sizeof(mreq));
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: Multicast TTL / Hop-Limit */
int32_t blood_sockopt_set_multicast_ttl(uint64_t sock, uint8_t family, uint8_t ttl) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        unsigned char v = ttl;
        rc = setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &v, sizeof(v));
    } else if (family == BLOOD_SO_FAM_V6) {
        int v = (int)ttl;
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, sizeof(v));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

/* TEMPORARY SHIM [anomalyco/blood#12183]: Multicast loopback */
int32_t blood_sockopt_set_multicast_loop(uint64_t sock, uint8_t family, uint8_t on) {
    int fd = posix_fd_from_u64(sock);
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    int rc;
    if (family == BLOOD_SO_FAM_V4) {
        unsigned char v = on ? 1u : 0u;
        rc = setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &v, sizeof(v));
    } else if (family == BLOOD_SO_FAM_V6) {
        unsigned int v = on ? 1u : 0u;
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &v, sizeof(v));
    } else {
        return BLOOD_SO_ERR_INVAL;
    }
    return rc == 0 ? BLOOD_SO_OK : map_errno(errno);
}

static int32_t fill_sockaddr_un(
    const uint8_t *path_ptr, size_t path_len, struct sockaddr_un *out, socklen_t *out_len
) {
    if (path_ptr == NULL || path_len == 0u || path_len >= sizeof(out->sun_path)) {
        return BLOOD_SO_ERR_INVAL;
    }
    for (size_t i = 0; i < path_len; i++) {
        if (path_ptr[i] == 0u) return BLOOD_SO_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    out->sun_family = AF_UNIX;
    memcpy(out->sun_path, path_ptr, path_len);
    out->sun_path[path_len] = '\0';
    socklen_t total = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + path_len + 1u);
#ifdef __APPLE__
    out->sun_len = (uint8_t)total;
#endif
    *out_len = total;
    return BLOOD_SO_OK;
}

/* TEMPORARY SHIM [GAP-NET-05]: AF_UNIX SOCK_DGRAM open */
int32_t blood_sockopt_unix_dgram_open(int32_t *out_fd) {
    if (out_fd == NULL) return BLOOD_SO_ERR_INVAL;
#ifdef SOCK_CLOEXEC
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd >= 0) {
        int flags = fcntl(fd, F_GETFD);
        if (flags >= 0) (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
#endif
    if (fd < 0) return map_errno(errno);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    *out_fd = (int32_t)fd;
    return BLOOD_SO_OK;
}

/* TEMPORARY SHIM [GAP-NET-05]: AF_UNIX SOCK_DGRAM bind */
int32_t blood_sockopt_unix_dgram_bind(
    int32_t fd, const uint8_t *path_ptr, size_t path_len
) {
    if (fd < 0) return BLOOD_SO_ERR_INVAL;
    struct sockaddr_un sun;
    socklen_t slen = 0;
    int32_t rc = fill_sockaddr_un(path_ptr, path_len, &sun, &slen);
    if (rc != BLOOD_SO_OK) return rc;
    if (bind(fd, (const struct sockaddr *)&sun, slen) != 0) {
        return map_errno(errno);
    }
    return BLOOD_SO_OK;
}

/* TEMPORARY SHIM [GAP-NET-05]: AF_UNIX SOCK_DGRAM sendto */
int32_t blood_sockopt_unix_dgram_send_to(
    int32_t fd,
    const uint8_t *path_ptr,
    size_t path_len,
    const uint8_t *data_ptr,
    size_t data_len,
    uint64_t *out_sent
) {
    if (fd < 0 || out_sent == NULL || (data_len > 0u && data_ptr == NULL)) {
        return BLOOD_SO_ERR_INVAL;
    }
    struct sockaddr_un sun;
    socklen_t slen = 0;
    int32_t rc = fill_sockaddr_un(path_ptr, path_len, &sun, &slen);
    if (rc != BLOOD_SO_OK) return rc;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    ssize_t n;
    do {
        n = sendto(fd, data_ptr, data_len, flags, (const struct sockaddr *)&sun, slen);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return map_errno(errno);
    *out_sent = (uint64_t)n;
    return BLOOD_SO_OK;
}

/* TEMPORARY SHIM [GAP-NET-05]: AF_UNIX SOCK_DGRAM recv with cumulative deadline + MSG_DONTWAIT */
int32_t blood_sockopt_unix_dgram_recv(
    int32_t fd,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    uint64_t *out_read
) {
    if (fd < 0 || out_read == NULL || (buf_len > 0u && buf_ptr == NULL)) {
        return BLOOD_SO_ERR_INVAL;
    }
    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;
    int recv_flags = timeout_ms >= 0 ? MSG_DONTWAIT : 0;

    for (;;) {
        if (timeout_ms >= 0) {
            int32_t wrc = wait_readable_until(fd, timeout_ms, deadline_ms);
            if (wrc != BLOOD_SO_OK) return wrc;
        }
        ssize_t n = recv(fd, buf_ptr, buf_len, recv_flags);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return BLOOD_SO_ERR_AGAIN;
                continue;
            }
            if ((err == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                 || err == EWOULDBLOCK
#endif
                ) && timeout_ms > 0) {
                if (mono_ms_now() >= deadline_ms) return BLOOD_SO_ERR_AGAIN;
                continue;
            }
            return map_errno(err);
        }
        *out_read = (uint64_t)n;
        return BLOOD_SO_OK;
    }
}

/* TEMPORARY SHIM [GAP-NET-05]: AF_UNIX SOCK_DGRAM close */
int32_t blood_sockopt_unix_dgram_close(int32_t fd) {
    if (fd < 0) return BLOOD_SO_OK;
    return close(fd) == 0 ? BLOOD_SO_OK : map_errno(errno);
}
