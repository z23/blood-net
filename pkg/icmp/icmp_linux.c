/* Linux ICMP datagram and raw socket shim for `net.icmp`.
 *
 * Temporary FFI shim tracked under `anomalyco/blood#1848`, `GAP-NET-07`, and `GAP-NET-08`.
 *
 * Supports:
 * - Unprivileged `SOCK_DGRAM` (`IPPROTO_ICMP` / `IPPROTO_ICMPV6`) with `IP_RECVERR` / `IPV6_RECVERR`.
 * - Privileged `SOCK_RAW` (or `DgramOrRaw` automatic fallback) for full wire packets including
 *   RFC 4884 / RFC 4950 MPLS ICMP extensions and hosts with restricted `ping_group_range`.
 * - Source-IP bind, `SO_BINDTODEVICE`, DSCP, `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`,
 *   `SO_TIMESTAMPNS`, default-TTL restoration, and `getifaddrs` interface resolution in `route_source`. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "icmp_abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/errqueue.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int      fd;
    uint8_t  family;
    uint8_t  is_raw;
    uint8_t  last_ttl;
    uint8_t  default_ttl;
    uint16_t local_id;
} linux_icmp_handle_t;

static int64_t clock_ns(clockid_t clk) {
    struct timespec ts;
    if (clock_gettime(clk, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int addr_to_sockaddr(
    const blood_icmp_addr_t *in,
    uint16_t port_host,
    struct sockaddr_storage *out,
    socklen_t *out_len
) {
    memset(out, 0, sizeof(*out));
    if (in->family == BLOOD_ICMP_FAM_V4) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)out;
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port_host);
        memcpy(&v4->sin_addr, in->ip, 4);
        *out_len = (socklen_t)sizeof(*v4);
        return 0;
    }
    if (in->family == BLOOD_ICMP_FAM_V6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)out;
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port_host);
        v6->sin6_scope_id = in->scope_id;
        memcpy(&v6->sin6_addr, in->ip, 16);
        *out_len = (socklen_t)sizeof(*v6);
        return 0;
    }
    return EINVAL;
}

static void sockaddr_to_addr(const struct sockaddr *sa, uint32_t fallback_scope, blood_icmp_addr_t *out) {
    memset(out, 0, sizeof(*out));
    if (sa == NULL) return;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)sa;
        out->family = BLOOD_ICMP_FAM_V4;
        memcpy(out->ip, &v4->sin_addr, 4);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)sa;
        out->family = BLOOD_ICMP_FAM_V6;
        memcpy(out->ip, &v6->sin6_addr, 16);
        if (IN6_IS_ADDR_LINKLOCAL(&v6->sin6_addr)) {
            out->scope_id = v6->sin6_scope_id ? v6->sin6_scope_id : fallback_scope;
        }
    }
}

static uint16_t read_local_id(int fd, uint8_t family) {
    struct sockaddr_storage ss;
    socklen_t len = (socklen_t)sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getsockname(fd, (struct sockaddr *)&ss, &len) != 0) return 0;
    if (family == BLOOD_ICMP_FAM_V4 && ss.ss_family == AF_INET) {
        return ntohs(((const struct sockaddr_in *)&ss)->sin_port);
    }
    if (family == BLOOD_ICMP_FAM_V6 && ss.ss_family == AF_INET6) {
        return ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
    }
    return 0;
}

static uint8_t read_default_ttl(int fd, int v6) {
    int val = 0;
    socklen_t len = (socklen_t)sizeof(val);
    if (getsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
                   v6 ? IPV6_UNICAST_HOPS : IP_TTL, &val, &len) == 0 &&
        val >= 1 && val <= 255) {
        return (uint8_t)val;
    }
    return 64u;
}

static int copy_iface_cstr(const uint8_t *ptr, size_t len, char out[IF_NAMESIZE]) {
    if (len == 0) {
        out[0] = '\0';
        return 0;
    }
    if (ptr == NULL || len >= IF_NAMESIZE) return EINVAL;
    for (size_t i = 0; i < len; ++i) {
        if (ptr[i] == 0) return EINVAL;
    }
    memcpy(out, ptr, len);
    out[len] = '\0';
    return 0;
}

static void find_iface_for_addr(const blood_icmp_addr_t *addr, uint32_t *out_idx, char out_name[IF_NAMESIZE]) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || ifas == NULL) return;
    for (struct ifaddrs *it = ifas; it != NULL; it = it->ifa_next) {
        if (it->ifa_addr == NULL || it->ifa_name == NULL) continue;
        if (addr->family == BLOOD_ICMP_FAM_V4 && it->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *v4 = (const struct sockaddr_in *)it->ifa_addr;
            if (memcmp(&v4->sin_addr, addr->ip, 4) == 0) {
                unsigned idx = if_nametoindex(it->ifa_name);
                if (idx != 0) {
                    *out_idx = (uint32_t)idx;
                    size_t n = strnlen(it->ifa_name, IF_NAMESIZE - 1);
                    memcpy(out_name, it->ifa_name, n);
                    out_name[n] = '\0';
                    break;
                }
            }
        } else if (addr->family == BLOOD_ICMP_FAM_V6 && it->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)it->ifa_addr;
            if (memcmp(&v6->sin6_addr, addr->ip, 16) == 0) {
                if (addr->scope_id != 0 && v6->sin6_scope_id != 0 && v6->sin6_scope_id != addr->scope_id) {
                    continue;
                }
                unsigned idx = if_nametoindex(it->ifa_name);
                if (idx != 0) {
                    *out_idx = (uint32_t)idx;
                    size_t n = strnlen(it->ifa_name, IF_NAMESIZE - 1);
                    memcpy(out_name, it->ifa_name, n);
                    out_name[n] = '\0';
                    break;
                }
            }
        }
    }
    freeifaddrs(ifas);
}

int32_t blood_icmp_open(
    const blood_icmp_open_opts_t *opts,
    const uint8_t *iface_ptr,
    size_t iface_len,
    int64_t *out_handle,
    int32_t *out_fd,
    uint16_t *out_local_id,
    int32_t *out_is_raw
) {
    if (opts == NULL || out_handle == NULL || out_fd == NULL || out_local_id == NULL || out_is_raw == NULL) {
        return EINVAL;
    }
    if (opts->family != BLOOD_ICMP_FAM_V4 && opts->family != BLOOD_ICMP_FAM_V6) return EAFNOSUPPORT;
    if (opts->dscp > 63u) return EINVAL;
    if (opts->mode > BLOOD_ICMP_MODE_DGRAM_OR_RAW) return EINVAL;
    if (opts->source.family != BLOOD_ICMP_FAM_NONE && opts->source.family != opts->family) {
        return EAFNOSUPPORT;
    }

    char ifname[IF_NAMESIZE];
    int rc = copy_iface_cstr(iface_ptr, iface_len, ifname);
    if (rc != 0) return rc;
    if (ifname[0] == '\0' && opts->if_index != 0) {
        if (if_indextoname(opts->if_index, ifname) == NULL) return errno ? errno : ENODEV;
    }

    const int v6 = (opts->family == BLOOD_ICMP_FAM_V6);
    const int af = v6 ? AF_INET6 : AF_INET;
    const int proto = v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    const int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;

    int is_raw = 0;
    int fd = -1;
    if (opts->mode == BLOOD_ICMP_MODE_RAW) {
        fd = socket(af, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
        is_raw = 1;
    } else {
        fd = socket(af, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
        if (fd < 0 && opts->mode == BLOOD_ICMP_MODE_DGRAM_OR_RAW &&
            (errno == EACCES || errno == EPERM || errno == EPROTONOSUPPORT)) {
            fd = socket(af, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
            is_raw = 1;
        }
    }
    if (fd < 0) return errno;

    if (ifname[0] != '\0') {
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)(strlen(ifname) + 1)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    if (opts->source.family != BLOOD_ICMP_FAM_NONE) {
        struct sockaddr_storage src_ss;
        socklen_t src_len = 0;
        rc = addr_to_sockaddr(&opts->source, 0, &src_ss, &src_len);
        if (rc != 0) {
            close(fd);
            return rc;
        }
        if (bind(fd, (const struct sockaddr *)&src_ss, src_len) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    const int one = 1;
    if (!is_raw) {
        if (setsockopt(fd, level, v6 ? IPV6_RECVERR : IP_RECVERR, &one, (socklen_t)sizeof(one)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    if (opts->dscp != 0) {
        int tos = (int)(opts->dscp << 2);
        if (setsockopt(fd, level, v6 ? IPV6_TCLASS : IP_TOS, &tos, (socklen_t)sizeof(tos)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    if (opts->dont_fragment != 0) {
        int disc = v6 ? IPV6_PMTUDISC_DO : IP_PMTUDISC_DO;
        if (setsockopt(fd, level, v6 ? IPV6_MTU_DISCOVER : IP_MTU_DISCOVER, &disc, (socklen_t)sizeof(disc)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    if (opts->send_buf_bytes != 0) {
        int sz = (int)opts->send_buf_bytes;
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, (socklen_t)sizeof(sz));
    }
    if (opts->recv_buf_bytes != 0) {
        int sz = (int)opts->recv_buf_bytes;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, (socklen_t)sizeof(sz));
    }

    (void)setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &one, (socklen_t)sizeof(one));
    if (v6) {
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, (socklen_t)sizeof(one));
    }

    linux_icmp_handle_t *h = (linux_icmp_handle_t *)calloc(1, sizeof(*h));
    if (h == NULL) {
        close(fd);
        return ENOMEM;
    }
    h->fd = fd;
    h->family = opts->family;
    h->is_raw = (uint8_t)is_raw;
    h->last_ttl = 0;
    h->default_ttl = read_default_ttl(fd, v6);
    h->local_id = is_raw ? 0u : read_local_id(fd, opts->family);

    *out_handle = (int64_t)(intptr_t)h;
    *out_fd = fd;
    *out_local_id = h->local_id;
    *out_is_raw = is_raw;
    return 0;
}

int32_t blood_icmp_close(int64_t handle) {
    if (handle == 0) return 0;
    linux_icmp_handle_t *h = (linux_icmp_handle_t *)(intptr_t)handle;
    int fd = h->fd;
    free(h);
    if (fd >= 0 && close(fd) < 0) return errno;
    return 0;
}

int32_t blood_icmp_send_echo(
    int64_t handle,
    const blood_icmp_addr_t *dst,
    uint8_t ttl,
    uint16_t ident,
    uint16_t seq,
    uint32_t timeout_ms,
    const uint8_t *packet_ptr,
    size_t packet_len,
    blood_icmp_send_info_t *out_info
) {
    (void)seq;
    (void)timeout_ms;
    if (handle == 0 || dst == NULL || out_info == NULL) return EINVAL;
    if (packet_len == 0 || packet_ptr == NULL) return EINVAL;

    linux_icmp_handle_t *h = (linux_icmp_handle_t *)(intptr_t)handle;
    if (dst->family != h->family) return EAFNOSUPPORT;

    struct sockaddr_storage ss;
    socklen_t slen = 0;
    int rc = addr_to_sockaddr(dst, 0, &ss, &slen);
    if (rc != 0) return rc;

    const int v6 = (h->family == BLOOD_ICMP_FAM_V6);
    if (ttl != 0 && ttl != h->last_ttl) {
        int val = (int)ttl;
        if (setsockopt(h->fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
                       v6 ? IPV6_UNICAST_HOPS : IP_TTL, &val, (socklen_t)sizeof(val)) < 0) {
            return errno;
        }
        h->last_ttl = ttl;
    } else if (ttl == 0 && h->last_ttl != 0) {
        int val = (int)h->default_ttl;
        if (setsockopt(h->fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
                       v6 ? IPV6_UNICAST_HOPS : IP_TTL, &val, (socklen_t)sizeof(val)) < 0) {
            return errno;
        }
        h->last_ttl = 0;
    }

    int64_t wall_ns = clock_ns(CLOCK_REALTIME);
    int64_t mono_ns = clock_ns(CLOCK_MONOTONIC);
    ssize_t sent = -1;
    do {
        sent = sendto(h->fd, packet_ptr, packet_len, 0, (const struct sockaddr *)&ss, slen);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) return errno;

    if (!h->is_raw && h->local_id == 0) {
        h->local_id = read_local_id(h->fd, h->family);
    }

    memset(out_info, 0, sizeof(*out_info));
    out_info->sent_mono_ns = mono_ns;
    out_info->sent_wall_ns = wall_ns;
    out_info->bytes_sent = (uint64_t)sent;
    out_info->local_id = h->is_raw ? ident : h->local_id;
    return 0;
}

static int recv_once(
    linux_icmp_handle_t *h,
    int errqueue,
    uint8_t *buf_ptr,
    size_t buf_len,
    blood_icmp_rx_t *out_rx
) {
    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));

    uint8_t cbuf[512];
    memset(cbuf, 0, sizeof(cbuf));

    struct iovec iov;
    iov.iov_base = buf_ptr;
    iov.iov_len = buf_len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer_ss;
    msg.msg_namelen = (socklen_t)sizeof(peer_ss);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    int flags = MSG_DONTWAIT | (errqueue ? MSG_ERRQUEUE : 0);
    ssize_t n = -1;
    do {
        n = recvmsg(h->fd, &msg, flags);
    } while (n < 0 && errno == EINTR);

    if (n < 0) return errno;

    int64_t mono_ns = clock_ns(CLOCK_MONOTONIC);
    int64_t wall_ns = clock_ns(CLOCK_REALTIME);
    uint8_t has_kts = 0;
    uint32_t scope = 0;
    const struct sock_extended_err *ee = NULL;
    const struct sockaddr *offender = NULL;
    const int v6 = (h->family == BLOOD_ICMP_FAM_V6);
    struct sockaddr_in6 pktinfo_local;
    int have_pktinfo_local = 0;
    memset(&pktinfo_local, 0, sizeof(pktinfo_local));

    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS &&
            c->cmsg_len >= CMSG_LEN(sizeof(struct timespec))) {
            struct timespec ts;
            memcpy(&ts, CMSG_DATA(c), sizeof(ts));
            wall_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
            has_kts = 1;
        } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
                   c->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
            struct in6_pktinfo pktinfo;
            memcpy(&pktinfo, CMSG_DATA(c), sizeof(pktinfo));
            scope = pktinfo.ipi6_ifindex;
            if (!errqueue) {
                pktinfo_local.sin6_family = AF_INET6;
                memcpy(&pktinfo_local.sin6_addr, &pktinfo.ipi6_addr, 16);
                pktinfo_local.sin6_scope_id = pktinfo.ipi6_ifindex;
                have_pktinfo_local = 1;
            }
        } else if (errqueue &&
                   c->cmsg_level == (v6 ? IPPROTO_IPV6 : IPPROTO_IP) &&
                   c->cmsg_type == (v6 ? IPV6_RECVERR : IP_RECVERR) &&
                   c->cmsg_len >= CMSG_LEN(sizeof(struct sock_extended_err))) {
            ee = (const struct sock_extended_err *)CMSG_DATA(c);
            size_t need = sizeof(*ee) + (v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in));
            if (c->cmsg_len >= CMSG_LEN(need)) {
                offender = SO_EE_OFFENDER(ee);
            }
        }
    }

    memset(out_rx, 0, sizeof(*out_rx));
    out_rx->rx_mono_ns = mono_ns;
    out_rx->rx_wall_ns = wall_ns;
    out_rx->rtt_ns_override = -1;
    out_rx->packet_len = (uint64_t)n;
    out_rx->has_kernel_ts = has_kts;
    out_rx->has_outer_ipv4 = (!errqueue && h->is_raw && !v6) ? 1u : 0u;

    if (errqueue) {
        out_rx->kind = BLOOD_ICMP_RX_ERRQUEUE;
        sockaddr_to_addr((const struct sockaddr *)&peer_ss, scope, &out_rx->target);
        if (offender != NULL) {
            sockaddr_to_addr(offender, scope, &out_rx->peer);
        }
        if (ee != NULL) {
            out_rx->icmp_type = ee->ee_type;
            out_rx->icmp_code = ee->ee_code;
            int is_ptb = (ee->ee_errno == EMSGSIZE) ||
                (v6 && ee->ee_origin == SO_EE_ORIGIN_ICMP6 && ee->ee_type == 2u) ||
                (!v6 && ee->ee_origin == SO_EE_ORIGIN_ICMP && ee->ee_type == 3u && ee->ee_code == 4u);
            out_rx->mtu = is_ptb ? ee->ee_info : 0u;
            out_rx->os_errno = (int32_t)ee->ee_errno;
            if (ee->ee_origin == SO_EE_ORIGIN_ICMP) out_rx->origin = BLOOD_ICMP_ORIGIN_ICMP4;
            else if (ee->ee_origin == SO_EE_ORIGIN_ICMP6) out_rx->origin = BLOOD_ICMP_ORIGIN_ICMP6;
            else out_rx->origin = BLOOD_ICMP_ORIGIN_LOCAL;
        } else {
            out_rx->origin = BLOOD_ICMP_ORIGIN_LOCAL;
        }
    } else {
        out_rx->kind = BLOOD_ICMP_RX_PACKET;
        out_rx->origin = v6 ? BLOOD_ICMP_ORIGIN_ICMP6 : BLOOD_ICMP_ORIGIN_ICMP4;
        sockaddr_to_addr((const struct sockaddr *)&peer_ss, scope, &out_rx->peer);
        if (have_pktinfo_local) {
            sockaddr_to_addr((const struct sockaddr *)&pktinfo_local, scope, &out_rx->target);
        } else {
            struct sockaddr_storage local_ss;
            socklen_t local_len = (socklen_t)sizeof(local_ss);
            memset(&local_ss, 0, sizeof(local_ss));
            if (getsockname(h->fd, (struct sockaddr *)&local_ss, &local_len) == 0) {
                sockaddr_to_addr((const struct sockaddr *)&local_ss, scope, &out_rx->target);
            }
        }
    }
    return 0;
}

int32_t blood_icmp_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    blood_icmp_rx_t *out_rx
) {
    if (handle == 0 || buf_ptr == NULL || buf_len == 0 || out_rx == NULL) return EINVAL;
    linux_icmp_handle_t *h = (linux_icmp_handle_t *)(intptr_t)handle;

    if (!h->is_raw) {
        int rc = recv_once(h, 1, buf_ptr, buf_len, out_rx);
        if (rc == 0) return 0;
        if (rc != EAGAIN && rc != EWOULDBLOCK) return rc;
    }

    int rc = recv_once(h, 0, buf_ptr, buf_len, out_rx);
    if (!h->is_raw && rc != 0 && rc != EAGAIN && rc != EWOULDBLOCK) {
        /* An async ICMP error can arrive between the initial MSG_ERRQUEUE probe and recvmsg(..., 0),
         * causing Linux to return sk_err (e.g. EHOSTUNREACH/EMSGSIZE); drain MSG_ERRQUEUE once. */
        int erc = recv_once(h, 1, buf_ptr, buf_len, out_rx);
        if (erc == 0) return 0;
    }
    return (rc == EWOULDBLOCK) ? EAGAIN : rc;
}

int32_t blood_icmp_wait(int64_t handle, int32_t timeout_ms, int32_t *out_ready) {
    if (handle == 0 || out_ready == NULL) return EINVAL;
    linux_icmp_handle_t *h = (linux_icmp_handle_t *)(intptr_t)handle;
    *out_ready = 0;

    int64_t deadline = (timeout_ms >= 0) ? (clock_ns(CLOCK_MONOTONIC) + (int64_t)timeout_ms * 1000000LL) : -1;
    for (;;) {
        int wait_ms = timeout_ms;
        if (deadline >= 0) {
            int64_t rem_ns = deadline - clock_ns(CLOCK_MONOTONIC);
            if (rem_ns <= 0) {
                wait_ms = 0;
            } else {
                int64_t rem_ms = (rem_ns + 999999LL) / 1000000LL;
                wait_ms = (rem_ms > INT32_MAX) ? INT32_MAX : (int)rem_ms;
            }
        }
        struct pollfd pfd;
        pfd.fd = h->fd;
        pfd.events = POLLIN | POLLERR;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, wait_ms);
        if (rc > 0) {
            *out_ready = 1;
            return 0;
        }
        if (rc == 0) {
            *out_ready = 0;
            return 0;
        }
        if (errno != EINTR) return errno;
        if (deadline >= 0 && clock_ns(CLOCK_MONOTONIC) >= deadline) {
            *out_ready = 0;
            return 0;
        }
    }
}

int32_t blood_icmp_route_source(
    const blood_icmp_addr_t *dst,
    const uint8_t *iface_ptr,
    size_t iface_len,
    blood_icmp_addr_t *out_src,
    uint32_t *out_if_index,
    uint8_t *out_if_name,
    size_t out_if_name_len,
    uint64_t *out_if_name_written
) {
    if (dst == NULL || out_src == NULL || out_if_index == NULL || out_if_name_written == NULL) return EINVAL;
    if (dst->family != BLOOD_ICMP_FAM_V4 && dst->family != BLOOD_ICMP_FAM_V6) return EAFNOSUPPORT;

    char ifname[IF_NAMESIZE];
    int rc = copy_iface_cstr(iface_ptr, iface_len, ifname);
    if (rc != 0) return rc;

    struct sockaddr_storage dest_ss;
    socklen_t dest_len = 0;
    rc = addr_to_sockaddr(dst, 33434, &dest_ss, &dest_len);
    if (rc != 0) return rc;

    int af = (dst->family == BLOOD_ICMP_FAM_V6) ? AF_INET6 : AF_INET;
    int fd = socket(af, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return errno;

    if (ifname[0] != '\0') {
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)(strlen(ifname) + 1)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    if (connect(fd, (const struct sockaddr *)&dest_ss, dest_len) < 0) {
        int err = errno;
        close(fd);
        return err;
    }

    struct sockaddr_storage local_ss;
    socklen_t local_len = (socklen_t)sizeof(local_ss);
    memset(&local_ss, 0, sizeof(local_ss));
    if (getsockname(fd, (struct sockaddr *)&local_ss, &local_len) < 0) {
        int err = errno;
        close(fd);
        return err;
    }
    close(fd);

    sockaddr_to_addr((const struct sockaddr *)&local_ss, dst->scope_id, out_src);
    uint32_t idx = (ifname[0] != '\0') ? (uint32_t)if_nametoindex(ifname) : out_src->scope_id;
    if (idx == 0 && ifname[0] == '\0') {
        find_iface_for_addr(out_src, &idx, ifname);
    }
    *out_if_index = idx;
    *out_if_name_written = 0;
    if (ifname[0] == '\0' && idx != 0) {
        if (if_indextoname(idx, ifname) == NULL) ifname[0] = '\0';
    }
    if (ifname[0] != '\0' && out_if_name != NULL && out_if_name_len > 0) {
        size_t n = strlen(ifname);
        if (n > out_if_name_len) n = out_if_name_len;
        memcpy(out_if_name, ifname, n);
        *out_if_name_written = (uint64_t)n;
    }
    return 0;
}

int32_t blood_icmp_if_index(const uint8_t *name_ptr, size_t name_len, uint32_t *out_index) {
    if (out_index == NULL) return EINVAL;
    *out_index = 0;
    char ifname[IF_NAMESIZE];
    int rc = copy_iface_cstr(name_ptr, name_len, ifname);
    if (rc != 0 || ifname[0] == '\0') return EINVAL;
    unsigned idx = if_nametoindex(ifname);
    if (idx == 0) return errno ? errno : ENODEV;
    *out_index = (uint32_t)idx;
    return 0;
}

int32_t blood_icmp_if_name(uint32_t index, uint8_t *out_ptr, size_t out_len, uint64_t *out_written) {
    if (out_written == NULL || out_ptr == NULL || out_len == 0 || index == 0) return EINVAL;
    *out_written = 0;
    char ifname[IF_NAMESIZE];
    if (if_indextoname(index, ifname) == NULL) return errno ? errno : ENODEV;
    size_t n = strlen(ifname);
    if (n > out_len) return ENOBUFS;
    memcpy(out_ptr, ifname, n);
    *out_written = (uint64_t)n;
    return 0;
}

int32_t blood_icmp_now_ns(int64_t *out_mono_ns, int64_t *out_wall_ns) {
    if (out_mono_ns == NULL || out_wall_ns == NULL) return EINVAL;
    *out_mono_ns = clock_ns(CLOCK_MONOTONIC);
    *out_wall_ns = clock_ns(CLOCK_REALTIME);
    return 0;
}
