/* macOS (Darwin) ICMP datagram and raw socket shim for `net.icmp`.
 *
 * Temporary FFI shim tracked under `anomalyco/blood#1848`, `GAP-NET-07`, and `GAP-NET-08`.
 *
 * Supports `SOCK_DGRAM`, `SOCK_RAW`, and `DgramOrRaw`, source-IP bind, `IP_BOUND_IF` /
 * `IPV6_BOUND_IF`, `IP_TOS` / `IPV6_TCLASS`, `IP_DONTFRAG` (IPv4), default-TTL restoration,
 * `getifaddrs` interface resolution in `route_source`, and 1 MiB default socket buffers. */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#ifndef __APPLE_USE_RFC_3542
#define __APPLE_USE_RFC_3542 1
#endif

#include "icmp_abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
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
    uint32_t if_index;
} darwin_icmp_handle_t;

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
        v4->sin_len = (uint8_t)sizeof(*v4);
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port_host);
        memcpy(&v4->sin_addr, in->ip, 4);
        *out_len = (socklen_t)sizeof(*v4);
        return 0;
    }
    if (in->family == BLOOD_ICMP_FAM_V6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)out;
        v6->sin6_len = (uint8_t)sizeof(*v6);
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port_host);
        v6->sin6_scope_id = in->scope_id;
        memcpy(&v6->sin6_addr, in->ip, 16);
        *out_len = (socklen_t)sizeof(*v6);
        return 0;
    }
    return EINVAL;
}

static void sockaddr_to_addr(const struct sockaddr *sa, blood_icmp_addr_t *out) {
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
            out->scope_id = v6->sin6_scope_id;
        }
    }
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

    const int v6 = (opts->family == BLOOD_ICMP_FAM_V6);
    if (v6 && opts->dont_fragment != 0) {
        /* macOS does not support IP_DONTFRAG on IPv6 ICMP sockets. */
        return ENOTSUP;
    }

    uint32_t if_index = opts->if_index;
    if (iface_len > 0) {
        char ifname[IF_NAMESIZE];
        int rc = copy_iface_cstr(iface_ptr, iface_len, ifname);
        if (rc != 0) return rc;
        unsigned idx = if_nametoindex(ifname);
        if (idx == 0) return errno ? errno : ENODEV;
        if_index = (uint32_t)idx;
    }

    const int af = v6 ? AF_INET6 : AF_INET;
    const int proto = v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    const int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;

    int is_raw = 0;
    int fd = -1;
    if (opts->mode == BLOOD_ICMP_MODE_RAW) {
        fd = socket(af, SOCK_RAW, proto);
        is_raw = 1;
    } else {
        fd = socket(af, SOCK_DGRAM, proto);
        if (fd < 0 && opts->mode == BLOOD_ICMP_MODE_DGRAM_OR_RAW &&
            (errno == EACCES || errno == EPERM || errno == EPROTONOSUPPORT)) {
            fd = socket(af, SOCK_RAW, proto);
            is_raw = 1;
        }
    }
    if (fd < 0) return errno;

    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
        int err = errno;
        close(fd);
        return err;
    }

    if (if_index != 0) {
        unsigned int idx = (unsigned int)if_index;
        if (setsockopt(fd, level, v6 ? IPV6_BOUND_IF : IP_BOUND_IF, &idx, (socklen_t)sizeof(idx)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    if (opts->source.family != BLOOD_ICMP_FAM_NONE) {
        struct sockaddr_storage src_ss;
        socklen_t src_len = 0;
        int rc = addr_to_sockaddr(&opts->source, 0, &src_ss, &src_len);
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

    if (opts->dscp != 0) {
        int tos = (int)(opts->dscp << 2);
        if (setsockopt(fd, level, v6 ? IPV6_TCLASS : IP_TOS, &tos, (socklen_t)sizeof(tos)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    if (!v6 && opts->dont_fragment != 0) {
        int one = 1;
        if (setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &one, (socklen_t)sizeof(one)) < 0) {
            int err = errno;
            close(fd);
            return err;
        }
    }

    int send_buf = (opts->send_buf_bytes != 0) ? (int)opts->send_buf_bytes : (1 << 20);
    int recv_buf = (opts->recv_buf_bytes != 0) ? (int)opts->recv_buf_bytes : (1 << 20);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &send_buf, (socklen_t)sizeof(send_buf));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &recv_buf, (socklen_t)sizeof(recv_buf));
#ifdef IPV6_RECVPKTINFO
    if (v6) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, (socklen_t)sizeof(one));
    }
#endif

    darwin_icmp_handle_t *h = (darwin_icmp_handle_t *)calloc(1, sizeof(*h));
    if (h == NULL) {
        close(fd);
        return ENOMEM;
    }
    h->fd = fd;
    h->family = opts->family;
    h->is_raw = (uint8_t)is_raw;
    h->last_ttl = 0;
    h->default_ttl = read_default_ttl(fd, v6);
    h->if_index = if_index;

    *out_handle = (int64_t)(intptr_t)h;
    *out_fd = fd;
    *out_local_id = 0;
    *out_is_raw = is_raw;
    return 0;
}

int32_t blood_icmp_close(int64_t handle) {
    if (handle == 0) return 0;
    darwin_icmp_handle_t *h = (darwin_icmp_handle_t *)(intptr_t)handle;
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

    darwin_icmp_handle_t *h = (darwin_icmp_handle_t *)(intptr_t)handle;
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

    memset(out_info, 0, sizeof(*out_info));
    out_info->sent_mono_ns = mono_ns;
    out_info->sent_wall_ns = wall_ns;
    out_info->bytes_sent = (uint64_t)sent;
    out_info->local_id = ident;
    return 0;
}

int32_t blood_icmp_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    blood_icmp_rx_t *out_rx
) {
    if (handle == 0 || buf_ptr == NULL || buf_len == 0 || out_rx == NULL) return EINVAL;
    darwin_icmp_handle_t *h = (darwin_icmp_handle_t *)(intptr_t)handle;

    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));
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
    msg.msg_name = &peer_ss;
    msg.msg_namelen = (socklen_t)sizeof(peer_ss);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.raw;
    msg.msg_controllen = (socklen_t)sizeof(cbuf.raw);

    ssize_t n = -1;
    do {
        n = recvmsg(h->fd, &msg, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);

    if (n < 0) return (errno == EWOULDBLOCK) ? EAGAIN : errno;

    const int v6 = (h->family == BLOOD_ICMP_FAM_V6);
    size_t pkt_len = (size_t)n;
    if (!v6) {
        /* On Darwin/XNU, IPv4 SOCK_DGRAM and SOCK_RAW ICMP sockets prepend an outer IPv4 header
         * whose ip_len (minus ihl) and ip_off fields are in host byte order. Strip the outer IPv4
         * header here so net.wire decodes the bare ICMPv4 message cleanly regardless of DF/len. */
        if (pkt_len < 20u || (buf_ptr[0] >> 4) != 4u) return EPROTO;
        size_t ihl = (size_t)(buf_ptr[0] & 0x0fu) * 4u;
        if (ihl < 20u || ihl > pkt_len) return EPROTO;
        pkt_len -= ihl;
        if (pkt_len > 0u) memmove(buf_ptr, buf_ptr + ihl, pkt_len);
    }

    struct sockaddr_in6 pktinfo_local;
    int have_pktinfo_local = 0;
    memset(&pktinfo_local, 0, sizeof(pktinfo_local));
#ifdef IPV6_PKTINFO
    if (v6) {
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
                c->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
                struct in6_pktinfo pktinfo;
                memcpy(&pktinfo, CMSG_DATA(c), sizeof(pktinfo));
                pktinfo_local.sin6_len = (uint8_t)sizeof(pktinfo_local);
                pktinfo_local.sin6_family = AF_INET6;
                memcpy(&pktinfo_local.sin6_addr, &pktinfo.ipi6_addr, 16);
                pktinfo_local.sin6_scope_id = pktinfo.ipi6_ifindex;
                have_pktinfo_local = 1;
                break;
            }
        }
    }
#endif

    memset(out_rx, 0, sizeof(*out_rx));
    out_rx->kind = BLOOD_ICMP_RX_PACKET;
    out_rx->origin = v6 ? BLOOD_ICMP_ORIGIN_ICMP6 : BLOOD_ICMP_ORIGIN_ICMP4;
    out_rx->rx_mono_ns = clock_ns(CLOCK_MONOTONIC);
    out_rx->rx_wall_ns = clock_ns(CLOCK_REALTIME);
    out_rx->rtt_ns_override = -1;
    out_rx->packet_len = (uint64_t)pkt_len;
    out_rx->has_kernel_ts = 0;
    out_rx->has_outer_ipv4 = 0u;
    sockaddr_to_addr((const struct sockaddr *)&peer_ss, &out_rx->peer);
    if (have_pktinfo_local) {
        sockaddr_to_addr((const struct sockaddr *)&pktinfo_local, &out_rx->target);
    } else {
        struct sockaddr_storage local_ss;
        socklen_t local_len = (socklen_t)sizeof(local_ss);
        memset(&local_ss, 0, sizeof(local_ss));
        if (getsockname(h->fd, (struct sockaddr *)&local_ss, &local_len) == 0) {
            sockaddr_to_addr((const struct sockaddr *)&local_ss, &out_rx->target);
        }
    }
    return 0;
}

int32_t blood_icmp_wait(int64_t handle, int32_t timeout_ms, int32_t *out_ready) {
    if (handle == 0 || out_ready == NULL) return EINVAL;
    darwin_icmp_handle_t *h = (darwin_icmp_handle_t *)(intptr_t)handle;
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

    uint32_t if_index = 0;
    char ifname[IF_NAMESIZE];
    ifname[0] = '\0';
    if (iface_len > 0) {
        int rc = copy_iface_cstr(iface_ptr, iface_len, ifname);
        if (rc != 0) return rc;
        unsigned idx = if_nametoindex(ifname);
        if (idx == 0) return errno ? errno : ENODEV;
        if_index = (uint32_t)idx;
    }

    struct sockaddr_storage dest_ss;
    socklen_t dest_len = 0;
    int rc = addr_to_sockaddr(dst, 33434, &dest_ss, &dest_len);
    if (rc != 0) return rc;

    const int v6 = (dst->family == BLOOD_ICMP_FAM_V6);
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return errno;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);

    if (if_index != 0) {
        unsigned int idx = (unsigned int)if_index;
        if (setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
                       v6 ? IPV6_BOUND_IF : IP_BOUND_IF, &idx, (socklen_t)sizeof(idx)) < 0) {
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

    sockaddr_to_addr((const struct sockaddr *)&local_ss, out_src);
    uint32_t idx = if_index ? if_index : out_src->scope_id;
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
