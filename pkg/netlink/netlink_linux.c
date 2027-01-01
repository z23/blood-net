/* Linux `NETLINK_ROUTE` shim for Blood `net.netlink`.
 *
 * Covers policy-aware `RTM_GETROUTE` (including `RTM_F_FIB_MATCH`, `RTA_SRC`, `RTA_IIF`,
 * `RTA_SPORT`), dumps of routes (with ECMP `RTA_MULTIPATH`, `RTA_NH_ID`, RFC 5549 `RTA_VIA`,
 * MPLS/SRv6 encap, cached `if_nameindex` lookups, and `NLM_F_DUMP_INTR` detection), links
 * (with `IFLA_LINKINFO` kind/VLAN/VRF, `IFLA_CARRIER`, `IFLA_TXQLEN`, `IFLA_STATS64`),
 * addresses, neighbors, policy rules (`RTM_GETRULE`), nexthop objects (`RTM_GETNEXTHOP`),
 * mutation operations (`NEW`/`DEL`/`SET`), and a non-blocking multicast event `Monitor`. */
#define _GNU_SOURCE

#include "netlink_abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/fib_rules.h>
#include <linux/if_link.h>
#include <linux/lwtunnel.h>
#include <linux/mpls_iptunnel.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/nexthop.h>
#include <linux/rtnetlink.h>
#include <linux/seg6.h>
#include <linux/seg6_iptunnel.h>
#include <net/if.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP 0x10000u
#endif

static int nlmsg_ok_sz(const struct nlmsghdr *nlh, size_t rem) {
    return rem >= sizeof(struct nlmsghdr) &&
           nlh->nlmsg_len >= sizeof(struct nlmsghdr) &&
           (size_t)nlh->nlmsg_len <= rem;
}

static const struct nlmsghdr *nlmsg_next_sz(const struct nlmsghdr *nlh, size_t *rem) {
    size_t step = (size_t)NLMSG_ALIGN(nlh->nlmsg_len);
    if (step > *rem) {
        *rem = 0;
        return nlh;
    }
    *rem -= step;
    return (const struct nlmsghdr *)((const uint8_t *)nlh + step);
}

static atomic_uint g_nl_seq = 1u;

static uint32_t next_seq(void) {
    uint32_t s = atomic_fetch_add_explicit(&g_nl_seq, 1u, memory_order_relaxed);
    return s == 0u ? 1u : s;
}

static uint16_t get_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void put_u64_le(uint8_t *p, uint64_t v) {
    put_u32_le(p, (uint32_t)(v & 0xffffffffu));
    put_u32_le(p + 4, (uint32_t)(v >> 32));
}

static int32_t map_errno(int err) {
    switch (err) {
        case 0:            return BLOOD_NL_OK;
        case EACCES:
        case EPERM:        return BLOOD_NL_ERR_PERM;
        case ENOENT:
        case ESRCH:
        case ENETUNREACH:
        case EHOSTUNREACH:
        case ENODEV:
        case ENXIO:        return BLOOD_NL_ERR_NOT_FOUND;
        case EEXIST:       return BLOOD_NL_ERR_EXISTS;
        case EAGAIN:       return BLOOD_NL_ERR_AGAIN;
        case EINVAL:       return BLOOD_NL_ERR_INVAL;
        case ENOTSUP:      return BLOOD_NL_ERR_UNSUPPORTED;
        default:           return err > 0 ? (int32_t)err : BLOOD_NL_ERR_PROTO;
    }
}

static uint8_t family_to_af(uint8_t fam) {
    if (fam == BLOOD_NL_FAM_V4) return AF_INET;
    if (fam == BLOOD_NL_FAM_V6) return AF_INET6;
    return AF_UNSPEC;
}

static uint8_t af_to_family(uint8_t af) {
    if (af == AF_INET) return BLOOD_NL_FAM_V4;
    if (af == AF_INET6) return BLOOD_NL_FAM_V6;
    return BLOOD_NL_FAM_UNSPEC;
}

static int64_t mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/* Cached interface index -> name map built once per dump via if_nameindex(). */
typedef struct {
    struct if_nameindex *entries;
} if_cache_t;

static void if_cache_init(if_cache_t *c) {
    c->entries = if_nameindex();
}

static void if_cache_free(if_cache_t *c) {
    if (c->entries != NULL) {
        if_freenameindex(c->entries);
        c->entries = NULL;
    }
}

static const char *if_cache_lookup(const if_cache_t *c, uint32_t idx, char fallback[IF_NAMESIZE]) {
    if (idx == 0u) return "";
    if (c != NULL && c->entries != NULL) {
        for (size_t i = 0; c->entries[i].if_index != 0 || c->entries[i].if_name != NULL; ++i) {
            if (c->entries[i].if_index == idx && c->entries[i].if_name != NULL) {
                return c->entries[i].if_name;
            }
        }
        return "";
    }
    memset(fallback, 0, IF_NAMESIZE);
    if (if_indextoname(idx, fallback) != NULL) return fallback;
    return "";
}

/* Simple dynamic byte builder for one variable-length serialized record. */
typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    int      oom;
} rec_buf_t;

static void rb_init(rec_buf_t *b, size_t initial_cap) {
    b->data = (uint8_t *)malloc(initial_cap ? initial_cap : 256);
    b->len = 0;
    b->cap = b->data ? (initial_cap ? initial_cap : 256) : 0;
    b->oom = b->data == NULL;
}

static void rb_free(rec_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void rb_reserve(rec_buf_t *b, size_t add) {
    if (b->oom) return;
    if (b->len + add <= b->cap) return;
    size_t next = b->cap ? b->cap * 2u : 256u;
    while (next < b->len + add) next *= 2u;
    uint8_t *p = (uint8_t *)realloc(b->data, next);
    if (!p) {
        b->oom = 1;
        return;
    }
    b->data = p;
    b->cap = next;
}

static void rb_bytes(rec_buf_t *b, const void *src, size_t n) {
    if (n == 0) return;
    rb_reserve(b, n);
    if (b->oom) return;
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static void rb_u8(rec_buf_t *b, uint8_t v) { rb_bytes(b, &v, 1); }

static void rb_u16(rec_buf_t *b, uint16_t v) {
    uint8_t tmp[2];
    put_u16_le(tmp, v);
    rb_bytes(b, tmp, 2);
}

static void rb_u32(rec_buf_t *b, uint32_t v) {
    uint8_t tmp[4];
    put_u32_le(tmp, v);
    rb_bytes(b, tmp, 4);
}

static void rb_u64(rec_buf_t *b, uint64_t v) {
    uint8_t tmp[8];
    put_u64_le(tmp, v);
    rb_bytes(b, tmp, 8);
}

static int open_netlink_socket(uint32_t groups, int nonblock) {
    int stype = SOCK_RAW | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
    int fd = socket(AF_NETLINK, stype, NETLINK_ROUTE);
    if (fd < 0) return -1;

    if (!nonblock) {
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    int rcvbuf = 524288;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    local.nl_groups = groups;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int append_rta(
    struct nlmsghdr *nlh,
    size_t max_len,
    uint16_t type,
    const void *data,
    size_t data_len
) {
    size_t attr_len = RTA_LENGTH(data_len);
    size_t aligned_nl = NLMSG_ALIGN(nlh->nlmsg_len);
    if (aligned_nl + RTA_ALIGN(attr_len) > max_len) return -1;
    struct rtattr *rta = (struct rtattr *)((uint8_t *)nlh + aligned_nl);
    rta->rta_type = type;
    rta->rta_len = (uint16_t)attr_len;
    if (data_len > 0) memcpy(RTA_DATA(rta), data, data_len);
    nlh->nlmsg_len = (uint32_t)(aligned_nl + RTA_ALIGN(attr_len));
    return 0;
}

static int send_and_expect_ack(int fd, struct nlmsghdr *nlh, uint32_t seq) {
    struct sockaddr_nl kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;

    ssize_t sent;
    do {
        sent = sendto(fd, nlh, nlh->nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) return map_errno(errno);

    _Alignas(struct nlmsghdr) uint8_t buf[8192];
    for (;;) {
        ssize_t n;
        do {
            n = recv(fd, buf, sizeof(buf), 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0) return map_errno(errno);
        if (n == 0) return BLOOD_NL_ERR_PROTO;
        /* SO_RCVTIMEO surfaces as EAGAIN/EWOULDBLOCK; treat a silent kernel as timeout. */

        size_t rem = (size_t)n;
        for (const struct nlmsghdr *r = (const struct nlmsghdr *)buf;
             nlmsg_ok_sz(r, rem);
             r = nlmsg_next_sz(r, &rem)) {
            if (r->nlmsg_seq != seq) continue;
            if (r->nlmsg_type == NLMSG_ERROR) {
                if (NLMSG_PAYLOAD(r, 0) < sizeof(struct nlmsgerr)) return BLOOD_NL_ERR_PROTO;
                const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(r);
                return err->error == 0 ? BLOOD_NL_OK : map_errno(-err->error);
            }
        }
    }
}

/* Parses an RTA_ENCAP nested attribute into serialized encap block:
 * [u16 encap_type][u16 payload_len][payload...] */
static void append_encap_block(
    rec_buf_t *rb,
    uint16_t encap_type,
    const uint8_t *encap_data,
    size_t encap_len
) {
    if (encap_type == 0u || encap_data == NULL || encap_len == 0u) {
        rb_u16(rb, 0u);
        rb_u16(rb, 0u);
        return;
    }

    if (encap_type == LWTUNNEL_ENCAP_MPLS) {
        /* Nested MPLS_IPTUNNEL_DST carries array of big-endian 32-bit MPLS LSEs. */
        uint32_t labels[16];
        size_t nlabels = 0;
        int rem = (int)encap_len;
        for (const struct rtattr *a = (const struct rtattr *)encap_data;
             RTA_OK(a, rem);
             a = RTA_NEXT(a, rem)) {
            uint16_t t = a->rta_type & ~NLA_F_NESTED;
            if (t == MPLS_IPTUNNEL_DST) {
                size_t plen = RTA_PAYLOAD(a);
                const uint8_t *p = (const uint8_t *)RTA_DATA(a);
                for (size_t off = 0; off + 4 <= plen && nlabels < 16; off += 4) {
                    uint32_t lse = ((uint32_t)p[off] << 24) | ((uint32_t)p[off + 1] << 16) |
                                   ((uint32_t)p[off + 2] << 8) | (uint32_t)p[off + 3];
                    labels[nlabels++] = (lse >> 12) & 0x000fffffu;
                }
            }
        }
        rb_u16(rb, BLOOD_NL_ENCAP_MPLS);
        rb_u16(rb, (uint16_t)(nlabels * 4u));
        for (size_t i = 0; i < nlabels; ++i) rb_u32(rb, labels[i]);
        return;
    }

    if (encap_type == LWTUNNEL_ENCAP_SEG6) {
        uint32_t mode = 0;
        uint8_t segs[16][16];
        size_t nsegs = 0;
        int rem = (int)encap_len;
        for (const struct rtattr *a = (const struct rtattr *)encap_data;
             RTA_OK(a, rem);
             a = RTA_NEXT(a, rem)) {
            uint16_t t = a->rta_type & ~NLA_F_NESTED;
            if (t == SEG6_IPTUNNEL_SRH && RTA_PAYLOAD(a) >= sizeof(struct seg6_iptunnel_encap)) {
                const struct seg6_iptunnel_encap *se = (const struct seg6_iptunnel_encap *)RTA_DATA(a);
                mode = (uint32_t)se->mode;
                size_t srh_avail = RTA_PAYLOAD(a) - offsetof(struct seg6_iptunnel_encap, srh);
                if (srh_avail >= sizeof(struct ipv6_sr_hdr)) {
                    const struct ipv6_sr_hdr *srh = &se->srh[0];
                    size_t seg_count = (size_t)srh->first_segment + 1u;
                    size_t max_fit = (srh_avail - sizeof(struct ipv6_sr_hdr)) / 16u;
                    if (seg_count > max_fit) seg_count = max_fit;
                    if (seg_count > 16u) seg_count = 16u;
                    for (size_t i = 0; i < seg_count; ++i) {
                        memcpy(segs[i], &srh->segments[i], 16u);
                        nsegs++;
                    }
                }
            }
        }
        rb_u16(rb, BLOOD_NL_ENCAP_SEG6);
        rb_u16(rb, (uint16_t)(4u + nsegs * 16u));
        rb_u32(rb, mode);
        for (size_t i = 0; i < nsegs; ++i) rb_bytes(rb, segs[i], 16u);
        return;
    }

    size_t keep = encap_len > 256u ? 256u : encap_len;
    rb_u16(rb, encap_type);
    rb_u16(rb, (uint16_t)keep);
    rb_bytes(rb, encap_data, keep);
}

static void parse_rtvia(const struct rtattr *rta, uint8_t out_ip[16], uint8_t *out_fam) {
    *out_fam = BLOOD_NL_FAM_UNSPEC;
    memset(out_ip, 0, 16);
    size_t plen = RTA_PAYLOAD(rta);
    if (plen < sizeof(uint16_t)) return;
    const struct rtvia *via = (const struct rtvia *)RTA_DATA(rta);
    if (via->rtvia_family == AF_INET && plen >= sizeof(uint16_t) + 4u) {
        *out_fam = BLOOD_NL_FAM_V4;
        memcpy(out_ip, via->rtvia_addr, 4u);
    } else if (via->rtvia_family == AF_INET6 && plen >= sizeof(uint16_t) + 16u) {
        *out_fam = BLOOD_NL_FAM_V6;
        memcpy(out_ip, via->rtvia_addr, 16u);
    }
}

static void encode_route_msg_var(
    const struct nlmsghdr *nlh,
    const if_cache_t *ifcache,
    rec_buf_t *rb
) {
    rb->len = 0;
    const struct rtmsg *rtm = (const struct rtmsg *)NLMSG_DATA(nlh);
    uint8_t fam = af_to_family(rtm->rtm_family);
    size_t addr_len = (rtm->rtm_family == AF_INET) ? 4u : ((rtm->rtm_family == AF_INET6) ? 16u : 0u);

    uint8_t dst[16] = {0}, gw[16] = {0}, pref_src[16] = {0}, via[16] = {0};
    uint32_t oif_index = 0;
    uint32_t table = rtm->rtm_table;
    uint32_t priority = 0;
    uint32_t mtu = 0;
    uint32_t flags = rtm->rtm_flags;
    uint32_t nh_id = 0;
    uint8_t has_dst = 0, has_gw = 0, has_pref_src = 0, via_fam = BLOOD_NL_FAM_UNSPEC;

    uint16_t encap_type = 0;
    const uint8_t *encap_data = NULL;
    size_t encap_len = 0;

    const uint8_t *mp_data = NULL;
    size_t mp_len = 0;

    int rem = (int)RTM_PAYLOAD(nlh);
    for (const struct rtattr *rta = RTM_RTA(rtm); RTA_OK(rta, rem); rta = RTA_NEXT(rta, rem)) {
        size_t plen = RTA_PAYLOAD(rta);
        uint16_t rtype = rta->rta_type & ~NLA_F_NESTED;
        if (rtype == RTA_DST && addr_len > 0 && plen == addr_len) {
            memcpy(dst, RTA_DATA(rta), addr_len);
            has_dst = 1;
        } else if (rtype == RTA_GATEWAY && addr_len > 0 && plen == addr_len) {
            memcpy(gw, RTA_DATA(rta), addr_len);
            has_gw = 1;
        } else if (rtype == RTA_PREFSRC && addr_len > 0 && plen == addr_len) {
            memcpy(pref_src, RTA_DATA(rta), addr_len);
            has_pref_src = 1;
        } else if (rtype == RTA_VIA) {
            parse_rtvia(rta, via, &via_fam);
        } else if (rtype == RTA_OIF && plen == sizeof(uint32_t)) {
            memcpy(&oif_index, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == RTA_TABLE && plen == sizeof(uint32_t)) {
            memcpy(&table, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == RTA_PRIORITY && plen == sizeof(uint32_t)) {
            memcpy(&priority, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == RTA_NH_ID && plen == sizeof(uint32_t)) {
            memcpy(&nh_id, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == RTA_ENCAP_TYPE && plen == sizeof(uint16_t)) {
            memcpy(&encap_type, RTA_DATA(rta), sizeof(uint16_t));
        } else if (rtype == RTA_ENCAP && plen > 0) {
            encap_data = (const uint8_t *)RTA_DATA(rta);
            encap_len = plen;
        } else if (rtype == RTA_MULTIPATH && plen >= sizeof(struct rtnexthop)) {
            mp_data = (const uint8_t *)RTA_DATA(rta);
            mp_len = plen;
        } else if (rtype == RTA_METRICS && plen >= sizeof(struct rtattr)) {
            int mrem = (int)plen;
            for (const struct rtattr *m = (const struct rtattr *)RTA_DATA(rta);
                 RTA_OK(m, mrem);
                 m = RTA_NEXT(m, mrem)) {
                if (m->rta_type == RTAX_MTU && RTA_PAYLOAD(m) == sizeof(uint32_t)) {
                    memcpy(&mtu, RTA_DATA(m), sizeof(uint32_t));
                }
            }
        }
    }

    /* Count valid ECMP nexthops in RTA_MULTIPATH. */
    uint16_t nh_count = 0;
    if (mp_data != NULL) {
        size_t off = 0;
        while (off + sizeof(struct rtnexthop) <= mp_len) {
            const struct rtnexthop *nh = (const struct rtnexthop *)(mp_data + off);
            if (nh->rtnh_len < sizeof(struct rtnexthop) || off + nh->rtnh_len > mp_len) break;
            nh_count++;
            off += RTNH_ALIGN(nh->rtnh_len);
        }
    }

    char fb[IF_NAMESIZE];
    const char *oif_name = if_cache_lookup(ifcache, oif_index, fb);
    size_t oif_nlen = strnlen(oif_name, 255u);

    rb_u32(rb, 0u); /* placeholder rec_len */
    rb_bytes(rb, dst, 16u);
    rb_bytes(rb, gw, 16u);
    rb_bytes(rb, pref_src, 16u);
    rb_bytes(rb, via, 16u);
    rb_u32(rb, oif_index);
    rb_u32(rb, table);
    rb_u32(rb, priority);
    rb_u32(rb, mtu);
    rb_u32(rb, flags);
    rb_u32(rb, nh_id);
    rb_u8(rb, fam);
    rb_u8(rb, has_dst);
    rb_u8(rb, rtm->rtm_dst_len);
    rb_u8(rb, has_gw);
    rb_u8(rb, has_pref_src);
    rb_u8(rb, via_fam);
    rb_u8(rb, rtm->rtm_protocol);
    rb_u8(rb, rtm->rtm_scope);
    rb_u8(rb, rtm->rtm_type);
    rb_u8(rb, (uint8_t)oif_nlen);
    rb_u16(rb, nh_count);
    rb_bytes(rb, oif_name, oif_nlen);
    append_encap_block(rb, encap_type, encap_data, encap_len);

    if (mp_data != NULL && nh_count > 0) {
        size_t off = 0;
        uint16_t written_nh = 0;
        while (written_nh < nh_count && off + sizeof(struct rtnexthop) <= mp_len) {
            const struct rtnexthop *nh = (const struct rtnexthop *)(mp_data + off);
            if (nh->rtnh_len < sizeof(struct rtnexthop) || off + nh->rtnh_len > mp_len) break;

            uint8_t nh_gw[16] = {0}, nh_via[16] = {0};
            uint8_t nh_gw_fam = BLOOD_NL_FAM_UNSPEC, nh_via_fam = BLOOD_NL_FAM_UNSPEC;
            uint16_t nh_etype = 0;
            const uint8_t *nh_edata = NULL;
            size_t nh_elen = 0;

            int arem = (int)(nh->rtnh_len - sizeof(struct rtnexthop));
            for (const struct rtattr *a = RTNH_DATA(nh); RTA_OK(a, arem); a = RTA_NEXT(a, arem)) {
                size_t aplen = RTA_PAYLOAD(a);
                uint16_t atype = a->rta_type & ~NLA_F_NESTED;
                if (atype == RTA_GATEWAY && addr_len > 0 && aplen == addr_len) {
                    memcpy(nh_gw, RTA_DATA(a), addr_len);
                    nh_gw_fam = fam;
                } else if (atype == RTA_VIA) {
                    parse_rtvia(a, nh_via, &nh_via_fam);
                } else if (atype == RTA_ENCAP_TYPE && aplen == sizeof(uint16_t)) {
                    memcpy(&nh_etype, RTA_DATA(a), sizeof(uint16_t));
                } else if (atype == RTA_ENCAP && aplen > 0) {
                    nh_edata = (const uint8_t *)RTA_DATA(a);
                    nh_elen = aplen;
                }
            }

            char nh_fb[IF_NAMESIZE];
            uint32_t nh_oif = nh->rtnh_ifindex > 0 ? (uint32_t)nh->rtnh_ifindex : 0u;
            const char *nh_name = if_cache_lookup(ifcache, nh_oif, nh_fb);
            size_t nh_nlen = strnlen(nh_name, 255u);

            rb_u8(rb, nh_gw_fam);
            rb_u8(rb, nh_via_fam);
            rb_u8(rb, nh->rtnh_flags);
            rb_u8(rb, (uint8_t)nh_nlen);
            rb_u16(rb, (uint16_t)((uint16_t)nh->rtnh_hops + 1u));
            rb_u16(rb, 0u);
            rb_u32(rb, nh_oif);
            rb_bytes(rb, nh_gw, 16u);
            rb_bytes(rb, nh_via, 16u);
            rb_bytes(rb, nh_name, nh_nlen);
            append_encap_block(rb, nh_etype, nh_edata, nh_elen);

            written_nh++;
            off += RTNH_ALIGN(nh->rtnh_len);
        }
    }

    if (!rb->oom && rb->len >= 4u) {
        put_u32_le(rb->data, (uint32_t)rb->len);
    }
}

static void encode_link_msg_var(const struct nlmsghdr *nlh, rec_buf_t *rb) {
    rb->len = 0;
    const struct ifinfomsg *ifi = (const struct ifinfomsg *)NLMSG_DATA(nlh);

    uint32_t index = (uint32_t)ifi->ifi_index;
    uint32_t mtu = 0;
    uint32_t flags = ifi->ifi_flags;
    uint32_t master_index = 0;
    uint32_t tx_qlen = 0;
    uint32_t vrf_table = 0;
    uint16_t if_type = ifi->ifi_type;
    uint16_t vlan_id = 0;
    uint8_t oper_state = 0;
    uint8_t has_mac = 0;
    uint8_t carrier = (flags & IFF_LOWER_UP) ? 1u : 0u;
    uint8_t mac[6] = {0};
    char name[IF_NAMESIZE] = {0};
    char kind[64] = {0};
    uint64_t rx_bytes = 0, tx_bytes = 0;
    uint64_t rx_packets = 0, tx_packets = 0;
    uint64_t rx_errors = 0, tx_errors = 0;
    uint64_t rx_dropped = 0, tx_dropped = 0;

    int rem = (int)IFLA_PAYLOAD(nlh);
    for (const struct rtattr *rta = IFLA_RTA(ifi); RTA_OK(rta, rem); rta = RTA_NEXT(rta, rem)) {
        size_t plen = RTA_PAYLOAD(rta);
        uint16_t rtype = rta->rta_type & ~NLA_F_NESTED;
        if (rtype == IFLA_IFNAME && plen > 0) {
            const char *s = (const char *)RTA_DATA(rta);
            size_t n = strnlen(s, plen < (IF_NAMESIZE - 1u) ? plen : (IF_NAMESIZE - 1u));
            memcpy(name, s, n);
            name[n] = '\0';
        } else if (rtype == IFLA_MTU && plen == sizeof(uint32_t)) {
            memcpy(&mtu, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == IFLA_MASTER && plen == sizeof(uint32_t)) {
            memcpy(&master_index, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == IFLA_TXQLEN && plen == sizeof(uint32_t)) {
            memcpy(&tx_qlen, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == IFLA_OPERSTATE && plen == sizeof(uint8_t)) {
            memcpy(&oper_state, RTA_DATA(rta), sizeof(uint8_t));
        } else if (rtype == IFLA_CARRIER && plen == sizeof(uint8_t)) {
            memcpy(&carrier, RTA_DATA(rta), sizeof(uint8_t));
        } else if (rtype == IFLA_ADDRESS && plen == 6u) {
            memcpy(mac, RTA_DATA(rta), 6u);
            has_mac = 1;
        } else if (rtype == IFLA_LINKINFO && plen >= sizeof(struct rtattr)) {
            const struct rtattr *info_data = NULL;
            int irem = (int)plen;
            for (const struct rtattr *ia = (const struct rtattr *)RTA_DATA(rta);
                 RTA_OK(ia, irem);
                 ia = RTA_NEXT(ia, irem)) {
                uint16_t itype = ia->rta_type & ~NLA_F_NESTED;
                size_t iplen = RTA_PAYLOAD(ia);
                if (itype == IFLA_INFO_KIND && iplen > 0) {
                    const char *ks = (const char *)RTA_DATA(ia);
                    size_t kn = strnlen(ks, iplen < 63u ? iplen : 63u);
                    memcpy(kind, ks, kn);
                    kind[kn] = '\0';
                } else if (itype == IFLA_INFO_DATA && iplen >= sizeof(struct rtattr)) {
                    info_data = ia;
                }
            }
            if (info_data != NULL) {
                int drem = (int)RTA_PAYLOAD(info_data);
                for (const struct rtattr *da = (const struct rtattr *)RTA_DATA(info_data);
                     RTA_OK(da, drem);
                     da = RTA_NEXT(da, drem)) {
                    uint16_t dtype = da->rta_type & ~NLA_F_NESTED;
                    size_t dplen = RTA_PAYLOAD(da);
                    if (strcmp(kind, "vrf") == 0 && dtype == IFLA_VRF_TABLE && dplen == sizeof(uint32_t)) {
                        memcpy(&vrf_table, RTA_DATA(da), sizeof(uint32_t));
                    } else if (strcmp(kind, "vlan") == 0 && dtype == IFLA_VLAN_ID && dplen == sizeof(uint16_t)) {
                        memcpy(&vlan_id, RTA_DATA(da), sizeof(uint16_t));
                    }
                }
            }
        } else if (rtype == IFLA_STATS64 && plen >= sizeof(struct rtnl_link_stats64)) {
            struct rtnl_link_stats64 st;
            memcpy(&st, RTA_DATA(rta), sizeof(st));
            rx_bytes = st.rx_bytes; tx_bytes = st.tx_bytes;
            rx_packets = st.rx_packets; tx_packets = st.tx_packets;
            rx_errors = st.rx_errors; tx_errors = st.tx_errors;
            rx_dropped = st.rx_dropped; tx_dropped = st.tx_dropped;
        } else if (rtype == IFLA_STATS && plen >= sizeof(struct rtnl_link_stats) && rx_packets == 0 && tx_packets == 0) {
            struct rtnl_link_stats st;
            memcpy(&st, RTA_DATA(rta), sizeof(st));
            rx_bytes = st.rx_bytes; tx_bytes = st.tx_bytes;
            rx_packets = st.rx_packets; tx_packets = st.tx_packets;
            rx_errors = st.rx_errors; tx_errors = st.tx_errors;
            rx_dropped = st.rx_dropped; tx_dropped = st.tx_dropped;
        }
    }

    size_t name_len = strlen(name);
    size_t kind_len = strlen(kind);

    rb_u32(rb, 0u); /* placeholder rec_len */
    rb_u32(rb, index);
    rb_u32(rb, mtu);
    rb_u32(rb, flags);
    rb_u32(rb, master_index);
    rb_u32(rb, tx_qlen);
    rb_u32(rb, vrf_table);
    rb_u16(rb, if_type);
    rb_u16(rb, vlan_id);
    rb_u8(rb, oper_state);
    rb_u8(rb, has_mac);
    rb_u8(rb, carrier ? 1u : 0u);
    rb_u8(rb, (uint8_t)name_len);
    rb_u8(rb, (uint8_t)kind_len);
    rb_u8(rb, 0u); rb_u8(rb, 0u); rb_u8(rb, 0u);
    rb_bytes(rb, mac, 6u);
    rb_u16(rb, 0u);
    rb_u64(rb, rx_bytes);
    rb_u64(rb, tx_bytes);
    rb_u64(rb, rx_packets);
    rb_u64(rb, tx_packets);
    rb_u64(rb, rx_errors);
    rb_u64(rb, tx_errors);
    rb_u64(rb, rx_dropped);
    rb_u64(rb, tx_dropped);
    rb_bytes(rb, name, name_len);
    rb_bytes(rb, kind, kind_len);

    if (!rb->oom && rb->len >= 4u) {
        put_u32_le(rb->data, (uint32_t)rb->len);
    }
}

static int encode_addr_msg(const struct nlmsghdr *nlh, uint8_t want_af, uint8_t rec[BLOOD_NL_ADDR_REC_LEN]) {
    const struct ifaddrmsg *ifa = (const struct ifaddrmsg *)NLMSG_DATA(nlh);
    if (want_af != AF_UNSPEC && ifa->ifa_family != want_af) return 0;
    size_t addr_len = (ifa->ifa_family == AF_INET) ? 4u : ((ifa->ifa_family == AF_INET6) ? 16u : 0u);
    if (addr_len == 0u) return 0;

    memset(rec, 0, BLOOD_NL_ADDR_REC_LEN);
    uint8_t ip_local[16] = {0};
    uint8_t ip_addr[16] = {0};
    int has_local = 0;
    int has_addr = 0;
    uint32_t flags = ifa->ifa_flags;

    int rem = (int)IFA_PAYLOAD(nlh);
    for (const struct rtattr *rta = IFA_RTA(ifa); RTA_OK(rta, rem); rta = RTA_NEXT(rta, rem)) {
        size_t plen = RTA_PAYLOAD(rta);
        uint16_t rtype = rta->rta_type & ~NLA_F_NESTED;
        if (rtype == IFA_LOCAL && plen == addr_len) {
            memcpy(ip_local, RTA_DATA(rta), addr_len);
            has_local = 1;
        } else if (rtype == IFA_ADDRESS && plen == addr_len) {
            memcpy(ip_addr, RTA_DATA(rta), addr_len);
            has_addr = 1;
        } else if (rtype == IFA_FLAGS && plen == sizeof(uint32_t)) {
            memcpy(&flags, RTA_DATA(rta), sizeof(uint32_t));
        }
    }

    if (!has_local && !has_addr) return 0;
    put_u32_le(rec + 0, ifa->ifa_index);
    memcpy(rec + 4, has_local ? ip_local : ip_addr, addr_len);
    put_u32_le(rec + 20, flags);
    rec[24] = af_to_family(ifa->ifa_family);
    rec[25] = ifa->ifa_prefixlen;
    rec[26] = ifa->ifa_scope;
    return 1;
}

static int encode_neigh_msg(const struct nlmsghdr *nlh, uint8_t want_af, uint8_t rec[BLOOD_NL_NEIGH_REC_LEN]) {
    const struct ndmsg *ndm = (const struct ndmsg *)NLMSG_DATA(nlh);
    if (want_af != AF_UNSPEC && ndm->ndm_family != want_af) return 0;
    size_t addr_len = (ndm->ndm_family == AF_INET) ? 4u : ((ndm->ndm_family == AF_INET6) ? 16u : 0u);
    if (addr_len == 0u) return 0;

    memset(rec, 0, BLOOD_NL_NEIGH_REC_LEN);
    int has_dst = 0;
    uint8_t has_mac = 0;

    int rem = (int)NLMSG_PAYLOAD(nlh, sizeof(struct ndmsg));
    for (const struct rtattr *rta = (const struct rtattr *)((const uint8_t *)ndm + NLMSG_ALIGN(sizeof(struct ndmsg)));
         RTA_OK(rta, rem);
         rta = RTA_NEXT(rta, rem)) {
        size_t plen = RTA_PAYLOAD(rta);
        uint16_t rtype = rta->rta_type & ~NLA_F_NESTED;
        if (rtype == NDA_DST && plen == addr_len) {
            memcpy(rec + 4, RTA_DATA(rta), addr_len);
            has_dst = 1;
        } else if (rtype == NDA_LLADDR && plen == 6u) {
            memcpy(rec + 20, RTA_DATA(rta), 6u);
            has_mac = 1;
        }
    }
    if (!has_dst) return 0;
    put_u32_le(rec + 0, (uint32_t)ndm->ndm_ifindex);
    put_u16_le(rec + 26, ndm->ndm_state);
    rec[28] = af_to_family(ndm->ndm_family);
    rec[29] = has_mac;
    rec[30] = ndm->ndm_flags;
    return 1;
}

static int encode_rule_msg(const struct nlmsghdr *nlh, uint8_t want_af, uint8_t rec[BLOOD_NL_RULE_REC_LEN]) {
    const struct fib_rule_hdr *frh = (const struct fib_rule_hdr *)NLMSG_DATA(nlh);
    if (want_af != AF_UNSPEC && frh->family != want_af) return 0;
    size_t addr_len = (frh->family == AF_INET) ? 4u : ((frh->family == AF_INET6) ? 16u : 0u);
    if (addr_len == 0u) return 0;

    memset(rec, 0, BLOOD_NL_RULE_REC_LEN);
    uint32_t priority = 0;
    uint32_t table = frh->table;
    uint32_t fwmark = 0, fwmask = 0;
    uint16_t sport_start = 0, sport_end = 0, dport_start = 0, dport_end = 0;
    uint8_t has_src = 0, has_dst = 0, ip_proto = 0, l3mdev = 0;
    uint8_t iif_len = 0, oif_len = 0;

    int rem = (int)NLMSG_PAYLOAD(nlh, sizeof(struct fib_rule_hdr));
    for (const struct rtattr *rta = (const struct rtattr *)((const uint8_t *)frh + NLMSG_ALIGN(sizeof(struct fib_rule_hdr)));
         RTA_OK(rta, rem);
         rta = RTA_NEXT(rta, rem)) {
        size_t plen = RTA_PAYLOAD(rta);
        uint16_t rtype = rta->rta_type & ~NLA_F_NESTED;
        if (rtype == FRA_SRC && plen == addr_len) {
            memcpy(rec + 0, RTA_DATA(rta), addr_len);
            has_src = 1;
        } else if (rtype == FRA_DST && plen == addr_len) {
            memcpy(rec + 16, RTA_DATA(rta), addr_len);
            has_dst = 1;
        } else if (rtype == FRA_PRIORITY && plen == sizeof(uint32_t)) {
            memcpy(&priority, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == FRA_TABLE && plen == sizeof(uint32_t)) {
            memcpy(&table, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == FRA_FWMARK && plen == sizeof(uint32_t)) {
            memcpy(&fwmark, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == FRA_FWMASK && plen == sizeof(uint32_t)) {
            memcpy(&fwmask, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == FRA_IIFNAME && plen > 0) {
            const char *s = (const char *)RTA_DATA(rta);
            size_t n = strnlen(s, plen < 15u ? plen : 15u);
            memcpy(rec + 68, s, n);
            iif_len = (uint8_t)n;
        } else if (rtype == FRA_OIFNAME && plen > 0) {
            const char *s = (const char *)RTA_DATA(rta);
            size_t n = strnlen(s, plen < 15u ? plen : 15u);
            memcpy(rec + 84, s, n);
            oif_len = (uint8_t)n;
        } else if (rtype == FRA_IP_PROTO && plen == sizeof(uint8_t)) {
            memcpy(&ip_proto, RTA_DATA(rta), sizeof(uint8_t));
        } else if (rtype == FRA_SPORT_RANGE && plen >= sizeof(struct fib_rule_port_range)) {
            struct fib_rule_port_range pr;
            memcpy(&pr, RTA_DATA(rta), sizeof(pr));
            sport_start = pr.start;
            sport_end = pr.end;
        } else if (rtype == FRA_DPORT_RANGE && plen >= sizeof(struct fib_rule_port_range)) {
            struct fib_rule_port_range pr;
            memcpy(&pr, RTA_DATA(rta), sizeof(pr));
            dport_start = pr.start;
            dport_end = pr.end;
        } else if (rtype == FRA_L3MDEV && plen == sizeof(uint8_t)) {
            memcpy(&l3mdev, RTA_DATA(rta), sizeof(uint8_t));
        }
    }

    put_u32_le(rec + 32, priority);
    put_u32_le(rec + 36, table);
    put_u32_le(rec + 40, fwmark);
    put_u32_le(rec + 44, fwmask);
    put_u16_le(rec + 48, sport_start);
    put_u16_le(rec + 50, sport_end);
    put_u16_le(rec + 52, dport_start);
    put_u16_le(rec + 54, dport_end);
    rec[56] = af_to_family(frh->family);
    rec[57] = has_src;
    rec[58] = frh->src_len;
    rec[59] = has_dst;
    rec[60] = frh->dst_len;
    rec[61] = frh->action;
    rec[62] = (uint8_t)(frh->tos >> 2);
    rec[63] = ip_proto;
    rec[64] = l3mdev ? 1u : 0u;
    rec[65] = (frh->flags & FIB_RULE_INVERT) ? 1u : 0u;
    rec[66] = iif_len;
    rec[67] = oif_len;
    return 1;
}

#ifdef RTM_GETNEXTHOP
static int encode_nexthop_msg_var(const struct nlmsghdr *nlh, uint8_t want_af, rec_buf_t *rb) {
    rb->len = 0;
    const struct nhmsg *nhm = (const struct nhmsg *)NLMSG_DATA(nlh);
    if (want_af != AF_UNSPEC && nhm->nh_family != AF_UNSPEC && nhm->nh_family != want_af) return 0;

    uint32_t id = 0, oif_index = 0;
    uint8_t fam = af_to_family(nhm->nh_family);
    uint8_t has_gw = 0, blackhole = 0, group_type = 0;
    uint8_t gw[16] = {0};
    const struct nexthop_grp *grp = NULL;
    size_t grp_count = 0;

    int rem = (int)NLMSG_PAYLOAD(nlh, sizeof(struct nhmsg));
    for (const struct rtattr *rta = (const struct rtattr *)((const uint8_t *)nhm + NLMSG_ALIGN(sizeof(struct nhmsg)));
         RTA_OK(rta, rem);
         rta = RTA_NEXT(rta, rem)) {
        size_t plen = RTA_PAYLOAD(rta);
        uint16_t rtype = rta->rta_type & ~NLA_F_NESTED;
        if (rtype == NHA_ID && plen == sizeof(uint32_t)) {
            memcpy(&id, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == NHA_OIF && plen == sizeof(uint32_t)) {
            memcpy(&oif_index, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == NHA_GATEWAY && (plen == 4u || plen == 16u)) {
            memcpy(gw, RTA_DATA(rta), plen);
            has_gw = 1;
            if (fam == BLOOD_NL_FAM_UNSPEC) fam = (plen == 4u) ? BLOOD_NL_FAM_V4 : BLOOD_NL_FAM_V6;
        } else if (rtype == NHA_BLACKHOLE) {
            blackhole = 1;
        } else if (rtype == NHA_GROUP_TYPE && plen == sizeof(uint16_t)) {
            uint16_t gt = 0;
            memcpy(&gt, RTA_DATA(rta), sizeof(uint16_t));
            group_type = (uint8_t)(gt & 0xffu);
        } else if (rtype == NHA_GROUP && plen >= sizeof(struct nexthop_grp)) {
            grp = (const struct nexthop_grp *)RTA_DATA(rta);
            grp_count = plen / sizeof(struct nexthop_grp);
            if (grp_count > 1024u) grp_count = 1024u;
        }
    }

    rb_u32(rb, 0u); /* placeholder rec_len */
    rb_u32(rb, id);
    rb_u32(rb, oif_index);
    rb_u8(rb, fam);
    rb_u8(rb, has_gw);
    rb_u8(rb, blackhole);
    rb_u8(rb, group_type);
    rb_bytes(rb, gw, 16u);
    rb_u16(rb, (uint16_t)grp_count);
    rb_u16(rb, 0u);
    for (size_t i = 0; i < grp_count; ++i) {
        rb_u32(rb, grp[i].id);
        uint16_t w = (uint16_t)grp[i].weight + 1u;
        rb_u16(rb, w);
        rb_u16(rb, 0u);
    }
    if (!rb->oom && rb->len >= 4u) {
        put_u32_le(rb->data, (uint32_t)rb->len);
    }
    return 1;
}
#endif

int32_t blood_nl_route_lookup(
    const blood_nl_route_query_t *query,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_needed
) {
    if (!query || !out_needed) return BLOOD_NL_ERR_INVAL;
    *out_needed = 0;

    uint8_t af = family_to_af(query->family);
    if (af != AF_INET && af != AF_INET6) return BLOOD_NL_ERR_INVAL;
    if (query->dscp > 63u) return BLOOD_NL_ERR_INVAL;
    size_t addr_len = (af == AF_INET) ? 4u : 16u;

    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);

    union {
        struct nlmsghdr nlh;
        uint8_t raw[384];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST;
    req.nlh.nlmsg_seq = seq;

    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(&req.nlh);
    rtm->rtm_family = af;
    rtm->rtm_dst_len = (af == AF_INET) ? 32u : 128u;
    rtm->rtm_tos = (uint8_t)((query->dscp & 0x3fu) << 2);
#ifdef RTM_F_FIB_MATCH
    if (query->fib_match) rtm->rtm_flags |= RTM_F_FIB_MATCH;
#endif
    if (query->has_src) rtm->rtm_src_len = (af == AF_INET) ? 32u : 128u;

    if (append_rta(&req.nlh, sizeof(req.raw), RTA_DST, query->dst_ip, addr_len) < 0) {
        close(fd);
        return BLOOD_NL_ERR_INVAL;
    }
    if (query->has_src) {
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_SRC, query->src_ip, addr_len);
    }
    if (query->oif_index != 0u) {
        uint32_t oif = query->oif_index;
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_OIF, &oif, sizeof(oif));
    }
    if (query->iif_index != 0u) {
        uint32_t iif = query->iif_index;
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_IIF, &iif, sizeof(iif));
    }
    if (query->ip_proto != 0u) {
        uint8_t proto = query->ip_proto;
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_IP_PROTO, &proto, sizeof(proto));
    }
    if (query->src_port != 0u) {
        uint16_t sport = htons(query->src_port);
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_SPORT, &sport, sizeof(sport));
    }
    if (query->dst_port != 0u) {
        uint16_t dport = htons(query->dst_port);
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_DPORT, &dport, sizeof(dport));
    }
    if (query->mark != 0u) {
        uint32_t mark = query->mark;
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_MARK, &mark, sizeof(mark));
    }

    struct sockaddr_nl kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;

    ssize_t sent;
    do {
        sent = sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        int saved = errno;
        close(fd);
        return map_errno(saved);
    }

    _Alignas(struct nlmsghdr) uint8_t buf[16384];
    ssize_t n;
    do {
        n = recv(fd, buf, sizeof(buf), 0);
    } while (n < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (n < 0) return map_errno(saved);

    size_t rem = (size_t)n;
    for (const struct nlmsghdr *nlh = (const struct nlmsghdr *)buf;
         nlmsg_ok_sz(nlh, rem);
         nlh = nlmsg_next_sz(nlh, &rem)) {
        if (nlh->nlmsg_seq != seq) continue;
        if (nlh->nlmsg_type == NLMSG_ERROR) {
            if (NLMSG_PAYLOAD(nlh, 0) < sizeof(struct nlmsgerr)) return BLOOD_NL_ERR_PROTO;
            const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nlh);
            if (err->error == 0) continue;
            return map_errno(-err->error);
        }
        if (nlh->nlmsg_type == RTM_NEWROUTE && NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct rtmsg)) {
            rec_buf_t rb;
            rb_init(&rb, 256u);
            encode_route_msg_var(nlh, NULL, &rb);
            if (rb.oom) {
                rb_free(&rb);
                return ENOMEM;
            }
            *out_needed = (uint64_t)rb.len;
            if (!out_buf || rb.len > out_buf_len) {
                rb_free(&rb);
                return BLOOD_NL_ERR_TOO_SMALL;
            }
            memcpy(out_buf, rb.data, rb.len);
            rb_free(&rb);
            return BLOOD_NL_OK;
        }
    }
    return BLOOD_NL_ERR_PROTO;
}

typedef enum {
    DUMP_ROUTES = 1,
    DUMP_LINKS = 2,
    DUMP_ADDRS = 3,
    DUMP_NEIGHS = 4,
    DUMP_RULES = 5,
    DUMP_NEXTHOPS = 6,
} dump_kind_t;

static int32_t run_dump(
    dump_kind_t kind,
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    if (!out_count || !out_needed) return BLOOD_NL_ERR_INVAL;
    *out_count = 0;
    *out_needed = 0;

    uint8_t af = family_to_af(family);
    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);

    union {
        struct nlmsghdr nlh;
        uint8_t raw[128];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = seq;

    uint16_t expect_type = 0;
    if (kind == DUMP_ROUTES) {
        req.nlh.nlmsg_type = RTM_GETROUTE;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
        ((struct rtmsg *)NLMSG_DATA(&req.nlh))->rtm_family = af;
        expect_type = RTM_NEWROUTE;
    } else if (kind == DUMP_LINKS) {
        req.nlh.nlmsg_type = RTM_GETLINK;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
        ((struct ifinfomsg *)NLMSG_DATA(&req.nlh))->ifi_family = AF_UNSPEC;
        expect_type = RTM_NEWLINK;
    } else if (kind == DUMP_ADDRS) {
        req.nlh.nlmsg_type = RTM_GETADDR;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
        ((struct ifaddrmsg *)NLMSG_DATA(&req.nlh))->ifa_family = af;
        expect_type = RTM_NEWADDR;
    } else if (kind == DUMP_NEIGHS) {
        req.nlh.nlmsg_type = RTM_GETNEIGH;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
        ((struct ndmsg *)NLMSG_DATA(&req.nlh))->ndm_family = af;
        expect_type = RTM_NEWNEIGH;
    } else if (kind == DUMP_RULES) {
        req.nlh.nlmsg_type = RTM_GETRULE;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
        ((struct fib_rule_hdr *)NLMSG_DATA(&req.nlh))->family = af;
        expect_type = RTM_NEWRULE;
    } else {
#ifdef RTM_GETNEXTHOP
        req.nlh.nlmsg_type = RTM_GETNEXTHOP;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg));
        ((struct nhmsg *)NLMSG_DATA(&req.nlh))->nh_family = af;
        expect_type = RTM_NEWNEXTHOP;
#else
        close(fd);
        return BLOOD_NL_ERR_UNSUPPORTED;
#endif
    }

    struct sockaddr_nl kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;

    ssize_t sent;
    do {
        sent = sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        int saved = errno;
        close(fd);
        return map_errno(saved);
    }

    if_cache_t ifcache = {NULL};
    if (kind == DUMP_ROUTES) if_cache_init(&ifcache);

    rec_buf_t rb;
    rb_init(&rb, 512u);
    if (rb.oom) {
        if_cache_free(&ifcache);
        close(fd);
        return ENOMEM;
    }

    _Alignas(struct nlmsghdr) uint8_t rxbuf[65536];
    uint32_t count = 0;
    uint64_t needed = 0;
    size_t written = 0;
    int done = 0;
    int interrupted = 0;

    while (!done) {
        ssize_t n;
        do {
            n = recv(fd, rxbuf, sizeof(rxbuf), 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            int saved = errno;
            rb_free(&rb);
            if_cache_free(&ifcache);
            close(fd);
            return map_errno(saved);
        }
        if (n == 0) break;

        size_t rem = (size_t)n;
        for (const struct nlmsghdr *nlh = (const struct nlmsghdr *)rxbuf;
             nlmsg_ok_sz(nlh, rem);
             nlh = nlmsg_next_sz(nlh, &rem)) {
            if (nlh->nlmsg_seq != seq) continue;
            if ((nlh->nlmsg_flags & NLM_F_DUMP_INTR) != 0) interrupted = 1;
            if (nlh->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                int32_t rc = BLOOD_NL_ERR_PROTO;
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct nlmsgerr)) {
                    const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nlh);
                    rc = err->error == 0 ? BLOOD_NL_OK : map_errno(-err->error);
                }
                rb_free(&rb);
                if_cache_free(&ifcache);
                close(fd);
                return rc;
            }
            if (nlh->nlmsg_type != expect_type) continue;

            uint8_t fixed[128];
            const uint8_t *rec_ptr = NULL;
            size_t rec_len = 0;

            if (kind == DUMP_ROUTES) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct rtmsg)) {
                    const struct rtmsg *rtm = (const struct rtmsg *)NLMSG_DATA(nlh);
                    if ((af == AF_UNSPEC || rtm->rtm_family == af) &&
                        (rtm->rtm_family == AF_INET || rtm->rtm_family == AF_INET6)) {
                        encode_route_msg_var(nlh, &ifcache, &rb);
                        if (!rb.oom) { rec_ptr = rb.data; rec_len = rb.len; }
                    }
                }
            } else if (kind == DUMP_LINKS) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ifinfomsg)) {
                    encode_link_msg_var(nlh, &rb);
                    if (!rb.oom) { rec_ptr = rb.data; rec_len = rb.len; }
                }
            } else if (kind == DUMP_ADDRS) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ifaddrmsg) &&
                    encode_addr_msg(nlh, af, fixed)) {
                    rec_ptr = fixed; rec_len = BLOOD_NL_ADDR_REC_LEN;
                }
            } else if (kind == DUMP_NEIGHS) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ndmsg) &&
                    encode_neigh_msg(nlh, af, fixed)) {
                    rec_ptr = fixed; rec_len = BLOOD_NL_NEIGH_REC_LEN;
                }
            } else if (kind == DUMP_RULES) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct fib_rule_hdr) &&
                    encode_rule_msg(nlh, af, fixed)) {
                    rec_ptr = fixed; rec_len = BLOOD_NL_RULE_REC_LEN;
                }
#ifdef RTM_GETNEXTHOP
            } else if (kind == DUMP_NEXTHOPS) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct nhmsg) &&
                    encode_nexthop_msg_var(nlh, af, &rb) && !rb.oom) {
                    rec_ptr = rb.data; rec_len = rb.len;
                }
#endif
            }

            if (rb.oom) {
                rb_free(&rb);
                if_cache_free(&ifcache);
                close(fd);
                return ENOMEM;
            }
            if (rec_ptr != NULL && rec_len > 0) {
                needed += rec_len;
                if (out_buf && written + rec_len <= out_buf_len) {
                    memcpy(out_buf + written, rec_ptr, rec_len);
                    written += rec_len;
                    count++;
                }
            }
        }
    }

    rb_free(&rb);
    if_cache_free(&ifcache);
    close(fd);
    *out_count = count;
    *out_needed = needed;
    if (interrupted) return BLOOD_NL_ERR_DUMP_INTR;
    if (needed > out_buf_len) return BLOOD_NL_ERR_TOO_SMALL;
    return BLOOD_NL_OK;
}

int32_t blood_nl_list_routes(uint8_t family, uint8_t *out_buf, size_t out_buf_len, uint32_t *out_count, uint64_t *out_needed) {
    return run_dump(DUMP_ROUTES, family, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_links(uint8_t *out_buf, size_t out_buf_len, uint32_t *out_count, uint64_t *out_needed) {
    return run_dump(DUMP_LINKS, BLOOD_NL_FAM_UNSPEC, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_addrs(uint8_t family, uint8_t *out_buf, size_t out_buf_len, uint32_t *out_count, uint64_t *out_needed) {
    return run_dump(DUMP_ADDRS, family, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_neighbors(uint8_t family, uint8_t *out_buf, size_t out_buf_len, uint32_t *out_count, uint64_t *out_needed) {
    return run_dump(DUMP_NEIGHS, family, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_rules(uint8_t family, uint8_t *out_buf, size_t out_buf_len, uint32_t *out_count, uint64_t *out_needed) {
    return run_dump(DUMP_RULES, family, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_nexthops(uint8_t family, uint8_t *out_buf, size_t out_buf_len, uint32_t *out_count, uint64_t *out_needed) {
    return run_dump(DUMP_NEXTHOPS, family, out_buf, out_buf_len, out_count, out_needed);
}

/* RouteSpec binary layout (header = 100 bytes + nh_count * 40 bytes):
 * [0..16] dst, [16..32] gw, [32..48] pref_src, [48..64] via
 * [64..68] oif_index, [68..72] table, [72..76] priority, [76..80] mtu,
 * [80..84] flags, [84..88] nh_id,
 * [88] family, [89] has_dst, [90] dst_len, [91] has_gw,
 * [92] has_pref_src, [93] via_fam, [94] protocol, [95] scope,
 * [96] kind, [97] pad, [98..100] nh_count.
 * Each nexthop (40B): [0] gw_fam, [1] via_fam, [2] nh_flags, [3] pad,
 * [4..6] weight, [6..8] pad, [8..12] oif_index, [12..28] gw, [28..44] via => 44B! */
int32_t blood_nl_route_modify(
    int32_t is_delete,
    int32_t replace,
    const uint8_t *spec_buf,
    size_t spec_len
) {
    if (!spec_buf || spec_len < 100u) return BLOOD_NL_ERR_INVAL;

    uint8_t fam = spec_buf[88];
    uint8_t af = family_to_af(fam);
    if (af != AF_INET && af != AF_INET6) return BLOOD_NL_ERR_INVAL;
    size_t addr_len = (af == AF_INET) ? 4u : 16u;

    uint32_t oif_index = get_u32_le(spec_buf + 64);
    uint32_t table = get_u32_le(spec_buf + 68);
    uint32_t priority = get_u32_le(spec_buf + 72);
    uint32_t mtu = get_u32_le(spec_buf + 76);
    uint32_t flags = get_u32_le(spec_buf + 80);
    uint32_t nh_id = get_u32_le(spec_buf + 84);
    uint8_t has_dst = spec_buf[89];
    uint8_t dst_len = spec_buf[90];
    uint8_t has_gw = spec_buf[91];
    uint8_t has_pref_src = spec_buf[92];
    uint8_t via_fam = spec_buf[93];
    uint8_t protocol = spec_buf[94];
    uint8_t scope = spec_buf[95];
    uint8_t kind = spec_buf[96];
    uint16_t nh_count = get_u16_le(spec_buf + 98);

    if (spec_len < 100u + (size_t)nh_count * 44u) return BLOOD_NL_ERR_INVAL;

    union {
        struct nlmsghdr nlh;
        uint8_t raw[4096];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nlh.nlmsg_type = is_delete ? RTM_DELROUTE : RTM_NEWROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
        (is_delete ? 0u : (NLM_F_CREATE | (replace ? NLM_F_REPLACE : NLM_F_EXCL)));
    req.nlh.nlmsg_seq = seq;

    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(&req.nlh);
    rtm->rtm_family = af;
    rtm->rtm_dst_len = dst_len;
    rtm->rtm_table = (table < 256u) ? (uint8_t)table : RT_TABLE_UNSPEC;
    rtm->rtm_protocol = protocol ? protocol : RTPROT_STATIC;
    rtm->rtm_scope = scope;
    rtm->rtm_type = kind ? kind : RTN_UNICAST;
    rtm->rtm_flags = flags;

    if (table >= 256u) {
        if (append_rta(&req.nlh, sizeof(req.raw), RTA_TABLE, &table, sizeof(table)) < 0) return BLOOD_NL_ERR_INVAL;
    }
    if (has_dst && dst_len > 0) {
        if (append_rta(&req.nlh, sizeof(req.raw), RTA_DST, spec_buf + 0, addr_len) < 0) return BLOOD_NL_ERR_INVAL;
    }
    if (has_pref_src) {
        if (append_rta(&req.nlh, sizeof(req.raw), RTA_PREFSRC, spec_buf + 32, addr_len) < 0) return BLOOD_NL_ERR_INVAL;
    }
    if (priority != 0u) {
        if (append_rta(&req.nlh, sizeof(req.raw), RTA_PRIORITY, &priority, sizeof(priority)) < 0) return BLOOD_NL_ERR_INVAL;
    }
    if (mtu != 0u) {
        _Alignas(struct rtattr) uint8_t mbuf[16];
        memset(mbuf, 0, sizeof(mbuf));
        struct rtattr *mrta = (struct rtattr *)mbuf;
        mrta->rta_type = RTAX_MTU;
        mrta->rta_len = (uint16_t)RTA_LENGTH(sizeof(uint32_t));
        memcpy(RTA_DATA(mrta), &mtu, sizeof(uint32_t));
        if (append_rta(&req.nlh, sizeof(req.raw), RTA_METRICS | NLA_F_NESTED, mbuf, mrta->rta_len) < 0) {
            return BLOOD_NL_ERR_INVAL;
        }
    }
    if (nh_id != 0u) {
        if (append_rta(&req.nlh, sizeof(req.raw), RTA_NH_ID, &nh_id, sizeof(nh_id)) < 0) return BLOOD_NL_ERR_INVAL;
    }
    if (nh_count > 0u) {
        _Alignas(struct rtnexthop) uint8_t mpbuf[2048];
        memset(mpbuf, 0, sizeof(mpbuf));
        size_t mpoff = 0;
        for (uint16_t i = 0; i < nh_count; ++i) {
            const uint8_t *p = spec_buf + 100u + (size_t)i * 44u;
            uint8_t gw_f = p[0], via_f = p[1], nh_fl = p[2];
            uint16_t weight = get_u16_le(p + 4);
            uint32_t nh_oif = get_u32_le(p + 8);
            if (weight > 256u) return BLOOD_NL_ERR_INVAL;
            if (mpoff + sizeof(struct rtnexthop) + 48u > sizeof(mpbuf)) return BLOOD_NL_ERR_INVAL;
            struct rtnexthop *nh = (struct rtnexthop *)(mpbuf + mpoff);
            nh->rtnh_flags = nh_fl;
            nh->rtnh_hops = (weight > 0u) ? (uint8_t)(weight - 1u) : 0u;
            nh->rtnh_ifindex = (int)nh_oif;
            size_t len = sizeof(struct rtnexthop);
            if (gw_f == fam) {
                struct rtattr *a = (struct rtattr *)(mpbuf + mpoff + len);
                a->rta_type = RTA_GATEWAY;
                a->rta_len = (uint16_t)RTA_LENGTH(addr_len);
                memcpy(RTA_DATA(a), p + 12, addr_len);
                len += RTA_ALIGN(a->rta_len);
            } else if (via_f == BLOOD_NL_FAM_V4 || via_f == BLOOD_NL_FAM_V6) {
                size_t vlen = (via_f == BLOOD_NL_FAM_V4) ? 4u : 16u;
                uint8_t vbuf[20];
                memset(vbuf, 0, sizeof(vbuf));
                uint16_t vaf = (via_f == BLOOD_NL_FAM_V4) ? AF_INET : AF_INET6;
                memcpy(vbuf, &vaf, 2u);
                memcpy(vbuf + 2u, p + 28, vlen);
                struct rtattr *a = (struct rtattr *)(mpbuf + mpoff + len);
                a->rta_type = RTA_VIA;
                a->rta_len = (uint16_t)RTA_LENGTH(2u + vlen);
                memcpy(RTA_DATA(a), vbuf, 2u + vlen);
                len += RTA_ALIGN(a->rta_len);
            }
            nh->rtnh_len = (unsigned short)len;
            mpoff += RTNH_ALIGN(len);
        }
        if (append_rta(&req.nlh, sizeof(req.raw), RTA_MULTIPATH, mpbuf, mpoff) < 0) return BLOOD_NL_ERR_INVAL;
    } else if (nh_id == 0u) {
        if (oif_index != 0u) {
            if (append_rta(&req.nlh, sizeof(req.raw), RTA_OIF, &oif_index, sizeof(oif_index)) < 0) return BLOOD_NL_ERR_INVAL;
        }
        if (has_gw) {
            if (append_rta(&req.nlh, sizeof(req.raw), RTA_GATEWAY, spec_buf + 16, addr_len) < 0) return BLOOD_NL_ERR_INVAL;
        } else if (via_fam == BLOOD_NL_FAM_V4 || via_fam == BLOOD_NL_FAM_V6) {
            size_t vlen = (via_fam == BLOOD_NL_FAM_V4) ? 4u : 16u;
            uint8_t vbuf[20];
            uint16_t vaf = (via_fam == BLOOD_NL_FAM_V4) ? AF_INET : AF_INET6;
            memcpy(vbuf, &vaf, 2u);
            memcpy(vbuf + 2u, spec_buf + 48, vlen);
            if (append_rta(&req.nlh, sizeof(req.raw), RTA_VIA, vbuf, 2u + vlen) < 0) return BLOOD_NL_ERR_INVAL;
        }
    }

    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);
    int32_t rc = send_and_expect_ack(fd, &req.nlh, seq);
    close(fd);
    return rc;
}

int32_t blood_nl_addr_modify(
    int32_t is_delete,
    int32_t replace,
    uint32_t if_index,
    uint8_t family,
    uint8_t prefix_len,
    const uint8_t *ip_ptr,
    size_t ip_len
) {
    uint8_t af = family_to_af(family);
    size_t need = (af == AF_INET) ? 4u : ((af == AF_INET6) ? 16u : 0u);
    if (need == 0u || !ip_ptr || ip_len < need || if_index == 0u) return BLOOD_NL_ERR_INVAL;

    union {
        struct nlmsghdr nlh;
        uint8_t raw[256];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    req.nlh.nlmsg_type = is_delete ? RTM_DELADDR : RTM_NEWADDR;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
        (is_delete ? 0u : (NLM_F_CREATE | (replace ? NLM_F_REPLACE : NLM_F_EXCL)));
    req.nlh.nlmsg_seq = seq;

    struct ifaddrmsg *ifa = (struct ifaddrmsg *)NLMSG_DATA(&req.nlh);
    ifa->ifa_family = af;
    ifa->ifa_prefixlen = prefix_len;
    ifa->ifa_index = if_index;

    (void)append_rta(&req.nlh, sizeof(req.raw), IFA_LOCAL, ip_ptr, need);
    (void)append_rta(&req.nlh, sizeof(req.raw), IFA_ADDRESS, ip_ptr, need);

    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);
    int32_t rc = send_and_expect_ack(fd, &req.nlh, seq);
    close(fd);
    return rc;
}

int32_t blood_nl_link_set_up(uint32_t if_index, int32_t up) {
    if (if_index == 0u) return BLOOD_NL_ERR_INVAL;
    union {
        struct nlmsghdr nlh;
        uint8_t raw[128];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nlh.nlmsg_type = RTM_NEWLINK;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nlh.nlmsg_seq = seq;

    struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(&req.nlh);
    ifi->ifi_family = AF_UNSPEC;
    ifi->ifi_index = (int)if_index;
    ifi->ifi_change = IFF_UP;
    ifi->ifi_flags = up ? IFF_UP : 0u;

    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);
    int32_t rc = send_and_expect_ack(fd, &req.nlh, seq);
    close(fd);
    return rc;
}

int32_t blood_nl_link_set_mtu(uint32_t if_index, uint32_t mtu) {
    if (if_index == 0u || mtu < 68u) return BLOOD_NL_ERR_INVAL;
    union {
        struct nlmsghdr nlh;
        uint8_t raw[128];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nlh.nlmsg_type = RTM_NEWLINK;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nlh.nlmsg_seq = seq;

    struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(&req.nlh);
    ifi->ifi_family = AF_UNSPEC;
    ifi->ifi_index = (int)if_index;
    (void)append_rta(&req.nlh, sizeof(req.raw), IFLA_MTU, &mtu, sizeof(mtu));

    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);
    int32_t rc = send_and_expect_ack(fd, &req.nlh, seq);
    close(fd);
    return rc;
}

int32_t blood_nl_neigh_modify(
    int32_t is_delete,
    int32_t replace,
    int32_t permanent,
    uint32_t if_index,
    uint8_t family,
    const uint8_t *ip_ptr,
    size_t ip_len,
    const uint8_t *mac_ptr,
    size_t mac_len
) {
    uint8_t af = family_to_af(family);
    size_t need = (af == AF_INET) ? 4u : ((af == AF_INET6) ? 16u : 0u);
    if (need == 0u || !ip_ptr || ip_len < need || if_index == 0u) return BLOOD_NL_ERR_INVAL;
    if (!is_delete && (!mac_ptr || mac_len < 6u)) return BLOOD_NL_ERR_INVAL;

    union {
        struct nlmsghdr nlh;
        uint8_t raw[256];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.nlh.nlmsg_type = is_delete ? RTM_DELNEIGH : RTM_NEWNEIGH;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
        (is_delete ? 0u : (NLM_F_CREATE | (replace ? NLM_F_REPLACE : NLM_F_EXCL)));
    req.nlh.nlmsg_seq = seq;

    struct ndmsg *ndm = (struct ndmsg *)NLMSG_DATA(&req.nlh);
    ndm->ndm_family = af;
    ndm->ndm_ifindex = (int)if_index;
    ndm->ndm_state = is_delete ? 0u : (permanent ? NUD_PERMANENT : NUD_REACHABLE);

    (void)append_rta(&req.nlh, sizeof(req.raw), NDA_DST, ip_ptr, need);
    if (!is_delete && mac_ptr && mac_len >= 6u) {
        (void)append_rta(&req.nlh, sizeof(req.raw), NDA_LLADDR, mac_ptr, 6u);
    }

    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);
    int32_t rc = send_and_expect_ack(fd, &req.nlh, seq);
    close(fd);
    return rc;
}

int32_t blood_nl_rule_modify(
    int32_t is_delete,
    const uint8_t *rule_rec,
    size_t rule_rec_len
) {
    if (!rule_rec || rule_rec_len < BLOOD_NL_RULE_REC_LEN) return BLOOD_NL_ERR_INVAL;
    uint8_t af = family_to_af(rule_rec[56]);
    size_t addr_len = (af == AF_INET) ? 4u : ((af == AF_INET6) ? 16u : 0u);
    if (addr_len == 0u) return BLOOD_NL_ERR_INVAL;

    uint32_t priority = get_u32_le(rule_rec + 32);
    uint32_t table = get_u32_le(rule_rec + 36);
    uint32_t fwmark = get_u32_le(rule_rec + 40);
    uint32_t fwmask = get_u32_le(rule_rec + 44);
    uint16_t sport_start = get_u16_le(rule_rec + 48);
    uint16_t sport_end = get_u16_le(rule_rec + 50);
    uint16_t dport_start = get_u16_le(rule_rec + 52);
    uint16_t dport_end = get_u16_le(rule_rec + 54);
    uint8_t has_src = rule_rec[57];
    uint8_t src_len = rule_rec[58];
    uint8_t has_dst = rule_rec[59];
    uint8_t dst_len = rule_rec[60];
    uint8_t action = rule_rec[61];
    uint8_t dscp = rule_rec[62];
    uint8_t ip_proto = rule_rec[63];
    uint8_t l3mdev = rule_rec[64];
    uint8_t invert = rule_rec[65];
    uint8_t iif_len = rule_rec[66];
    uint8_t oif_len = rule_rec[67];
    if (iif_len > 15u || oif_len > 15u) return BLOOD_NL_ERR_INVAL;

    union {
        struct nlmsghdr nlh;
        uint8_t raw[512];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
    req.nlh.nlmsg_type = is_delete ? RTM_DELRULE : RTM_NEWRULE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (is_delete ? 0u : (NLM_F_CREATE | NLM_F_EXCL));
    req.nlh.nlmsg_seq = seq;

    struct fib_rule_hdr *frh = (struct fib_rule_hdr *)NLMSG_DATA(&req.nlh);
    frh->family = af;
    frh->src_len = src_len;
    frh->dst_len = dst_len;
    frh->tos = (uint8_t)((dscp & 0x3fu) << 2);
    frh->table = (table < 256u) ? (uint8_t)table : RT_TABLE_UNSPEC;
    frh->action = action ? action : FR_ACT_TO_TBL;
    frh->flags = invert ? FIB_RULE_INVERT : 0u;

    if (table >= 256u) (void)append_rta(&req.nlh, sizeof(req.raw), FRA_TABLE, &table, sizeof(table));
    if (priority != 0u) (void)append_rta(&req.nlh, sizeof(req.raw), FRA_PRIORITY, &priority, sizeof(priority));
    if (has_src && src_len > 0) (void)append_rta(&req.nlh, sizeof(req.raw), FRA_SRC, rule_rec + 0, addr_len);
    if (has_dst && dst_len > 0) (void)append_rta(&req.nlh, sizeof(req.raw), FRA_DST, rule_rec + 16, addr_len);
    if (fwmark != 0u || fwmask != 0u) {
        (void)append_rta(&req.nlh, sizeof(req.raw), FRA_FWMARK, &fwmark, sizeof(fwmark));
        if (fwmask != 0u) (void)append_rta(&req.nlh, sizeof(req.raw), FRA_FWMASK, &fwmask, sizeof(fwmask));
    }
    if (iif_len > 0u) {
        char buf[16];
        memcpy(buf, rule_rec + 68, iif_len);
        buf[iif_len] = '\0';
        (void)append_rta(&req.nlh, sizeof(req.raw), FRA_IIFNAME, buf, (size_t)iif_len + 1u);
    }
    if (oif_len > 0u) {
        char buf[16];
        memcpy(buf, rule_rec + 84, oif_len);
        buf[oif_len] = '\0';
        (void)append_rta(&req.nlh, sizeof(req.raw), FRA_OIFNAME, buf, (size_t)oif_len + 1u);
    }
    if (ip_proto != 0u) (void)append_rta(&req.nlh, sizeof(req.raw), FRA_IP_PROTO, &ip_proto, sizeof(ip_proto));
    if (sport_start != 0u || sport_end != 0u) {
        struct fib_rule_port_range pr = { sport_start, sport_end ? sport_end : sport_start };
        (void)append_rta(&req.nlh, sizeof(req.raw), FRA_SPORT_RANGE, &pr, sizeof(pr));
    }
    if (dport_start != 0u || dport_end != 0u) {
        struct fib_rule_port_range pr = { dport_start, dport_end ? dport_end : dport_start };
        (void)append_rta(&req.nlh, sizeof(req.raw), FRA_DPORT_RANGE, &pr, sizeof(pr));
    }
    if (l3mdev != 0u) {
        uint8_t one = 1u;
        (void)append_rta(&req.nlh, sizeof(req.raw), FRA_L3MDEV, &one, sizeof(one));
    }

    int fd = open_netlink_socket(0u, 0);
    if (fd < 0) return map_errno(errno);
    int32_t rc = send_and_expect_ack(fd, &req.nlh, seq);
    close(fd);
    return rc;
}

/* Multicast event monitor */
typedef struct {
    int fd;
    uint8_t rxbuf[32768];
    size_t  rx_len;
    size_t  rx_off;
} nl_monitor_t;

int32_t blood_nl_monitor_open(uint32_t groups, int64_t *out_handle, int32_t *out_fd) {
    if (!out_handle || !out_fd) return BLOOD_NL_ERR_INVAL;
    int fd = open_netlink_socket(groups, 1);
    if (fd < 0) return map_errno(errno);
    nl_monitor_t *m = (nl_monitor_t *)calloc(1, sizeof(*m));
    if (!m) {
        close(fd);
        return ENOMEM;
    }
    m->fd = fd;
    *out_handle = (int64_t)(intptr_t)m;
    *out_fd = fd;
    return BLOOD_NL_OK;
}

int32_t blood_nl_monitor_wait(int64_t handle, int32_t timeout_ms, int32_t *out_ready) {
    if (!handle || !out_ready) return BLOOD_NL_ERR_INVAL;
    nl_monitor_t *m = (nl_monitor_t *)(intptr_t)handle;
    if (m->rx_off < m->rx_len) {
        *out_ready = 1;
        return BLOOD_NL_OK;
    }
    *out_ready = 0;
    int64_t deadline = (timeout_ms >= 0) ? (mono_ns() + (int64_t)timeout_ms * 1000000LL) : -1;
    for (;;) {
        int wait_ms = timeout_ms;
        if (deadline >= 0) {
            int64_t rem = deadline - mono_ns();
            if (rem <= 0) wait_ms = 0;
            else {
                int64_t ms = (rem + 999999LL) / 1000000LL;
                wait_ms = (ms > INT32_MAX) ? INT32_MAX : (int)ms;
            }
        }
        struct pollfd pfd;
        pfd.fd = m->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, wait_ms);
        if (rc > 0) { *out_ready = 1; return BLOOD_NL_OK; }
        if (rc == 0) { *out_ready = 0; return BLOOD_NL_OK; }
        if (errno != EINTR) return map_errno(errno);
        if (deadline >= 0 && mono_ns() >= deadline) { *out_ready = 0; return BLOOD_NL_OK; }
    }
}

int32_t blood_nl_monitor_recv(
    int64_t handle,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint16_t *out_event_kind,
    uint64_t *out_written
) {
    if (!handle || !out_buf || out_buf_len == 0u || !out_event_kind || !out_written) {
        return BLOOD_NL_ERR_INVAL;
    }
    nl_monitor_t *m = (nl_monitor_t *)(intptr_t)handle;
    *out_event_kind = BLOOD_NL_EV_NONE;
    *out_written = 0;

    for (;;) {
        if (m->rx_off >= m->rx_len) {
            ssize_t n;
            do {
                n = recv(m->fd, m->rxbuf, sizeof(m->rxbuf), MSG_DONTWAIT);
            } while (n < 0 && errno == EINTR);
            if (n < 0) return (errno == EWOULDBLOCK || errno == EAGAIN) ? BLOOD_NL_ERR_AGAIN : map_errno(errno);
            if (n == 0) return BLOOD_NL_ERR_AGAIN;
            m->rx_len = (size_t)n;
            m->rx_off = 0;
        }

        size_t rem = m->rx_len - m->rx_off;
        const struct nlmsghdr *nlh = (const struct nlmsghdr *)(m->rxbuf + m->rx_off);
        if (!nlmsg_ok_sz(nlh, rem)) {
            m->rx_off = m->rx_len;
            continue;
        }
        size_t adv = NLMSG_ALIGN(nlh->nlmsg_len);
        size_t next_off = (adv == 0 || m->rx_off + adv > m->rx_len) ? m->rx_len : (m->rx_off + adv);

        uint16_t kind = BLOOD_NL_EV_NONE;
        uint8_t fixed[128];
        rec_buf_t rb;
        rb.data = NULL; rb.len = 0; rb.cap = 0; rb.oom = 0;
        const uint8_t *payload = NULL;
        size_t plen = 0;

        if ((nlh->nlmsg_type == RTM_NEWROUTE || nlh->nlmsg_type == RTM_DELROUTE) &&
            NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct rtmsg)) {
            const struct rtmsg *rtm = (const struct rtmsg *)NLMSG_DATA(nlh);
            if (rtm->rtm_family == AF_INET || rtm->rtm_family == AF_INET6) {
                rb_init(&rb, 256u);
                encode_route_msg_var(nlh, NULL, &rb);
                if (rb.oom) {
                    rb_free(&rb);
                    return ENOMEM;
                }
                kind = (nlh->nlmsg_type == RTM_NEWROUTE) ? BLOOD_NL_EV_NEW_ROUTE : BLOOD_NL_EV_DEL_ROUTE;
                payload = rb.data; plen = rb.len;
            }
        } else if ((nlh->nlmsg_type == RTM_NEWLINK || nlh->nlmsg_type == RTM_DELLINK) &&
                   NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ifinfomsg)) {
            rb_init(&rb, 256u);
            encode_link_msg_var(nlh, &rb);
            if (rb.oom) {
                rb_free(&rb);
                return ENOMEM;
            }
            kind = (nlh->nlmsg_type == RTM_NEWLINK) ? BLOOD_NL_EV_NEW_LINK : BLOOD_NL_EV_DEL_LINK;
            payload = rb.data; plen = rb.len;
        } else if ((nlh->nlmsg_type == RTM_NEWADDR || nlh->nlmsg_type == RTM_DELADDR) &&
                   NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ifaddrmsg)) {
            if (encode_addr_msg(nlh, AF_UNSPEC, fixed)) {
                kind = (nlh->nlmsg_type == RTM_NEWADDR) ? BLOOD_NL_EV_NEW_ADDR : BLOOD_NL_EV_DEL_ADDR;
                payload = fixed; plen = BLOOD_NL_ADDR_REC_LEN;
            }
        } else if ((nlh->nlmsg_type == RTM_NEWNEIGH || nlh->nlmsg_type == RTM_DELNEIGH) &&
                   NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ndmsg)) {
            if (encode_neigh_msg(nlh, AF_UNSPEC, fixed)) {
                kind = (nlh->nlmsg_type == RTM_NEWNEIGH) ? BLOOD_NL_EV_NEW_NEIGH : BLOOD_NL_EV_DEL_NEIGH;
                payload = fixed; plen = BLOOD_NL_NEIGH_REC_LEN;
            }
        } else if ((nlh->nlmsg_type == RTM_NEWRULE || nlh->nlmsg_type == RTM_DELRULE) &&
                   NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct fib_rule_hdr)) {
            if (encode_rule_msg(nlh, AF_UNSPEC, fixed)) {
                kind = (nlh->nlmsg_type == RTM_NEWRULE) ? BLOOD_NL_EV_NEW_RULE : BLOOD_NL_EV_DEL_RULE;
                payload = fixed; plen = BLOOD_NL_RULE_REC_LEN;
            }
        }

        if (kind == BLOOD_NL_EV_NONE || payload == NULL || plen == 0) {
            m->rx_off = next_off;
            rb_free(&rb);
            continue;
        }
        if (plen > out_buf_len) {
            /* Keep m->rx_off unchanged so the caller can retry with a larger buffer without dropping the event. */
            *out_written = (uint64_t)plen;
            rb_free(&rb);
            return BLOOD_NL_ERR_TOO_SMALL;
        }
        m->rx_off = next_off;
        memcpy(out_buf, payload, plen);
        *out_event_kind = kind;
        *out_written = (uint64_t)plen;
        rb_free(&rb);
        return BLOOD_NL_OK;
    }
}

int32_t blood_nl_monitor_close(int64_t handle) {
    if (!handle) return BLOOD_NL_OK;
    nl_monitor_t *m = (nl_monitor_t *)(intptr_t)handle;
    int fd = m->fd;
    free(m);
    if (fd >= 0 && close(fd) < 0) return map_errno(errno);
    return BLOOD_NL_OK;
}

int32_t blood_nl_if_index(const uint8_t *name_ptr, size_t name_len, uint32_t *out_index) {
    if (!name_ptr || name_len == 0 || name_len >= IF_NAMESIZE || !out_index) {
        return BLOOD_NL_ERR_INVAL;
    }
    for (size_t i = 0; i < name_len; ++i) {
        if (name_ptr[i] == 0) return BLOOD_NL_ERR_INVAL;
    }
    char name[IF_NAMESIZE];
    memcpy(name, name_ptr, name_len);
    name[name_len] = '\0';
    unsigned int idx = if_nametoindex(name);
    if (idx == 0u) return BLOOD_NL_ERR_NOT_FOUND;
    *out_index = (uint32_t)idx;
    return BLOOD_NL_OK;
}

int32_t blood_nl_if_name(uint32_t index, uint8_t *out_buf, size_t out_buf_len, uint64_t *out_written) {
    if (index == 0u || !out_buf || out_buf_len == 0u || !out_written) {
        return BLOOD_NL_ERR_INVAL;
    }
    char name[IF_NAMESIZE];
    memset(name, 0, sizeof(name));
    if (if_indextoname(index, name) == NULL) return BLOOD_NL_ERR_NOT_FOUND;
    size_t n = strnlen(name, IF_NAMESIZE - 1u);
    if (n > out_buf_len) return BLOOD_NL_ERR_TOO_SMALL;
    memcpy(out_buf, name, n);
    *out_written = (uint64_t)n;
    return BLOOD_NL_OK;
}
