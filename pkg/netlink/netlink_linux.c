/* Linux `NETLINK_ROUTE` shim for Blood `net.netlink`.
 *
 * Uses unprivileged read-only `AF_NETLINK` (`NETLINK_ROUTE`) sockets for
 * policy-aware `RTM_GETROUTE` lookups and full dumps of routes, links (with
 * 64-bit counters and master/VRF index), addresses, and ARP/NDP neighbors. */
#define _GNU_SOURCE

#include "netlink_abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static atomic_uint g_nl_seq = 1u;

static uint32_t next_seq(void) {
    uint32_t s = atomic_fetch_add_explicit(&g_nl_seq, 1u, memory_order_relaxed);
    return s == 0u ? 1u : s;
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

static int open_netlink_socket(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int rcvbuf = 262144;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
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

static void encode_route_msg(const struct nlmsghdr *nlh, uint8_t rec[BLOOD_NL_ROUTE_REC_LEN]) {
    memset(rec, 0, BLOOD_NL_ROUTE_REC_LEN);
    const struct rtmsg *rtm = (const struct rtmsg *)NLMSG_DATA(nlh);
    uint8_t fam = af_to_family(rtm->rtm_family);
    size_t addr_len = (rtm->rtm_family == AF_INET) ? 4u : ((rtm->rtm_family == AF_INET6) ? 16u : 0u);

    uint32_t oif_index = 0;
    uint32_t table = rtm->rtm_table;
    uint32_t priority = 0;
    uint32_t mtu = 0;
    uint8_t has_dst = 0;
    uint8_t has_gw = 0;
    uint8_t has_pref_src = 0;

    int rem = (int)RTM_PAYLOAD(nlh);
    for (const struct rtattr *rta = RTM_RTA(rtm); RTA_OK(rta, rem); rta = RTA_NEXT(rta, rem)) {
        size_t plen = RTA_PAYLOAD(rta);
        uint16_t rtype = rta->rta_type & ~NLA_F_NESTED;
        if (rtype == RTA_DST && addr_len > 0 && plen == addr_len) {
            memcpy(rec + 0, RTA_DATA(rta), addr_len);
            has_dst = 1;
        } else if (rtype == RTA_GATEWAY && addr_len > 0 && plen == addr_len) {
            memcpy(rec + 16, RTA_DATA(rta), addr_len);
            has_gw = 1;
        } else if (rtype == RTA_PREFSRC && addr_len > 0 && plen == addr_len) {
            memcpy(rec + 32, RTA_DATA(rta), addr_len);
            has_pref_src = 1;
        } else if (rtype == RTA_OIF && plen == sizeof(uint32_t)) {
            memcpy(&oif_index, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == RTA_TABLE && plen == sizeof(uint32_t)) {
            memcpy(&table, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == RTA_PRIORITY && plen == sizeof(uint32_t)) {
            memcpy(&priority, RTA_DATA(rta), sizeof(uint32_t));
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

    put_u32_le(rec + 48, oif_index);
    put_u32_le(rec + 52, table);
    put_u32_le(rec + 56, priority);
    put_u32_le(rec + 60, mtu);
    rec[64] = fam;
    rec[65] = has_dst;
    rec[66] = rtm->rtm_dst_len;
    rec[67] = has_gw;
    rec[68] = has_pref_src;
    rec[69] = rtm->rtm_protocol;
    rec[70] = rtm->rtm_scope;
    rec[71] = rtm->rtm_type;

    if (oif_index != 0u) {
        char ifname[IF_NAMESIZE];
        memset(ifname, 0, sizeof(ifname));
        if (if_indextoname(oif_index, ifname) != NULL) {
            size_t n = strnlen(ifname, 15u);
            memcpy(rec + 72, ifname, n);
        }
    }
}

static void encode_link_msg(const struct nlmsghdr *nlh, uint8_t rec[BLOOD_NL_LINK_REC_LEN]) {
    memset(rec, 0, BLOOD_NL_LINK_REC_LEN);
    const struct ifinfomsg *ifi = (const struct ifinfomsg *)NLMSG_DATA(nlh);

    uint32_t index = (uint32_t)ifi->ifi_index;
    uint32_t mtu = 0;
    uint32_t flags = ifi->ifi_flags;
    uint32_t master_index = 0;
    uint16_t if_type = ifi->ifi_type;
    uint8_t oper_state = 0;
    uint8_t has_mac = 0;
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
            size_t n = strnlen(s, plen < 15u ? plen : 15u);
            memcpy(rec + 26, s, n);
        } else if (rtype == IFLA_MTU && plen == sizeof(uint32_t)) {
            memcpy(&mtu, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == IFLA_MASTER && plen == sizeof(uint32_t)) {
            memcpy(&master_index, RTA_DATA(rta), sizeof(uint32_t));
        } else if (rtype == IFLA_OPERSTATE && plen == sizeof(uint8_t)) {
            memcpy(&oper_state, RTA_DATA(rta), sizeof(uint8_t));
        } else if (rtype == IFLA_ADDRESS && plen == 6u) {
            memcpy(rec + 20, RTA_DATA(rta), 6u);
            has_mac = 1;
        } else if (rtype == IFLA_STATS64 && plen >= sizeof(struct rtnl_link_stats64)) {
            struct rtnl_link_stats64 st;
            memcpy(&st, RTA_DATA(rta), sizeof(st));
            rx_bytes = st.rx_bytes;
            tx_bytes = st.tx_bytes;
            rx_packets = st.rx_packets;
            tx_packets = st.tx_packets;
            rx_errors = st.rx_errors;
            tx_errors = st.tx_errors;
            rx_dropped = st.rx_dropped;
            tx_dropped = st.tx_dropped;
        } else if (rtype == IFLA_STATS && plen >= sizeof(struct rtnl_link_stats) && rx_packets == 0 && tx_packets == 0) {
            struct rtnl_link_stats st;
            memcpy(&st, RTA_DATA(rta), sizeof(st));
            rx_bytes = st.rx_bytes;
            tx_bytes = st.tx_bytes;
            rx_packets = st.rx_packets;
            tx_packets = st.tx_packets;
            rx_errors = st.rx_errors;
            tx_errors = st.tx_errors;
            rx_dropped = st.rx_dropped;
            tx_dropped = st.tx_dropped;
        }
    }

    put_u32_le(rec + 0, index);
    put_u32_le(rec + 4, mtu);
    put_u32_le(rec + 8, flags);
    put_u32_le(rec + 12, master_index);
    put_u16_le(rec + 16, if_type);
    rec[18] = oper_state;
    rec[19] = has_mac;
    put_u64_le(rec + 48, rx_bytes);
    put_u64_le(rec + 56, tx_bytes);
    put_u64_le(rec + 64, rx_packets);
    put_u64_le(rec + 72, tx_packets);
    put_u64_le(rec + 80, rx_errors);
    put_u64_le(rec + 88, tx_errors);
    put_u64_le(rec + 96, rx_dropped);
    put_u64_le(rec + 104, tx_dropped);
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

int32_t blood_nl_route_lookup(
    const blood_nl_route_query_t *query,
    uint8_t *out_rec,
    size_t out_rec_len
) {
    if (!query || !out_rec || out_rec_len < BLOOD_NL_ROUTE_REC_LEN) {
        return BLOOD_NL_ERR_INVAL;
    }
    uint8_t af = family_to_af(query->family);
    if (af != AF_INET && af != AF_INET6) return BLOOD_NL_ERR_INVAL;
    size_t addr_len = (af == AF_INET) ? 4u : 16u;

    int fd = open_netlink_socket();
    if (fd < 0) return map_errno(errno);

    union {
        struct nlmsghdr nlh;
        uint8_t raw[256];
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

    if (append_rta(&req.nlh, sizeof(req.raw), RTA_DST, query->dst_ip, addr_len) < 0) {
        close(fd);
        return BLOOD_NL_ERR_INVAL;
    }
    if (query->oif_index != 0u) {
        uint32_t oif = query->oif_index;
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_OIF, &oif, sizeof(oif));
    }
    if (query->ip_proto != 0u) {
        uint8_t proto = query->ip_proto;
        (void)append_rta(&req.nlh, sizeof(req.raw), RTA_IP_PROTO, &proto, sizeof(proto));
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

    _Alignas(struct nlmsghdr) uint8_t buf[8192];
    ssize_t n;
    do {
        n = recv(fd, buf, sizeof(buf), 0);
    } while (n < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (n < 0) return map_errno(saved);

    int rem = (int)n;
    for (const struct nlmsghdr *nlh = (const struct nlmsghdr *)buf;
         NLMSG_OK(nlh, rem);
         nlh = NLMSG_NEXT(nlh, rem)) {
        if (nlh->nlmsg_seq != seq) continue;
        if (nlh->nlmsg_type == NLMSG_ERROR) {
            if (NLMSG_PAYLOAD(nlh, 0) < sizeof(struct nlmsgerr)) return BLOOD_NL_ERR_PROTO;
            const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nlh);
            if (err->error == 0) continue;
            return map_errno(-err->error);
        }
        if (nlh->nlmsg_type == RTM_NEWROUTE && NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct rtmsg)) {
            encode_route_msg(nlh, out_rec);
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
    int fd = open_netlink_socket();
    if (fd < 0) return map_errno(errno);

    union {
        struct nlmsghdr nlh;
        uint8_t raw[128];
    } req;
    memset(&req, 0, sizeof(req));

    uint32_t seq = next_seq();
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = seq;

    size_t rec_len = 0;
    uint16_t expect_type = 0;
    if (kind == DUMP_ROUTES) {
        req.nlh.nlmsg_type = RTM_GETROUTE;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
        ((struct rtmsg *)NLMSG_DATA(&req.nlh))->rtm_family = af;
        rec_len = BLOOD_NL_ROUTE_REC_LEN;
        expect_type = RTM_NEWROUTE;
    } else if (kind == DUMP_LINKS) {
        req.nlh.nlmsg_type = RTM_GETLINK;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
        ((struct ifinfomsg *)NLMSG_DATA(&req.nlh))->ifi_family = AF_UNSPEC;
        rec_len = BLOOD_NL_LINK_REC_LEN;
        expect_type = RTM_NEWLINK;
    } else if (kind == DUMP_ADDRS) {
        req.nlh.nlmsg_type = RTM_GETADDR;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
        ((struct ifaddrmsg *)NLMSG_DATA(&req.nlh))->ifa_family = af;
        rec_len = BLOOD_NL_ADDR_REC_LEN;
        expect_type = RTM_NEWADDR;
    } else {
        req.nlh.nlmsg_type = RTM_GETNEIGH;
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
        ((struct ndmsg *)NLMSG_DATA(&req.nlh))->ndm_family = af;
        rec_len = BLOOD_NL_NEIGH_REC_LEN;
        expect_type = RTM_NEWNEIGH;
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

    _Alignas(struct nlmsghdr) uint8_t rxbuf[32768];
    uint32_t count = 0;
    uint64_t needed = 0;
    size_t written = 0;
    int done = 0;

    while (!done) {
        ssize_t n;
        do {
            n = recv(fd, rxbuf, sizeof(rxbuf), 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            int saved = errno;
            close(fd);
            return map_errno(saved);
        }
        if (n == 0) break;

        int rem = (int)n;
        for (const struct nlmsghdr *nlh = (const struct nlmsghdr *)rxbuf;
             NLMSG_OK(nlh, rem);
             nlh = NLMSG_NEXT(nlh, rem)) {
            if (nlh->nlmsg_seq != seq) continue;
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
                close(fd);
                return rc;
            }
            if (nlh->nlmsg_type != expect_type) continue;

            uint8_t tmp[128];
            int ok = 0;
            if (kind == DUMP_ROUTES) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct rtmsg)) {
                    const struct rtmsg *rtm = (const struct rtmsg *)NLMSG_DATA(nlh);
                    if ((af == AF_UNSPEC || rtm->rtm_family == af) &&
                        (rtm->rtm_family == AF_INET || rtm->rtm_family == AF_INET6)) {
                        encode_route_msg(nlh, tmp);
                        ok = 1;
                    }
                }
            } else if (kind == DUMP_LINKS) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ifinfomsg)) {
                    encode_link_msg(nlh, tmp);
                    ok = 1;
                }
            } else if (kind == DUMP_ADDRS) {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ifaddrmsg)) {
                    ok = encode_addr_msg(nlh, af, tmp);
                }
            } else {
                if (NLMSG_PAYLOAD(nlh, 0) >= sizeof(struct ndmsg)) {
                    ok = encode_neigh_msg(nlh, af, tmp);
                }
            }

            if (ok) {
                needed += rec_len;
                if (out_buf && written + rec_len <= out_buf_len) {
                    memcpy(out_buf + written, tmp, rec_len);
                    written += rec_len;
                    count++;
                }
            }
        }
    }

    close(fd);
    *out_count = count;
    *out_needed = needed;
    if (needed > out_buf_len) return BLOOD_NL_ERR_TOO_SMALL;
    return BLOOD_NL_OK;
}

int32_t blood_nl_list_routes(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    return run_dump(DUMP_ROUTES, family, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_links(
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    return run_dump(DUMP_LINKS, BLOOD_NL_FAM_UNSPEC, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_addrs(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    return run_dump(DUMP_ADDRS, family, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_list_neighbors(
    uint8_t family,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint32_t *out_count,
    uint64_t *out_needed
) {
    return run_dump(DUMP_NEIGHS, family, out_buf, out_buf_len, out_count, out_needed);
}

int32_t blood_nl_if_index(
    const uint8_t *name_ptr,
    size_t name_len,
    uint32_t *out_index
) {
    if (!name_ptr || name_len == 0 || name_len >= IF_NAMESIZE || !out_index) {
        return BLOOD_NL_ERR_INVAL;
    }
    char name[IF_NAMESIZE];
    memcpy(name, name_ptr, name_len);
    name[name_len] = '\0';
    unsigned int idx = if_nametoindex(name);
    if (idx == 0u) return BLOOD_NL_ERR_NOT_FOUND;
    *out_index = (uint32_t)idx;
    return BLOOD_NL_OK;
}

int32_t blood_nl_if_name(
    uint32_t index,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_written
) {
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
