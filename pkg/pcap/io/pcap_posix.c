/* POSIX (Linux `AF_PACKET` + macOS `/dev/bpf*`) temporary C11 shim for `net.pcap.io`.
 *
 * TEMPORARY SHIM (GAP-NET-07): Isolated for removal once Blood's standard library exposes
 * raw Layer-2 packet capture & injection natively.
 *
 * Compiles cleanly with `-std=c11 -Wall -Wextra -O2` on both Linux and macOS. */
#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#elif defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "pcap_abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <net/if_arp.h>
#elif defined(__APPLE__)
#include <net/bpf.h>
#include <stdio.h>
#endif

#if defined(__linux__) || defined(__APPLE__)

typedef struct {
    int      fd;
    uint32_t snaplen;
    uint32_t linktype;
#if defined(__APPLE__)
    uint8_t *bpf_buf;
    size_t   bpf_buf_cap;
    size_t   bpf_buf_len;
    size_t   bpf_buf_off;
#endif
} blood_pcap_handle_t;

static blood_pcap_handle_t *handle_from_i64(int64_t handle) {
    if (handle <= 0) return NULL;
    return (blood_pcap_handle_t *)(intptr_t)handle;
}

static int32_t map_errno(int err) {
    switch (err) {
        case 0:             return BLOOD_PCAP_OK;
        case EPERM:
        case EACCES:        return BLOOD_PCAP_ERR_PERM;
        case ENODEV:
        case ENOENT:
        case ENXIO:         return BLOOD_PCAP_ERR_NOENT;
        case EINVAL:
        case EBADF:
        case ENAMETOOLONG:
        case EMSGSIZE:      return BLOOD_PCAP_ERR_INVAL;
        case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
        case EWOULDBLOCK:
#endif
        case ETIMEDOUT:     return BLOOD_PCAP_ERR_AGAIN;
        case ENOSYS:
        case ENOTSUP:
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
        case EOPNOTSUPP:
#endif
        case EAFNOSUPPORT:  return BLOOD_PCAP_ERR_NOSYS;
        case ENOMEM:
        case ENOBUFS:       return BLOOD_PCAP_ERR_NOMEM;
        case ENETDOWN:
#ifdef ENETRESET
        case ENETRESET:
#endif
            return BLOOD_PCAP_ERR_NETDOWN;
        default:
            return err > 0 ? -(1000 + err) : BLOOD_PCAP_ERR_INVAL;
    }
}

static int64_t mono_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int32_t validate_iface(const uint8_t *iface_ptr, size_t iface_len, char out_name[IFNAMSIZ]) {
    if (iface_ptr == NULL || iface_len == 0u || iface_len >= (size_t)IFNAMSIZ) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    for (size_t i = 0; i < iface_len; i++) {
        if (iface_ptr[i] == 0u) return BLOOD_PCAP_ERR_INVAL;
    }
    memset(out_name, 0, (size_t)IFNAMSIZ);
    memcpy(out_name, iface_ptr, iface_len);
    return BLOOD_PCAP_OK;
}

static int32_t wait_readable_until(int fd, int32_t timeout_ms, int64_t deadline_ms) {
    for (;;) {
        int wait_ms;
        if (timeout_ms < 0) {
            wait_ms = -1;
        } else if (timeout_ms == 0) {
            wait_ms = 0;
        } else {
            int64_t rem = deadline_ms - mono_ms_now();
            if (rem <= 0) return BLOOD_PCAP_ERR_AGAIN;
            wait_ms = rem > (int64_t)INT_MAX ? INT_MAX : (int)rem;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc > 0) {
            if ((pfd.revents & POLLNVAL) != 0) return BLOOD_PCAP_ERR_INVAL;
            return BLOOD_PCAP_OK;
        }
        if (prc == 0) return BLOOD_PCAP_ERR_AGAIN;
        if (errno == EINTR) {
            if (timeout_ms == 0) return BLOOD_PCAP_ERR_AGAIN;
            continue;
        }
        return map_errno(errno);
    }
}

#endif /* defined(__linux__) || defined(__APPLE__) */

#if defined(__linux__)

static uint32_t linux_arphrd_to_linktype(unsigned short arphrd) {
    switch (arphrd) {
        case ARPHRD_ETHER:
        case ARPHRD_LOOPBACK:
            return 1u;   /* LINKTYPE_ETHERNET */
#ifdef ARPHRD_NONE
        case ARPHRD_NONE:
#endif
#ifdef ARPHRD_TUNNEL
        case ARPHRD_TUNNEL:
#endif
#ifdef ARPHRD_TUNNEL6
        case ARPHRD_TUNNEL6:
#endif
#ifdef ARPHRD_PPP
        case ARPHRD_PPP:
#endif
            return 101u; /* LINKTYPE_RAW */
#ifdef ARPHRD_IEEE80211
        case ARPHRD_IEEE80211:
            return 105u; /* LINKTYPE_IEEE802_11 */
#endif
#ifdef ARPHRD_IEEE80211_RADIOTAP
        case ARPHRD_IEEE80211_RADIOTAP:
            return 127u; /* LINKTYPE_IEEE802_11_RADIOTAP */
#endif
        default:
            return 1u;   /* LINKTYPE_ETHERNET */
    }
}

/* TEMPORARY SHIM (GAP-NET-07): Linux AF_PACKET open */
int32_t blood_pcap_open(
    const uint8_t *iface_ptr,
    size_t iface_len,
    uint32_t snaplen,
    uint8_t promisc,
    int64_t *out_handle
) {
    if (out_handle == NULL || snaplen == 0u || snaplen > BLOOD_PCAP_MAX_SNAPLEN) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    *out_handle = 0;

    char ifname[IFNAMSIZ];
    int32_t vrc = validate_iface(iface_ptr, iface_len, ifname);
    if (vrc != BLOOD_PCAP_OK) return vrc;

    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) return map_errno(errno);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, iface_len);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        int err = errno;
        close(fd);
        return map_errno(err);
    }
    int ifindex = ifr.ifr_ifindex;

    uint32_t linktype = 1u;
    struct ifreq hwifr;
    memset(&hwifr, 0, sizeof(hwifr));
    memcpy(hwifr.ifr_name, ifname, iface_len);
    if (ioctl(fd, SIOCGIFHWADDR, &hwifr) == 0) {
        linktype = linux_arphrd_to_linktype((unsigned short)hwifr.ifr_hwaddr.sa_family);
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    if (bind(fd, (const struct sockaddr *)&sll, sizeof(sll)) < 0) {
        int err = errno;
        close(fd);
        return map_errno(err);
    }

    int one = 1;
#ifdef SO_TIMESTAMPNS
    (void)setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &one, sizeof(one));
#elif defined(SO_TIMESTAMP)
    (void)setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &one, sizeof(one));
#else
    (void)one;
#endif

    if (promisc != 0u) {
        struct packet_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.mr_ifindex = ifindex;
        mreq.mr_type = PACKET_MR_PROMISC;
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
            int err = errno;
            close(fd);
            return map_errno(err);
        }
    }

    blood_pcap_handle_t *h = (blood_pcap_handle_t *)calloc(1u, sizeof(blood_pcap_handle_t));
    if (h == NULL) {
        close(fd);
        return BLOOD_PCAP_ERR_NOMEM;
    }
    h->fd = fd;
    h->snaplen = snaplen;
    h->linktype = linktype;
    *out_handle = (int64_t)(intptr_t)h;
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): Linux AF_PACKET recv with cumulative deadline and kernel timestamps */
int32_t blood_pcap_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL || out_meta == NULL || (buf_len > 0u && buf_ptr == NULL)) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    memset(out_meta, 0, sizeof(*out_meta));

    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;
    size_t max_cap = buf_len < (size_t)h->snaplen ? buf_len : (size_t)h->snaplen;

    for (;;) {
        int32_t wrc = wait_readable_until(h->fd, timeout_ms, deadline_ms);
        if (wrc != BLOOD_PCAP_OK) return wrc;

        struct iovec iov;
        iov.iov_base = buf_ptr;
        iov.iov_len = max_cap;

        union {
            struct cmsghdr align;
            uint8_t        raw[128];
        } cbuf;
        memset(&cbuf, 0, sizeof(cbuf));

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1u;
        msg.msg_control = cbuf.raw;
        msg.msg_controllen = sizeof(cbuf.raw);

        ssize_t n = recvmsg(h->fd, &msg, MSG_TRUNC | MSG_DONTWAIT);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return BLOOD_PCAP_ERR_AGAIN;
                continue;
            }
            if (err == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                || err == EWOULDBLOCK
#endif
            ) {
                if (timeout_ms == 0) return BLOOD_PCAP_ERR_AGAIN;
                if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return BLOOD_PCAP_ERR_AGAIN;
                continue;
            }
            return map_errno(err);
        }

        int has_ts = 0;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level != SOL_SOCKET) continue;
#ifdef SCM_TIMESTAMPNS
            if (cm->cmsg_type == SCM_TIMESTAMPNS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(struct timespec))) {
                struct timespec ts;
                memcpy(&ts, CMSG_DATA(cm), sizeof(ts));
                out_meta->ts_sec = ts.tv_sec >= 0 ? (uint64_t)ts.tv_sec : 0u;
                out_meta->ts_nsec = ts.tv_nsec >= 0 ? (uint32_t)ts.tv_nsec : 0u;
                has_ts = 1;
                break;
            }
#endif
#ifdef SCM_TIMESTAMP
            if (!has_ts && cm->cmsg_type == SCM_TIMESTAMP &&
                cm->cmsg_len >= CMSG_LEN(sizeof(struct timeval))) {
                struct timeval tv;
                memcpy(&tv, CMSG_DATA(cm), sizeof(tv));
                out_meta->ts_sec = tv.tv_sec >= 0 ? (uint64_t)tv.tv_sec : 0u;
                out_meta->ts_nsec = tv.tv_usec >= 0 ? (uint32_t)tv.tv_usec * 1000u : 0u;
                has_ts = 1;
            }
#endif
        }
#ifdef SIOCGSTAMPNS
        if (!has_ts) {
            struct timespec ts;
            if (ioctl(h->fd, SIOCGSTAMPNS, &ts) == 0) {
                out_meta->ts_sec = ts.tv_sec >= 0 ? (uint64_t)ts.tv_sec : 0u;
                out_meta->ts_nsec = ts.tv_nsec >= 0 ? (uint32_t)ts.tv_nsec : 0u;
                has_ts = 1;
            }
        }
#endif
        if (!has_ts) {
            struct timespec ts;
            if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
                out_meta->ts_sec = ts.tv_sec >= 0 ? (uint64_t)ts.tv_sec : 0u;
                out_meta->ts_nsec = ts.tv_nsec >= 0 ? (uint32_t)ts.tv_nsec : 0u;
            }
        }

        size_t orig = (size_t)n;
        size_t cap = orig > max_cap ? max_cap : orig;
        out_meta->orig_len = orig > (size_t)UINT32_MAX ? UINT32_MAX : (uint32_t)orig;
        out_meta->cap_len = (uint32_t)cap;
        return BLOOD_PCAP_OK;
    }
}

/* TEMPORARY SHIM (GAP-NET-07): Linux AF_PACKET raw L2 frame injection */
int32_t blood_pcap_inject(
    int64_t handle,
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint64_t *out_sent
) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL || frame_ptr == NULL || frame_len == 0u ||
        frame_len > BLOOD_PCAP_MAX_SNAPLEN || out_sent == NULL) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    ssize_t n;
    do {
        n = send(h->fd, frame_ptr, frame_len, flags);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return map_errno(errno);
    *out_sent = (uint64_t)n;
    return BLOOD_PCAP_OK;
}

#elif defined(__APPLE__)

static uint32_t apple_dlt_to_linktype(unsigned int dlt) {
    switch (dlt) {
        case DLT_NULL:             return 0u;   /* LINKTYPE_NULL */
        case DLT_EN10MB:           return 1u;   /* LINKTYPE_ETHERNET */
        case DLT_RAW:              return 101u; /* LINKTYPE_RAW (12 on macOS -> 101 PCAP) */
#ifdef DLT_IEEE802_11
        case DLT_IEEE802_11:       return 105u; /* LINKTYPE_IEEE802_11 */
#endif
#ifdef DLT_IEEE802_11_RADIO
        case DLT_IEEE802_11_RADIO: return 127u; /* LINKTYPE_IEEE802_11_RADIOTAP */
#endif
        default:                   return (uint32_t)dlt;
    }
}

/* TEMPORARY SHIM (GAP-NET-07): macOS /dev/bpf* open */
int32_t blood_pcap_open(
    const uint8_t *iface_ptr,
    size_t iface_len,
    uint32_t snaplen,
    uint8_t promisc,
    int64_t *out_handle
) {
    if (out_handle == NULL || snaplen == 0u || snaplen > BLOOD_PCAP_MAX_SNAPLEN) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    *out_handle = 0;

    char ifname[IFNAMSIZ];
    int32_t vrc = validate_iface(iface_ptr, iface_len, ifname);
    if (vrc != BLOOD_PCAP_OK) return vrc;

    int fd = -1;
    int last_err = ENOENT;
    for (int i = 0; i < 256; i++) {
        char dev[32];
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        fd = open(dev, O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0) break;
        last_err = errno;
        if (last_err == EBUSY) continue;
        if (last_err == EACCES || last_err == EPERM) return map_errno(last_err);
        if (last_err == ENOENT) break;
    }
    if (fd < 0) return map_errno(last_err);

    unsigned int req_blen = snaplen < 32768u ? 32768u : snaplen;
    (void)ioctl(fd, BIOCSBLEN, &req_blen);

    unsigned int blen = 0u;
    errno = 0;
    if (ioctl(fd, BIOCGBLEN, &blen) < 0 || blen == 0u) {
        int err = errno;
        close(fd);
        return map_errno(err ? err : EINVAL);
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, iface_len);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        int err = errno;
        close(fd);
        return map_errno(err);
    }

    unsigned int one = 1u;
    (void)ioctl(fd, BIOCIMMEDIATE, &one);
    (void)ioctl(fd, BIOCSHDRCMPLT, &one);

    if (promisc != 0u) {
        if (ioctl(fd, BIOCPROMISC, NULL) < 0) {
            int err = errno;
            close(fd);
            return map_errno(err);
        }
    }

    unsigned int dlt = DLT_EN10MB;
    (void)ioctl(fd, BIOCGDLT, &dlt);

    uint8_t *bpf_buf = (uint8_t *)malloc((size_t)blen);
    if (bpf_buf == NULL) {
        close(fd);
        return BLOOD_PCAP_ERR_NOMEM;
    }

    blood_pcap_handle_t *h = (blood_pcap_handle_t *)calloc(1u, sizeof(blood_pcap_handle_t));
    if (h == NULL) {
        free(bpf_buf);
        close(fd);
        return BLOOD_PCAP_ERR_NOMEM;
    }
    h->fd = fd;
    h->snaplen = snaplen;
    h->linktype = apple_dlt_to_linktype(dlt);
    h->bpf_buf = bpf_buf;
    h->bpf_buf_cap = (size_t)blen;
    h->bpf_buf_len = 0u;
    h->bpf_buf_off = 0u;
    *out_handle = (int64_t)(intptr_t)h;
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): macOS /dev/bpf* recv unframing one `struct bpf_hdr` per call */
int32_t blood_pcap_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL || out_meta == NULL || (buf_len > 0u && buf_ptr == NULL)) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    memset(out_meta, 0, sizeof(*out_meta));

    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;

    for (;;) {
        while (h->bpf_buf_off < h->bpf_buf_len) {
            size_t avail = h->bpf_buf_len - h->bpf_buf_off;
            if (avail < sizeof(struct bpf_hdr)) {
                h->bpf_buf_off = 0u;
                h->bpf_buf_len = 0u;
                break;
            }
            struct bpf_hdr bh;
            memcpy(&bh, h->bpf_buf + h->bpf_buf_off, sizeof(bh));
            size_t hdrlen = (size_t)bh.bh_hdrlen;
            size_t caplen = (size_t)bh.bh_caplen;
            if (hdrlen < sizeof(struct bpf_hdr) || hdrlen > avail || caplen > avail - hdrlen) {
                h->bpf_buf_off = 0u;
                h->bpf_buf_len = 0u;
                break;
            }
            size_t pkt_off = h->bpf_buf_off + hdrlen;
            size_t step = (size_t)BPF_WORDALIGN(hdrlen + caplen);
            if (step == 0u || step > avail) {
                h->bpf_buf_off = h->bpf_buf_len;
            } else {
                h->bpf_buf_off += step;
            }

            size_t copy_len = caplen;
            if (copy_len > (size_t)h->snaplen) copy_len = (size_t)h->snaplen;
            if (copy_len > buf_len) copy_len = buf_len;
            if (copy_len > 0u) {
                memcpy(buf_ptr, h->bpf_buf + pkt_off, copy_len);
            }
            out_meta->ts_sec = bh.bh_tstamp.tv_sec >= 0 ? (uint64_t)bh.bh_tstamp.tv_sec : 0u;
            out_meta->ts_nsec = bh.bh_tstamp.tv_usec >= 0 ? (uint32_t)bh.bh_tstamp.tv_usec * 1000u : 0u;
            out_meta->orig_len = (uint32_t)bh.bh_datalen;
            out_meta->cap_len = (uint32_t)copy_len;
            return BLOOD_PCAP_OK;
        }

        h->bpf_buf_off = 0u;
        h->bpf_buf_len = 0u;

        int32_t wrc = wait_readable_until(h->fd, timeout_ms, deadline_ms);
        if (wrc != BLOOD_PCAP_OK) return wrc;

        ssize_t n = read(h->fd, h->bpf_buf, h->bpf_buf_cap);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return BLOOD_PCAP_ERR_AGAIN;
                continue;
            }
            if (err == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                || err == EWOULDBLOCK
#endif
            ) {
                if (timeout_ms == 0) return BLOOD_PCAP_ERR_AGAIN;
                if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return BLOOD_PCAP_ERR_AGAIN;
                continue;
            }
            return map_errno(err);
        }
        if (n == 0) {
            if (timeout_ms == 0) return BLOOD_PCAP_ERR_AGAIN;
            if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return BLOOD_PCAP_ERR_AGAIN;
            continue;
        }
        h->bpf_buf_len = (size_t)n;
        h->bpf_buf_off = 0u;
    }
}

/* TEMPORARY SHIM (GAP-NET-07): macOS /dev/bpf* raw L2 frame injection */
int32_t blood_pcap_inject(
    int64_t handle,
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint64_t *out_sent
) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL || frame_ptr == NULL || frame_len == 0u ||
        frame_len > BLOOD_PCAP_MAX_SNAPLEN || out_sent == NULL) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    ssize_t n;
    do {
        n = write(h->fd, frame_ptr, frame_len);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return map_errno(errno);
    *out_sent = (uint64_t)n;
    return BLOOD_PCAP_OK;
}

#endif /* __linux__ / __APPLE__ */

#if defined(__linux__) || defined(__APPLE__)

/* TEMPORARY SHIM (GAP-NET-07): Query link-layer header type */
int32_t blood_pcap_linktype(int64_t handle, uint32_t *out_linktype) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL || out_linktype == NULL) return BLOOD_PCAP_ERR_INVAL;
    *out_linktype = h->linktype;
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): Query configured snaplen */
int32_t blood_pcap_snaplen(int64_t handle, uint32_t *out_snaplen) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL || out_snaplen == NULL) return BLOOD_PCAP_ERR_INVAL;
    *out_snaplen = h->snaplen;
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): Query underlying OS file descriptor */
int32_t blood_pcap_fd(int64_t handle, int32_t *out_fd) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL || out_fd == NULL) return BLOOD_PCAP_ERR_INVAL;
    *out_fd = (int32_t)h->fd;
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): Close handle and release buffers */
int32_t blood_pcap_close(int64_t handle) {
    blood_pcap_handle_t *h = handle_from_i64(handle);
    if (h == NULL) return BLOOD_PCAP_OK;
    int rc = 0;
    if (h->fd >= 0) {
        rc = close(h->fd);
    }
#if defined(__APPLE__)
    free(h->bpf_buf);
#endif
    free(h);
    return rc == 0 ? BLOOD_PCAP_OK : map_errno(errno);
}

#else

/* Fallback stub for unsupported POSIX platforms. */
int32_t blood_pcap_open(
    const uint8_t *iface_ptr, size_t iface_len, uint32_t snaplen, uint8_t promisc, int64_t *out_handle
) {
    (void)iface_ptr; (void)iface_len; (void)snaplen; (void)promisc; (void)out_handle;
    return BLOOD_PCAP_ERR_NOSYS;
}

int32_t blood_pcap_recv(
    int64_t handle, uint8_t *buf_ptr, size_t buf_len, int32_t timeout_ms, blood_pcap_rx_meta_t *out_meta
) {
    (void)handle; (void)buf_ptr; (void)buf_len; (void)timeout_ms; (void)out_meta;
    return BLOOD_PCAP_ERR_NOSYS;
}

int32_t blood_pcap_inject(
    int64_t handle, const uint8_t *frame_ptr, size_t frame_len, uint64_t *out_sent
) {
    (void)handle; (void)frame_ptr; (void)frame_len; (void)out_sent;
    return BLOOD_PCAP_ERR_NOSYS;
}

int32_t blood_pcap_linktype(int64_t handle, uint32_t *out_linktype) {
    (void)handle; (void)out_linktype;
    return BLOOD_PCAP_ERR_NOSYS;
}

int32_t blood_pcap_snaplen(int64_t handle, uint32_t *out_snaplen) {
    (void)handle; (void)out_snaplen;
    return BLOOD_PCAP_ERR_NOSYS;
}

int32_t blood_pcap_fd(int64_t handle, int32_t *out_fd) {
    (void)handle; (void)out_fd;
    return BLOOD_PCAP_ERR_NOSYS;
}

int32_t blood_pcap_close(int64_t handle) {
    (void)handle;
    return BLOOD_PCAP_OK;
}

#endif
