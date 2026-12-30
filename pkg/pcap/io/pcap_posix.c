/* POSIX (Linux `AF_PACKET` + macOS `/dev/bpf*`) temporary C11 shim for `net.pcap.io`.
 *
 * TEMPORARY SHIM (GAP-NET-07): Isolated for removal once Blood's standard library exposes
 * raw Layer-2 packet capture & injection natively.
 *
 * Compiles cleanly with `-std=c11 -Wall -Wextra -Werror -O2` on both Linux and macOS. */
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
#include <pthread.h>
#include <stddef.h>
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

#define BLOOD_PCAP_MAX_SLOTS 1024u
#define BLOOD_PCAP_SLOT_BITS 16u
#define BLOOD_PCAP_SLOT_MASK ((1ULL << BLOOD_PCAP_SLOT_BITS) - 1ULL)
#define BLOOD_PCAP_GEN_MAX   ((1ULL << (63u - BLOOD_PCAP_SLOT_BITS)) - 1ULL)

typedef struct {
    uint64_t        generation;
    int             fd;
    int             wake_fds[2];
    uint32_t        snaplen;
    uint32_t        linktype;
    uint32_t        in_flight;
    uint8_t         in_use;
    uint8_t         closing;
    uint8_t         sync_init;
    pthread_cond_t  cond;
    pthread_mutex_t io_mutex;
#if defined(__APPLE__)
    uint8_t        *bpf_buf;
    size_t          bpf_buf_cap;
    size_t          bpf_buf_len;
    size_t          bpf_buf_off;
#endif
} blood_pcap_slot_t;

static pthread_mutex_t   g_pcap_table_mutex = PTHREAD_MUTEX_INITIALIZER;
static blood_pcap_slot_t g_pcap_slots[BLOOD_PCAP_MAX_SLOTS];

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

#if defined(__APPLE__) || defined(SCM_TIMESTAMP)
static uint32_t usec_to_nsec(int64_t usec) {
    if (usec <= 0) return 0u;
    if (usec >= 1000000LL) return 999999000u;
    return (uint32_t)usec * 1000u;
}
#endif

#if defined(__linux__)
static uint32_t nsec_clamp(int64_t nsec) {
    if (nsec <= 0) return 0u;
    if (nsec >= 1000000000LL) return 999999999u;
    return (uint32_t)nsec;
}
#endif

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

static int create_wake_pipe(int wake_fds[2]) {
#if defined(__linux__)
    if (pipe2(wake_fds, O_NONBLOCK | O_CLOEXEC) != 0) {
        return errno;
    }
    return 0;
#else
    if (pipe(wake_fds) != 0) {
        return errno;
    }
    for (int i = 0; i < 2; i++) {
        int fd_flags = fcntl(wake_fds[i], F_GETFD);
        if (fd_flags < 0 || fcntl(wake_fds[i], F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
            int err = errno;
            (void)close(wake_fds[0]);
            (void)close(wake_fds[1]);
            wake_fds[0] = -1;
            wake_fds[1] = -1;
            return err;
        }
        int fl = fcntl(wake_fds[i], F_GETFL);
        if (fl < 0 || fcntl(wake_fds[i], F_SETFL, fl | O_NONBLOCK) < 0) {
            int err = errno;
            (void)close(wake_fds[0]);
            (void)close(wake_fds[1]);
            wake_fds[0] = -1;
            wake_fds[1] = -1;
            return err;
        }
    }
    return 0;
#endif
}

static blood_pcap_slot_t *pcap_slot_lookup_locked(int64_t handle) {
    if (handle <= 0) return NULL;
    uint64_t raw = (uint64_t)handle;
    uint32_t idx = (uint32_t)(raw & BLOOD_PCAP_SLOT_MASK);
    uint64_t gen = raw >> BLOOD_PCAP_SLOT_BITS;
    if (gen == 0u || gen > BLOOD_PCAP_GEN_MAX || idx >= BLOOD_PCAP_MAX_SLOTS) {
        return NULL;
    }
    blood_pcap_slot_t *slot = &g_pcap_slots[idx];
    if (!slot->in_use || slot->closing || slot->generation != gen) {
        return NULL;
    }
    return slot;
}

static int32_t pcap_slot_alloc(
    int fd,
    uint32_t snaplen,
    uint32_t linktype,
#if defined(__APPLE__)
    uint8_t *bpf_buf,
    size_t bpf_buf_cap,
#endif
    int64_t *out_handle
) {
    int wake_fds[2] = { -1, -1 };
    int pipe_err = create_wake_pipe(wake_fds);
    if (pipe_err != 0) {
        return map_errno(pipe_err);
    }

    pthread_mutex_lock(&g_pcap_table_mutex);
    uint32_t found = BLOOD_PCAP_MAX_SLOTS;
    for (uint32_t i = 0u; i < BLOOD_PCAP_MAX_SLOTS; i++) {
        if (!g_pcap_slots[i].in_use && !g_pcap_slots[i].closing) {
            found = i;
            break;
        }
    }
    if (found == BLOOD_PCAP_MAX_SLOTS) {
        pthread_mutex_unlock(&g_pcap_table_mutex);
        (void)close(wake_fds[0]);
        (void)close(wake_fds[1]);
        return BLOOD_PCAP_ERR_NOMEM;
    }

    blood_pcap_slot_t *slot = &g_pcap_slots[found];
    if (!slot->sync_init) {
        if (pthread_cond_init(&slot->cond, NULL) != 0) {
            pthread_mutex_unlock(&g_pcap_table_mutex);
            (void)close(wake_fds[0]);
            (void)close(wake_fds[1]);
            return BLOOD_PCAP_ERR_NOMEM;
        }
        if (pthread_mutex_init(&slot->io_mutex, NULL) != 0) {
            (void)pthread_cond_destroy(&slot->cond);
            pthread_mutex_unlock(&g_pcap_table_mutex);
            (void)close(wake_fds[0]);
            (void)close(wake_fds[1]);
            return BLOOD_PCAP_ERR_NOMEM;
        }
        slot->sync_init = 1u;
    }

    uint64_t next_gen = slot->generation + 1u;
    if (next_gen == 0u || next_gen > BLOOD_PCAP_GEN_MAX) {
        next_gen = 1u;
    }
    slot->generation = next_gen;
    slot->fd = fd;
    slot->wake_fds[0] = wake_fds[0];
    slot->wake_fds[1] = wake_fds[1];
    slot->snaplen = snaplen;
    slot->linktype = linktype;
    slot->in_flight = 0u;
    slot->closing = 0u;
    slot->in_use = 1u;
#if defined(__APPLE__)
    slot->bpf_buf = bpf_buf;
    slot->bpf_buf_cap = bpf_buf_cap;
    slot->bpf_buf_len = 0u;
    slot->bpf_buf_off = 0u;
#endif
    *out_handle = (int64_t)((next_gen << BLOOD_PCAP_SLOT_BITS) | (uint64_t)found);
    pthread_mutex_unlock(&g_pcap_table_mutex);
    return BLOOD_PCAP_OK;
}

static blood_pcap_slot_t *pcap_slot_acquire(
    int64_t handle, int *out_fd, int *out_wake_r, uint32_t *out_snaplen
) {
    pthread_mutex_lock(&g_pcap_table_mutex);
    blood_pcap_slot_t *slot = pcap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_pcap_table_mutex);
        return NULL;
    }
    slot->in_flight++;
    if (out_fd != NULL) *out_fd = slot->fd;
    if (out_wake_r != NULL) *out_wake_r = slot->wake_fds[0];
    if (out_snaplen != NULL) *out_snaplen = slot->snaplen;
    pthread_mutex_unlock(&g_pcap_table_mutex);
    return slot;
}

static void pcap_slot_release(blood_pcap_slot_t *slot) {
    pthread_mutex_lock(&g_pcap_table_mutex);
    if (slot->in_flight > 0u) {
        slot->in_flight--;
    }
    if (slot->closing && slot->in_flight == 0u) {
        (void)pthread_cond_broadcast(&slot->cond);
    }
    pthread_mutex_unlock(&g_pcap_table_mutex);
}

#if defined(__APPLE__)
static int pcap_slot_is_closing(blood_pcap_slot_t *slot) {
    pthread_mutex_lock(&g_pcap_table_mutex);
    int closing = (int)slot->closing;
    pthread_mutex_unlock(&g_pcap_table_mutex);
    return closing;
}
#endif

static int32_t wait_readable_until(int fd, int wake_r, int32_t timeout_ms, int64_t deadline_ms) {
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
        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = wake_r;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int prc = poll(pfds, 2, wait_ms);
        if (prc > 0) {
            if ((pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
                return BLOOD_PCAP_ERR_CLOSED;
            }
            if ((pfds[0].revents & POLLNVAL) != 0) return BLOOD_PCAP_ERR_INVAL;
            if ((pfds[0].revents & POLLHUP) != 0 && (pfds[0].revents & POLLIN) == 0) {
                return BLOOD_PCAP_ERR_NETDOWN;
            }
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

    /* Open with protocol 0 so no packets from other interfaces queue before bind(). */
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return map_errno(errno);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, iface_len);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        int err = errno;
        (void)close(fd);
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
        (void)close(fd);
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
            (void)close(fd);
            return map_errno(err);
        }
    }

    int32_t alloc_rc = pcap_slot_alloc(fd, snaplen, linktype, out_handle);
    if (alloc_rc != BLOOD_PCAP_OK) {
        (void)close(fd);
        return alloc_rc;
    }
    return BLOOD_PCAP_OK;
}

static int32_t pcap_recv_impl(
    blood_pcap_slot_t *slot,
    int fd,
    int wake_r,
    uint32_t snaplen,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
) {
    (void)slot;
    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;
    size_t max_cap = buf_len < (size_t)snaplen ? buf_len : (size_t)snaplen;

    for (;;) {
        int32_t wrc = wait_readable_until(fd, wake_r, timeout_ms, deadline_ms);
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

        ssize_t n = recvmsg(fd, &msg, MSG_TRUNC | MSG_DONTWAIT);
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
                out_meta->ts_nsec = nsec_clamp((int64_t)ts.tv_nsec);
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
                out_meta->ts_nsec = usec_to_nsec((int64_t)tv.tv_usec);
                has_ts = 1;
            }
#endif
        }
#ifdef SIOCGSTAMPNS
        if (!has_ts) {
            struct timespec ts;
            if (ioctl(fd, SIOCGSTAMPNS, &ts) == 0) {
                out_meta->ts_sec = ts.tv_sec >= 0 ? (uint64_t)ts.tv_sec : 0u;
                out_meta->ts_nsec = nsec_clamp((int64_t)ts.tv_nsec);
                has_ts = 1;
            }
        }
#endif
        if (!has_ts) {
            struct timespec ts;
            if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
                out_meta->ts_sec = ts.tv_sec >= 0 ? (uint64_t)ts.tv_sec : 0u;
                out_meta->ts_nsec = nsec_clamp((int64_t)ts.tv_nsec);
            }
        }

        size_t orig = (size_t)n;
        size_t cap = orig > max_cap ? max_cap : orig;
        out_meta->orig_len = orig > (size_t)UINT32_MAX ? UINT32_MAX : (uint32_t)orig;
        out_meta->cap_len = (uint32_t)cap;
        return BLOOD_PCAP_OK;
    }
}

static int32_t pcap_inject_impl(
    int fd,
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint64_t *out_sent
) {
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    ssize_t n;
    do {
        n = send(fd, frame_ptr, frame_len, flags);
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

    int fd = open("/dev/bpf", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    int last_err = 0;
    if (fd < 0) {
        last_err = errno;
        if (last_err == ENOENT) {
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
        }
    }
    if (fd < 0) return map_errno(last_err);

    unsigned int req_blen = snaplen < 32768u ? 32768u : (snaplen + 64u);
    (void)ioctl(fd, BIOCSBLEN, &req_blen);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, iface_len);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        int err = errno;
        (void)close(fd);
        return map_errno(err);
    }

    unsigned int blen = 0u;
    errno = 0;
    if (ioctl(fd, BIOCGBLEN, &blen) < 0 || blen == 0u) {
        int err = errno;
        (void)close(fd);
        return map_errno(err ? err : EINVAL);
    }

    unsigned int one = 1u;
    (void)ioctl(fd, BIOCIMMEDIATE, &one);
    (void)ioctl(fd, BIOCSHDRCMPLT, &one);

    if (promisc != 0u) {
        if (ioctl(fd, BIOCPROMISC, NULL) < 0) {
            int err = errno;
            (void)close(fd);
            return map_errno(err);
        }
    }

    unsigned int dlt = DLT_EN10MB;
    (void)ioctl(fd, BIOCGDLT, &dlt);

    uint8_t *bpf_buf = (uint8_t *)malloc((size_t)blen);
    if (bpf_buf == NULL) {
        (void)close(fd);
        return BLOOD_PCAP_ERR_NOMEM;
    }

    int32_t alloc_rc = pcap_slot_alloc(
        fd, snaplen, apple_dlt_to_linktype(dlt), bpf_buf, (size_t)blen, out_handle
    );
    if (alloc_rc != BLOOD_PCAP_OK) {
        free(bpf_buf);
        (void)close(fd);
        return alloc_rc;
    }
    return BLOOD_PCAP_OK;
}

static int32_t pcap_recv_bpf_locked(
    blood_pcap_slot_t *slot,
    int fd,
    int wake_r,
    uint32_t snaplen,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
) {
    const size_t min_hdr =
        offsetof(struct bpf_hdr, bh_hdrlen) + sizeof(((struct bpf_hdr *)0)->bh_hdrlen);
    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;

    for (;;) {
        if (pcap_slot_is_closing(slot)) return BLOOD_PCAP_ERR_CLOSED;

        while (slot->bpf_buf_off < slot->bpf_buf_len) {
            size_t avail = slot->bpf_buf_len - slot->bpf_buf_off;
            if (avail < min_hdr) {
                slot->bpf_buf_off = 0u;
                slot->bpf_buf_len = 0u;
                break;
            }
            struct bpf_hdr bh;
            memset(&bh, 0, sizeof(bh));
            memcpy(&bh, slot->bpf_buf + slot->bpf_buf_off, min_hdr);
            size_t hdrlen = (size_t)bh.bh_hdrlen;
            size_t caplen = (size_t)bh.bh_caplen;
            if (hdrlen < min_hdr || hdrlen > avail || caplen > avail - hdrlen) {
                slot->bpf_buf_off = 0u;
                slot->bpf_buf_len = 0u;
                break;
            }
            size_t pkt_off = slot->bpf_buf_off + hdrlen;
            size_t step = (size_t)BPF_WORDALIGN(hdrlen + caplen);
            if (step == 0u || step > avail) {
                slot->bpf_buf_off = slot->bpf_buf_len;
            } else {
                slot->bpf_buf_off += step;
            }

            size_t copy_len = caplen;
            if (copy_len > (size_t)snaplen) copy_len = (size_t)snaplen;
            if (copy_len > buf_len) copy_len = buf_len;
            if (copy_len > 0u) {
                memcpy(buf_ptr, slot->bpf_buf + pkt_off, copy_len);
            }
            out_meta->ts_sec = bh.bh_tstamp.tv_sec >= 0 ? (uint64_t)bh.bh_tstamp.tv_sec : 0u;
            out_meta->ts_nsec = usec_to_nsec((int64_t)bh.bh_tstamp.tv_usec);
            out_meta->orig_len = (uint32_t)bh.bh_datalen;
            out_meta->cap_len = (uint32_t)copy_len;
            return BLOOD_PCAP_OK;
        }

        slot->bpf_buf_off = 0u;
        slot->bpf_buf_len = 0u;

        int32_t wrc = wait_readable_until(fd, wake_r, timeout_ms, deadline_ms);
        if (wrc != BLOOD_PCAP_OK) return wrc;

        ssize_t n = read(fd, slot->bpf_buf, slot->bpf_buf_cap);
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
            return BLOOD_PCAP_ERR_NETDOWN;
        }
        slot->bpf_buf_len = (size_t)n;
        slot->bpf_buf_off = 0u;
    }
}

static int32_t pcap_recv_impl(
    blood_pcap_slot_t *slot,
    int fd,
    int wake_r,
    uint32_t snaplen,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
) {
    pthread_mutex_lock(&slot->io_mutex);
    int32_t rc = pcap_recv_bpf_locked(
        slot, fd, wake_r, snaplen, buf_ptr, buf_len, timeout_ms, out_meta
    );
    pthread_mutex_unlock(&slot->io_mutex);
    return rc;
}

static int32_t pcap_inject_impl(
    int fd,
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint64_t *out_sent
) {
    ssize_t n;
    do {
        n = write(fd, frame_ptr, frame_len);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return map_errno(errno);
    *out_sent = (uint64_t)n;
    return BLOOD_PCAP_OK;
}

#endif /* __linux__ / __APPLE__ */

#if defined(__linux__) || defined(__APPLE__)

/* TEMPORARY SHIM (GAP-NET-07): Receive one L2 frame with cumulative deadline */
int32_t blood_pcap_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
) {
    if (out_meta == NULL || (buf_len > 0u && buf_ptr == NULL)) {
        return BLOOD_PCAP_ERR_INVAL;
    }
    memset(out_meta, 0, sizeof(*out_meta));

    int fd = -1;
    int wake_r = -1;
    uint32_t snaplen = 0u;
    blood_pcap_slot_t *slot = pcap_slot_acquire(handle, &fd, &wake_r, &snaplen);
    if (slot == NULL) return BLOOD_PCAP_ERR_CLOSED;

    int32_t rc = pcap_recv_impl(
        slot, fd, wake_r, snaplen, buf_ptr, buf_len, timeout_ms, out_meta
    );
    pcap_slot_release(slot);
    return rc;
}

/* TEMPORARY SHIM (GAP-NET-07): Inject one raw L2 frame */
int32_t blood_pcap_inject(
    int64_t handle,
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint64_t *out_sent
) {
    if (frame_ptr == NULL || frame_len == 0u ||
        frame_len > BLOOD_PCAP_MAX_SNAPLEN || out_sent == NULL) {
        return BLOOD_PCAP_ERR_INVAL;
    }

    int fd = -1;
    blood_pcap_slot_t *slot = pcap_slot_acquire(handle, &fd, NULL, NULL);
    if (slot == NULL) return BLOOD_PCAP_ERR_CLOSED;

    int32_t rc = pcap_inject_impl(fd, frame_ptr, frame_len, out_sent);
    pcap_slot_release(slot);
    return rc;
}

/* TEMPORARY SHIM (GAP-NET-07): Query link-layer header type */
int32_t blood_pcap_linktype(int64_t handle, uint32_t *out_linktype) {
    if (out_linktype == NULL) return BLOOD_PCAP_ERR_INVAL;
    pthread_mutex_lock(&g_pcap_table_mutex);
    blood_pcap_slot_t *slot = pcap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_pcap_table_mutex);
        return BLOOD_PCAP_ERR_CLOSED;
    }
    *out_linktype = slot->linktype;
    pthread_mutex_unlock(&g_pcap_table_mutex);
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): Query configured snaplen */
int32_t blood_pcap_snaplen(int64_t handle, uint32_t *out_snaplen) {
    if (out_snaplen == NULL) return BLOOD_PCAP_ERR_INVAL;
    pthread_mutex_lock(&g_pcap_table_mutex);
    blood_pcap_slot_t *slot = pcap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_pcap_table_mutex);
        return BLOOD_PCAP_ERR_CLOSED;
    }
    *out_snaplen = slot->snaplen;
    pthread_mutex_unlock(&g_pcap_table_mutex);
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): Query underlying OS file descriptor */
int32_t blood_pcap_fd(int64_t handle, int32_t *out_fd) {
    if (out_fd == NULL) return BLOOD_PCAP_ERR_INVAL;
    pthread_mutex_lock(&g_pcap_table_mutex);
    blood_pcap_slot_t *slot = pcap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_pcap_table_mutex);
        return BLOOD_PCAP_ERR_CLOSED;
    }
    *out_fd = (int32_t)slot->fd;
    pthread_mutex_unlock(&g_pcap_table_mutex);
    return BLOOD_PCAP_OK;
}

/* TEMPORARY SHIM (GAP-NET-07): Close handle, wake in-flight pollers, and release buffers */
int32_t blood_pcap_close(int64_t handle) {
    pthread_mutex_lock(&g_pcap_table_mutex);
    blood_pcap_slot_t *slot = pcap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_pcap_table_mutex);
        return BLOOD_PCAP_ERR_CLOSED;
    }
    slot->closing = 1u;
    int wake_w = slot->wake_fds[1];
    if (wake_w >= 0) {
        uint8_t wake_byte = 1u;
        ssize_t wr;
        do {
            wr = write(wake_w, &wake_byte, 1u);
        } while (wr < 0 && errno == EINTR);
        (void)wr;
    }
    while (slot->in_flight > 0u) {
        (void)pthread_cond_wait(&slot->cond, &g_pcap_table_mutex);
    }

    int fd = slot->fd;
    int wake_r = slot->wake_fds[0];
    slot->fd = -1;
    slot->wake_fds[0] = -1;
    slot->wake_fds[1] = -1;
    slot->snaplen = 0u;
    slot->linktype = 0u;
#if defined(__APPLE__)
    uint8_t *bpf_buf = slot->bpf_buf;
    slot->bpf_buf = NULL;
    slot->bpf_buf_cap = 0u;
    slot->bpf_buf_len = 0u;
    slot->bpf_buf_off = 0u;
#endif
    slot->in_use = 0u;
    slot->closing = 0u;
    pthread_mutex_unlock(&g_pcap_table_mutex);

    int close_err = 0;
    if (fd >= 0) {
        if (close(fd) != 0) {
            close_err = errno;
        }
    }
    if (wake_r >= 0) (void)close(wake_r);
    if (wake_w >= 0) (void)close(wake_w);
#if defined(__APPLE__)
    free(bpf_buf);
#endif
    return close_err == 0 ? BLOOD_PCAP_OK : map_errno(close_err);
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
    return BLOOD_PCAP_ERR_NOSYS;
}

#endif
