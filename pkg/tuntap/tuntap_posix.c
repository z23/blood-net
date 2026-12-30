/* POSIX (Linux + macOS) temporary C11 FFI shim for `net.tuntap`.
 *
 * TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06):
 * Isolated for removal once Blood's standard library exposes OS TUN/TAP
 * virtual network interfaces natively.
 *
 * - Linux (`__linux__`): `/dev/net/tun` with `IFF_TUN`/`IFF_TAP | IFF_NO_PI`.
 * - macOS (`__APPLE__`): `PF_SYSTEM` / `SYSPROTO_CONTROL` (`utun`) for L3 TUN,
 *   transparently stripping/prepending the 4-byte `htonl(AF_INET/AF_INET6)`
 *   utun header via zero-copy 2-element `readv`/`writev` so Blood callers read
 *   and write identical raw IPv4/IPv6 packets on both Linux and macOS.
 *   Stock macOS has no built-in kernel TAP without third-party kexts (`-ENOTSUP`).
 * - Concurrent close safety: a `pthread_mutex_t`-protected generational handle
 *   table with per-slot `in_flight` refcount, `pthread_cond_t`, and self-pipe
 *   `wake_fds[2]` ensures `close` immediately wakes blocked `poll()` calls and
 *   never closes an OS FD while any I/O operation is in flight. */
#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#elif defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "tuntap_abi.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/types.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#elif defined(__APPLE__)
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/sys_domain.h>
#include <sys/kern_control.h>
#include <net/if_utun.h>
#include <sys/uio.h>
#endif

#if defined(__linux__) || defined(__APPLE__)

#define BLOOD_TUNTAP_MAX_SLOTS 1024u
#define BLOOD_TUNTAP_SLOT_BITS 16u
#define BLOOD_TUNTAP_SLOT_MASK ((1ULL << BLOOD_TUNTAP_SLOT_BITS) - 1ULL)
#define BLOOD_TUNTAP_GEN_MAX   ((1ULL << (63u - BLOOD_TUNTAP_SLOT_BITS)) - 1ULL)

typedef struct {
    uint64_t       generation;
    int            fd;
    int            wake_fds[2];
    uint8_t        mode;
    uint8_t        in_use;
    uint8_t        closing;
    uint8_t        sync_init;
    uint32_t       in_flight;
    pthread_cond_t cond;
} blood_tuntap_slot_t;

static pthread_mutex_t     g_tuntap_table_mutex = PTHREAD_MUTEX_INITIALIZER;
static blood_tuntap_slot_t g_tuntap_slots[BLOOD_TUNTAP_MAX_SLOTS];

static int normalize_errno(int err) {
    if (err <= 0) return EINVAL;
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
    if (err == EOPNOTSUPP) return ENOTSUP;
#endif
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    if (err == EWOULDBLOCK) return EAGAIN;
#endif
    return err;
}

static int is_would_block(int err) {
    if (err == EAGAIN) return 1;
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    if (err == EWOULDBLOCK) return 1;
#endif
    return 0;
}

static int64_t mono_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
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

static blood_tuntap_slot_t *tuntap_slot_lookup_locked(int64_t handle) {
    if (handle <= 0) return NULL;
    uint64_t raw = (uint64_t)handle;
    uint32_t idx = (uint32_t)(raw & BLOOD_TUNTAP_SLOT_MASK);
    uint64_t gen = raw >> BLOOD_TUNTAP_SLOT_BITS;
    if (gen == 0u || gen > BLOOD_TUNTAP_GEN_MAX || idx >= BLOOD_TUNTAP_MAX_SLOTS) {
        return NULL;
    }
    blood_tuntap_slot_t *slot = &g_tuntap_slots[idx];
    if (!slot->in_use || slot->closing || slot->generation != gen) {
        return NULL;
    }
    return slot;
}

static int64_t tuntap_slot_alloc(int fd, uint8_t mode) {
    int wake_fds[2] = { -1, -1 };
    int pipe_err = create_wake_pipe(wake_fds);
    if (pipe_err != 0) {
        return -(int64_t)normalize_errno(pipe_err);
    }

    pthread_mutex_lock(&g_tuntap_table_mutex);
    uint32_t found = BLOOD_TUNTAP_MAX_SLOTS;
    for (uint32_t i = 0u; i < BLOOD_TUNTAP_MAX_SLOTS; i++) {
        if (!g_tuntap_slots[i].in_use && !g_tuntap_slots[i].closing) {
            found = i;
            break;
        }
    }
    if (found == BLOOD_TUNTAP_MAX_SLOTS) {
        pthread_mutex_unlock(&g_tuntap_table_mutex);
        (void)close(wake_fds[0]);
        (void)close(wake_fds[1]);
        return -(int64_t)EMFILE;
    }

    blood_tuntap_slot_t *slot = &g_tuntap_slots[found];
    if (!slot->sync_init) {
        if (pthread_cond_init(&slot->cond, NULL) != 0) {
            pthread_mutex_unlock(&g_tuntap_table_mutex);
            (void)close(wake_fds[0]);
            (void)close(wake_fds[1]);
            return -(int64_t)ENOMEM;
        }
        slot->sync_init = 1u;
    }

    uint64_t next_gen = slot->generation + 1u;
    if (next_gen == 0u || next_gen > BLOOD_TUNTAP_GEN_MAX) {
        next_gen = 1u;
    }
    slot->generation = next_gen;
    slot->fd = fd;
    slot->wake_fds[0] = wake_fds[0];
    slot->wake_fds[1] = wake_fds[1];
    slot->mode = mode;
    slot->in_flight = 0u;
    slot->closing = 0u;
    slot->in_use = 1u;
    int64_t handle = (int64_t)((next_gen << BLOOD_TUNTAP_SLOT_BITS) | (uint64_t)found);
    pthread_mutex_unlock(&g_tuntap_table_mutex);
    return handle;
}

static blood_tuntap_slot_t *tuntap_slot_acquire(
    int64_t handle, int *out_fd, int *out_wake_r, uint8_t *out_mode
) {
    pthread_mutex_lock(&g_tuntap_table_mutex);
    blood_tuntap_slot_t *slot = tuntap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_tuntap_table_mutex);
        return NULL;
    }
    slot->in_flight++;
    if (out_fd != NULL) *out_fd = slot->fd;
    if (out_wake_r != NULL) *out_wake_r = slot->wake_fds[0];
    if (out_mode != NULL) *out_mode = slot->mode;
    pthread_mutex_unlock(&g_tuntap_table_mutex);
    return slot;
}

static void tuntap_slot_release(blood_tuntap_slot_t *slot) {
    pthread_mutex_lock(&g_tuntap_table_mutex);
    if (slot->in_flight > 0u) {
        slot->in_flight--;
    }
    if (slot->closing && slot->in_flight == 0u) {
        (void)pthread_cond_broadcast(&slot->cond);
    }
    pthread_mutex_unlock(&g_tuntap_table_mutex);
}

/* Waits until `fd` is ready for `events` (`POLLIN` or `POLLOUT`) or `wake_r` signals
 * close, using a cumulative monotonic deadline (`deadline_ms`).
 * Returns `1` when ready, `0` on timeout, `BLOOD_TUNTAP_ERR_CLOSED` on close, or `-errno`. */
static int64_t poll_wait_until(
    int fd, int wake_r, short events, int32_t timeout_ms, int64_t deadline_ms
) {
    for (;;) {
        int wait_ms;
        if (timeout_ms < 0) {
            wait_ms = -1;
        } else if (timeout_ms == 0) {
            wait_ms = 0;
        } else {
            int64_t rem = deadline_ms - mono_ms_now();
            if (rem <= 0) return 0;
            wait_ms = rem > (int64_t)INT_MAX ? INT_MAX : (int)rem;
        }

        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = events;
        pfds[0].revents = 0;
        pfds[1].fd = wake_r;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int prc = poll(pfds, 2, wait_ms);
        if (prc > 0) {
            if ((pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
                return (int64_t)BLOOD_TUNTAP_ERR_CLOSED;
            }
            if ((pfds[0].revents & POLLNVAL) != 0) return -(int64_t)EBADF;
            return 1;
        }
        if (prc == 0) return 0;
        int err = errno;
        if (err == EINTR) {
            if (timeout_ms == 0) return 0;
            continue;
        }
        return -(int64_t)normalize_errno(err);
    }
}

static int has_embedded_nul(const uint8_t *ptr, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (ptr[i] == 0u) return 1;
    }
    return 0;
}

#if defined(__APPLE__)
/* Parses an optional macOS utun interface name `"utunN"` into `sc_unit = N + 1`.
 * An empty name (`name_len == 0`) yields `sc_unit = 0` for kernel auto-assignment. */
static int parse_utun_unit(const uint8_t *name_ptr, size_t name_len, uint32_t *out_unit) {
    if (name_len == 0u) {
        *out_unit = 0u;
        return 0;
    }
    if (name_ptr == NULL || name_len < 5u || name_len >= IFNAMSIZ) {
        return -EINVAL;
    }
    if (memcmp(name_ptr, "utun", 4u) != 0) {
        return -EINVAL;
    }
    uint64_t val = 0u;
    for (size_t i = 4u; i < name_len; i++) {
        uint8_t c = name_ptr[i];
        if (c < (uint8_t)'0' || c > (uint8_t)'9') return -EINVAL;
        if (i == 4u && c == (uint8_t)'0' && name_len > 5u) return -EINVAL;
        val = val * 10u + (uint64_t)(c - (uint8_t)'0');
        if (val >= (uint64_t)UINT32_MAX) return -EINVAL;
    }
    *out_unit = (uint32_t)(val + 1u);
    return 0;
}
#endif /* __APPLE__ */

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): open TUN/TAP device. */
int64_t blood_tuntap_open(
    uint8_t mode,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t *out_name_buf,
    size_t out_name_cap,
    uint64_t *out_name_len
) {
    if (mode > BLOOD_TUNTAP_MODE_TAP) return -(int64_t)EINVAL;
    if (out_name_len == NULL) return -(int64_t)EINVAL;
    if (out_name_cap > 0u && out_name_buf == NULL) return -(int64_t)EINVAL;
    if (name_len > 0u && name_ptr == NULL) return -(int64_t)EINVAL;
    if (name_len >= IFNAMSIZ) return -(int64_t)EINVAL;
    if (name_len > 0u && has_embedded_nul(name_ptr, name_len)) return -(int64_t)EINVAL;

    *out_name_len = 0u;

#if defined(__linux__)
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -(int64_t)normalize_errno(errno);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)((mode == BLOOD_TUNTAP_MODE_TAP ? IFF_TAP : IFF_TUN) | IFF_NO_PI);
    if (name_len > 0u) {
        memcpy(ifr.ifr_name, name_ptr, name_len);
        ifr.ifr_name[name_len] = '\0';
    }

    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        int err = errno;
        (void)close(fd);
        return -(int64_t)normalize_errno(err);
    }

    ifr.ifr_name[IFNAMSIZ - 1u] = '\0';
    size_t actual_len = strlen(ifr.ifr_name);
    if (actual_len > out_name_cap) {
        (void)close(fd);
        return -(int64_t)ERANGE;
    }

    int64_t handle = tuntap_slot_alloc(fd, mode);
    if (handle <= 0) {
        (void)close(fd);
        return handle;
    }
    if (actual_len > 0u) {
        memcpy(out_name_buf, ifr.ifr_name, actual_len);
    }
    *out_name_len = (uint64_t)actual_len;
    return handle;

#elif defined(__APPLE__)
    /* macOS has no built-in kernel TAP without third-party kexts. */
    if (mode == BLOOD_TUNTAP_MODE_TAP) return -(int64_t)ENOTSUP;

    uint32_t unit = 0u;
    int parse_rc = parse_utun_unit(name_ptr, name_len, &unit);
    if (parse_rc != 0) return (int64_t)parse_rc;

    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return -(int64_t)normalize_errno(errno);

    int fd_flags = fcntl(fd, F_GETFD);
    if (fd_flags < 0 || fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
        int err = errno;
        (void)close(fd);
        return -(int64_t)normalize_errno(err);
    }

    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    size_t ctl_len = strlen(UTUN_CONTROL_NAME);
    if (ctl_len >= sizeof(info.ctl_name)) {
        (void)close(fd);
        return -(int64_t)EINVAL;
    }
    memcpy(info.ctl_name, UTUN_CONTROL_NAME, ctl_len + 1u);

    if (ioctl(fd, CTLIOCGINFO, &info) != 0) {
        int err = errno;
        (void)close(fd);
        return -(int64_t)normalize_errno(err);
    }

    struct sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_len = (unsigned char)sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = info.ctl_id;
    sc.sc_unit = unit;

    if (connect(fd, (struct sockaddr *)&sc, (socklen_t)sizeof(sc)) != 0) {
        int err = errno;
        (void)close(fd);
        return -(int64_t)normalize_errno(err);
    }

    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        int err = errno;
        (void)close(fd);
        return -(int64_t)normalize_errno(err);
    }

    char ifname[IFNAMSIZ];
    memset(ifname, 0, sizeof(ifname));
    socklen_t ifname_len = (socklen_t)sizeof(ifname);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &ifname_len) != 0) {
        int err = errno;
        (void)close(fd);
        return -(int64_t)normalize_errno(err);
    }

    ifname[sizeof(ifname) - 1u] = '\0';
    size_t actual_len = strlen(ifname);
    if (actual_len > out_name_cap) {
        (void)close(fd);
        return -(int64_t)ERANGE;
    }

    int64_t handle = tuntap_slot_alloc(fd, mode);
    if (handle <= 0) {
        (void)close(fd);
        return handle;
    }
    if (actual_len > 0u) {
        memcpy(out_name_buf, ifname, actual_len);
    }
    *out_name_len = (uint64_t)actual_len;
    return handle;
#endif
}

static int64_t tuntap_read_impl(
    int fd,
    int wake_r,
    uint8_t mode,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
) {
    if (mode > BLOOD_TUNTAP_MODE_TAP) return -(int64_t)EINVAL;
    if (buf_ptr == NULL || buf_cap == 0u) return -(int64_t)EINVAL;
#if defined(__APPLE__)
    if (mode == BLOOD_TUNTAP_MODE_TAP) return -(int64_t)ENOTSUP;
#endif

    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;

    for (;;) {
        int64_t wrc = poll_wait_until(fd, wake_r, POLLIN, timeout_ms, deadline_ms);
        if (wrc <= 0) return wrc;

#if defined(__linux__)
        ssize_t n = read(fd, buf_ptr, buf_cap);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return 0;
                continue;
            }
            if (is_would_block(err)) {
                if (timeout_ms == 0) return 0;
                if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return 0;
                continue;
            }
            return -(int64_t)normalize_errno(err);
        }
        return (int64_t)n;
#elif defined(__APPLE__)
        uint32_t proto_be = 0u;
        struct iovec iov[2];
        iov[0].iov_base = &proto_be;
        iov[0].iov_len = sizeof(proto_be);
        iov[1].iov_base = buf_ptr;
        iov[1].iov_len = buf_cap;

        ssize_t n = readv(fd, iov, 2);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return 0;
                continue;
            }
            if (is_would_block(err)) {
                if (timeout_ms == 0) return 0;
                if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return 0;
                continue;
            }
            return -(int64_t)normalize_errno(err);
        }
        if (n == 0) return 0;
        if ((size_t)n <= sizeof(proto_be)) {
            if (timeout_ms == 0) return 0;
            if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return 0;
            continue;
        }
        return (int64_t)((size_t)n - sizeof(proto_be));
#endif
    }
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): read one TUN/TAP packet. */
int64_t blood_tuntap_read(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
) {
    int fd = -1;
    int wake_r = -1;
    uint8_t mode = 0u;
    blood_tuntap_slot_t *slot = tuntap_slot_acquire(handle, &fd, &wake_r, &mode);
    if (slot == NULL) return (int64_t)BLOOD_TUNTAP_ERR_CLOSED;

    int64_t rc = tuntap_read_impl(fd, wake_r, mode, buf_ptr, buf_cap, timeout_ms);
    tuntap_slot_release(slot);
    return rc;
}

static int64_t tuntap_write_impl(
    int fd,
    int wake_r,
    uint8_t mode,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
) {
    if (mode > BLOOD_TUNTAP_MODE_TAP) return -(int64_t)EINVAL;
    if (buf_ptr == NULL || buf_len == 0u) return -(int64_t)EINVAL;

#if defined(__APPLE__)
    if (mode == BLOOD_TUNTAP_MODE_TAP) return -(int64_t)ENOTSUP;
    uint8_t version = (uint8_t)(buf_ptr[0] >> 4u);
    uint32_t af;
    if (version == 4u) {
        af = (uint32_t)AF_INET;
    } else if (version == 6u) {
        af = (uint32_t)AF_INET6;
    } else {
        return -(int64_t)EINVAL;
    }
    uint32_t proto_be = htonl(af);
#endif

    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;

    for (;;) {
        int64_t wrc = poll_wait_until(fd, wake_r, POLLOUT, timeout_ms, deadline_ms);
        if (wrc < 0) return wrc;
        if (wrc == 0) return -(int64_t)EAGAIN;

#if defined(__linux__)
        ssize_t n = write(fd, buf_ptr, buf_len);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return -(int64_t)EAGAIN;
                continue;
            }
            if (is_would_block(err)) {
                if (timeout_ms == 0) return -(int64_t)EAGAIN;
                if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return -(int64_t)EAGAIN;
                continue;
            }
            return -(int64_t)normalize_errno(err);
        }
        return (int64_t)n;
#elif defined(__APPLE__)
        struct iovec iov[2];
        iov[0].iov_base = &proto_be;
        iov[0].iov_len = sizeof(proto_be);
        iov[1].iov_base = (void *)(uintptr_t)buf_ptr;
        iov[1].iov_len = buf_len;

        ssize_t n = writev(fd, iov, 2);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                if (timeout_ms == 0) return -(int64_t)EAGAIN;
                continue;
            }
            if (is_would_block(err)) {
                if (timeout_ms == 0) return -(int64_t)EAGAIN;
                if (timeout_ms > 0 && mono_ms_now() >= deadline_ms) return -(int64_t)EAGAIN;
                continue;
            }
            return -(int64_t)normalize_errno(err);
        }
        if ((size_t)n < sizeof(proto_be)) return -(int64_t)EIO;
        return (int64_t)((size_t)n - sizeof(proto_be));
#endif
    }
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): write one TUN/TAP packet. */
int64_t blood_tuntap_write(
    int64_t handle,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
) {
    int fd = -1;
    int wake_r = -1;
    uint8_t mode = 0u;
    blood_tuntap_slot_t *slot = tuntap_slot_acquire(handle, &fd, &wake_r, &mode);
    if (slot == NULL) return (int64_t)BLOOD_TUNTAP_ERR_CLOSED;

    int64_t rc = tuntap_write_impl(fd, wake_r, mode, buf_ptr, buf_len, timeout_ms);
    tuntap_slot_release(slot);
    return rc;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): inspect raw OS fd of open handle. */
int32_t blood_tuntap_raw_fd(int64_t handle) {
    pthread_mutex_lock(&g_tuntap_table_mutex);
    blood_tuntap_slot_t *slot = tuntap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_tuntap_table_mutex);
        return BLOOD_TUNTAP_ERR_CLOSED;
    }
    int32_t fd = (int32_t)slot->fd;
    pthread_mutex_unlock(&g_tuntap_table_mutex);
    return fd;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): query interface MTU via SIOCGIFMTU. */
int32_t blood_tuntap_mtu(const uint8_t *name_ptr, size_t name_len) {
    if (name_ptr == NULL || name_len == 0u || name_len >= IFNAMSIZ) return -EINVAL;
    if (has_embedded_nul(name_ptr, name_len)) return -EINVAL;

#ifdef SOCK_CLOEXEC
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
#else
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s >= 0) {
        int flags = fcntl(s, F_GETFD);
        if (flags >= 0) (void)fcntl(s, F_SETFD, flags | FD_CLOEXEC);
    }
#endif
    if (s < 0) return -normalize_errno(errno);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, name_ptr, name_len);
    ifr.ifr_name[name_len] = '\0';

    if (ioctl(s, SIOCGIFMTU, &ifr) != 0) {
        int err = errno;
        (void)close(s);
        return -normalize_errno(err);
    }
    (void)close(s);
    if (ifr.ifr_mtu <= 0) return -EIO;
    return (int32_t)ifr.ifr_mtu;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): close TUN/TAP handle safely. */
int32_t blood_tuntap_close(int64_t handle) {
    pthread_mutex_lock(&g_tuntap_table_mutex);
    blood_tuntap_slot_t *slot = tuntap_slot_lookup_locked(handle);
    if (slot == NULL) {
        pthread_mutex_unlock(&g_tuntap_table_mutex);
        return BLOOD_TUNTAP_ERR_CLOSED;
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
        (void)pthread_cond_wait(&slot->cond, &g_tuntap_table_mutex);
    }

    int fd = slot->fd;
    int wake_r = slot->wake_fds[0];
    slot->fd = -1;
    slot->wake_fds[0] = -1;
    slot->wake_fds[1] = -1;
    slot->mode = 0u;
    slot->in_use = 0u;
    slot->closing = 0u;
    pthread_mutex_unlock(&g_tuntap_table_mutex);

    int close_err = 0;
    if (fd >= 0) {
        if (close(fd) != 0) {
            close_err = errno;
        }
    }
    if (wake_r >= 0) (void)close(wake_r);
    if (wake_w >= 0) (void)close(wake_w);
    return close_err == 0 ? 0 : -normalize_errno(close_err);
}

#else /* Other POSIX targets without Linux/macOS TUN support */

int64_t blood_tuntap_open(
    uint8_t mode,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t *out_name_buf,
    size_t out_name_cap,
    uint64_t *out_name_len
) {
    (void)mode;
    (void)name_ptr;
    (void)name_len;
    (void)out_name_buf;
    (void)out_name_cap;
    (void)out_name_len;
    return -(int64_t)ENOSYS;
}

int64_t blood_tuntap_read(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
) {
    (void)handle;
    (void)buf_ptr;
    (void)buf_cap;
    (void)timeout_ms;
    return -(int64_t)ENOSYS;
}

int64_t blood_tuntap_write(
    int64_t handle,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
) {
    (void)handle;
    (void)buf_ptr;
    (void)buf_len;
    (void)timeout_ms;
    return -(int64_t)ENOSYS;
}

int32_t blood_tuntap_raw_fd(int64_t handle) {
    (void)handle;
    return -ENOSYS;
}

int32_t blood_tuntap_mtu(const uint8_t *name_ptr, size_t name_len) {
    (void)name_ptr;
    (void)name_len;
    return -ENOSYS;
}

int32_t blood_tuntap_close(int64_t handle) {
    (void)handle;
    return -ENOSYS;
}

#endif
