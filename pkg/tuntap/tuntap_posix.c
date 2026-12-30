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
 *   Stock macOS has no built-in kernel TAP without third-party kexts (`-ENOTSUP`). */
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

/* Waits until `fd` is ready for `events` (`POLLIN` or `POLLOUT`) using a cumulative
 * monotonic deadline (`deadline_ms`). Returns `1` when ready, `0` on timeout, or `-errno`. */
static int64_t poll_wait_until(
    int fd, short events, int32_t timeout_ms, int64_t deadline_ms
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

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc > 0) {
            if ((pfd.revents & POLLNVAL) != 0) return -(int64_t)EBADF;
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
int32_t blood_tuntap_open(
    uint8_t mode,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t *out_name_buf,
    size_t out_name_cap,
    uint64_t *out_name_len
) {
    if (mode > BLOOD_TUNTAP_MODE_TAP) return -EINVAL;
    if (out_name_len == NULL) return -EINVAL;
    if (out_name_cap > 0u && out_name_buf == NULL) return -EINVAL;
    if (name_len > 0u && name_ptr == NULL) return -EINVAL;
    if (name_len >= IFNAMSIZ) return -EINVAL;
    if (name_len > 0u && has_embedded_nul(name_ptr, name_len)) return -EINVAL;

    *out_name_len = 0u;

#if defined(__linux__)
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -normalize_errno(errno);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)((mode == BLOOD_TUNTAP_MODE_TAP ? IFF_TAP : IFF_TUN) | IFF_NO_PI);
    if (name_len > 0u) {
        memcpy(ifr.ifr_name, name_ptr, name_len);
        ifr.ifr_name[name_len] = '\0';
    }

    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        int err = errno;
        close(fd);
        return -normalize_errno(err);
    }

    ifr.ifr_name[IFNAMSIZ - 1u] = '\0';
    size_t actual_len = strlen(ifr.ifr_name);
    if (actual_len > out_name_cap) {
        close(fd);
        return -ERANGE;
    }
    if (actual_len > 0u) {
        memcpy(out_name_buf, ifr.ifr_name, actual_len);
    }
    *out_name_len = (uint64_t)actual_len;
    return (int32_t)fd;

#elif defined(__APPLE__)
    /* macOS has no built-in kernel TAP without third-party kexts. */
    if (mode == BLOOD_TUNTAP_MODE_TAP) return -ENOTSUP;

    uint32_t unit = 0u;
    int parse_rc = parse_utun_unit(name_ptr, name_len, &unit);
    if (parse_rc != 0) return parse_rc;

    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return -normalize_errno(errno);

    int fd_flags = fcntl(fd, F_GETFD);
    if (fd_flags < 0 || fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
        int err = errno;
        close(fd);
        return -normalize_errno(err);
    }

    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    size_t ctl_len = strlen(UTUN_CONTROL_NAME);
    if (ctl_len >= sizeof(info.ctl_name)) {
        close(fd);
        return -EINVAL;
    }
    memcpy(info.ctl_name, UTUN_CONTROL_NAME, ctl_len + 1u);

    if (ioctl(fd, CTLIOCGINFO, &info) != 0) {
        int err = errno;
        close(fd);
        return -normalize_errno(err);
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
        close(fd);
        return -normalize_errno(err);
    }

    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        int err = errno;
        close(fd);
        return -normalize_errno(err);
    }

    char ifname[IFNAMSIZ];
    memset(ifname, 0, sizeof(ifname));
    socklen_t ifname_len = (socklen_t)sizeof(ifname);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &ifname_len) != 0) {
        int err = errno;
        close(fd);
        return -normalize_errno(err);
    }

    ifname[sizeof(ifname) - 1u] = '\0';
    size_t actual_len = strlen(ifname);
    if (actual_len > out_name_cap) {
        close(fd);
        return -ERANGE;
    }
    if (actual_len > 0u) {
        memcpy(out_name_buf, ifname, actual_len);
    }
    *out_name_len = (uint64_t)actual_len;
    return (int32_t)fd;
#endif
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): read one TUN/TAP packet. */
int64_t blood_tuntap_read(
    int32_t fd,
    uint8_t mode,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
) {
    if (fd < 0) return -(int64_t)EBADF;
    if (mode > BLOOD_TUNTAP_MODE_TAP) return -(int64_t)EINVAL;
    if (buf_ptr == NULL || buf_cap == 0u) return -(int64_t)EINVAL;
#if defined(__APPLE__)
    if (mode == BLOOD_TUNTAP_MODE_TAP) return -(int64_t)ENOTSUP;
#endif

    int64_t deadline_ms = timeout_ms > 0 ? mono_ms_now() + (int64_t)timeout_ms : 0;

    for (;;) {
        int64_t wrc = poll_wait_until((int)fd, POLLIN, timeout_ms, deadline_ms);
        if (wrc <= 0) return wrc;

#if defined(__linux__)
        ssize_t n = read((int)fd, buf_ptr, buf_cap);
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

        ssize_t n = readv((int)fd, iov, 2);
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

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): write one TUN/TAP packet. */
int64_t blood_tuntap_write(
    int32_t fd,
    uint8_t mode,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
) {
    if (fd < 0) return -(int64_t)EBADF;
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
        int64_t wrc = poll_wait_until((int)fd, POLLOUT, timeout_ms, deadline_ms);
        if (wrc < 0) return wrc;
        if (wrc == 0) return -(int64_t)EAGAIN;

#if defined(__linux__)
        ssize_t n = write((int)fd, buf_ptr, buf_len);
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

        ssize_t n = writev((int)fd, iov, 2);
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
        close(s);
        return -normalize_errno(err);
    }
    close(s);
    if (ifr.ifr_mtu <= 0) return -EIO;
    return (int32_t)ifr.ifr_mtu;
}

/* TEMPORARY SHIM (anomalyco/blood#3972, GAP-NET-06): close TUN/TAP file descriptor. */
int32_t blood_tuntap_close(int32_t fd) {
    if (fd < 0) return 0;
    return close((int)fd) == 0 ? 0 : -normalize_errno(errno);
}

#else /* Other POSIX targets without Linux/macOS TUN support */

int32_t blood_tuntap_open(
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
    return -ENOSYS;
}

int64_t blood_tuntap_read(
    int32_t fd,
    uint8_t mode,
    uint8_t *buf_ptr,
    size_t buf_cap,
    int32_t timeout_ms
) {
    (void)fd;
    (void)mode;
    (void)buf_ptr;
    (void)buf_cap;
    (void)timeout_ms;
    return -(int64_t)ENOSYS;
}

int64_t blood_tuntap_write(
    int32_t fd,
    uint8_t mode,
    const uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms
) {
    (void)fd;
    (void)mode;
    (void)buf_ptr;
    (void)buf_len;
    (void)timeout_ms;
    return -(int64_t)ENOSYS;
}

int32_t blood_tuntap_mtu(const uint8_t *name_ptr, size_t name_len) {
    (void)name_ptr;
    (void)name_len;
    return -ENOSYS;
}

int32_t blood_tuntap_close(int32_t fd) {
    (void)fd;
    return -ENOSYS;
}

#endif
