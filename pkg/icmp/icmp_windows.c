/* Windows IP Helper unprivileged ICMP shim for `net.icmp`.
 *
 * Temporary FFI shim tracked under `anomalyco/blood#1848`, `GAP-NET-07`, and `GAP-NET-08`.
 *
 * Uses `IcmpCreateFile` / `Icmp6CreateFile`, `IcmpSendEcho2Ex` / `Icmp6SendEcho2` with
 * per-probe Win32 events, `WaitForMultipleObjects`, `IcmpParseReplies` / `Icmp6ParseReplies`,
 * and `GetBestRoute2` — matching the non-blocking send/wait/recv model of Linux and macOS. */
#include "icmp_abi.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <netioapi.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define BLOOD_WIN_MAX_INFLIGHT 64

typedef struct {
    int               active;
    int               completed;
    int               needs_parse;
    HANDLE            event;
    uint8_t          *payload;
    uint16_t          payload_len;
    uint8_t          *reply_buf;
    DWORD             reply_buf_len;
    uint16_t          ident;
    uint16_t          seq;
    DWORD             immediate_err;
    blood_icmp_addr_t target;
    IP_OPTION_INFORMATION opts;
    SOCKADDR_INET     src_addr;
    SOCKADDR_INET     dst_addr;
} win_slot_t;

typedef struct {
    HANDLE            icmp_handle;
    uint8_t           family;
    uint8_t           dont_fragment;
    uint32_t          if_index;
    blood_icmp_addr_t source;
    win_slot_t        slots[BLOOD_WIN_MAX_INFLIGHT];
} win_icmp_handle_t;

static INIT_ONCE g_wsa_once = INIT_ONCE_STATIC_INIT;
static int g_wsa_ok = 0;
static INIT_ONCE g_qpc_once = INIT_ONCE_STATIC_INIT;
static uint64_t g_qpc_freq = 0;

static BOOL CALLBACK init_wsa_once(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        g_wsa_ok = 1;
        return TRUE;
    }
    return FALSE;
}

static BOOL CALLBACK init_qpc_once(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    LARGE_INTEGER freq = {0};
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
        g_qpc_freq = (uint64_t)freq.QuadPart;
    }
    return TRUE;
}

static int ensure_wsa(void) {
    InitOnceExecuteOnce(&g_wsa_once, init_wsa_once, NULL, NULL);
    return g_wsa_ok ? 0 : EIO;
}

static int64_t win_mono_ns(void) {
    InitOnceExecuteOnce(&g_qpc_once, init_qpc_once, NULL, NULL);
    if (g_qpc_freq == 0) return 0;
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t ticks = (uint64_t)now.QuadPart;
    uint64_t secs = ticks / g_qpc_freq;
    uint64_t rem = ticks % g_qpc_freq;
    return (int64_t)(secs * 1000000000ULL + (rem * 1000000000ULL) / g_qpc_freq);
}

static int64_t win_wall_ns(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    /* 100ns ticks between 1601-01-01 and 1970-01-01. */
    const uint64_t epoch_diff = 116444736000000000ULL;
    if (uli.QuadPart < epoch_diff) return 0;
    return (int64_t)((uli.QuadPart - epoch_diff) * 100ULL);
}

static int addr_to_sockaddr_inet(const blood_icmp_addr_t *in, SOCKADDR_INET *out) {
    memset(out, 0, sizeof(*out));
    if (in->family == BLOOD_ICMP_FAM_V4) {
        out->Ipv4.sin_family = AF_INET;
        memcpy(&out->Ipv4.sin_addr, in->ip, 4);
        return 0;
    }
    if (in->family == BLOOD_ICMP_FAM_V6) {
        out->Ipv6.sin6_family = AF_INET6;
        memcpy(&out->Ipv6.sin6_addr, in->ip, 16);
        out->Ipv6.sin6_scope_id = in->scope_id;
        return 0;
    }
    return EINVAL;
}

static void sockaddr_inet_to_addr(const SOCKADDR_INET *in, blood_icmp_addr_t *out) {
    memset(out, 0, sizeof(*out));
    if (in->si_family == AF_INET) {
        out->family = BLOOD_ICMP_FAM_V4;
        memcpy(out->ip, &in->Ipv4.sin_addr, 4);
    } else if (in->si_family == AF_INET6) {
        out->family = BLOOD_ICMP_FAM_V6;
        memcpy(out->ip, &in->Ipv6.sin6_addr, 16);
        if (IN6_IS_ADDR_LINKLOCAL(&in->Ipv6.sin6_addr)) {
            out->scope_id = in->Ipv6.sin6_scope_id;
        }
    }
}

static uint8_t classify_ip_status(DWORD status, int v6) {
    switch (status) {
    case IP_TTL_EXPIRED_TRANSIT:
        return BLOOD_ICMP_WIN_CLASS_TIME_EXCEEDED;
    case IP_PACKET_TOO_BIG:
        return BLOOD_ICMP_WIN_CLASS_TOO_BIG;
    case IP_DEST_PROHIBITED:
        /* Note: IP_DEST_PROT_UNREACHABLE shares value 11004 with IP_DEST_PROHIBITED in <ipexport.h>. */
        return v6 ? BLOOD_ICMP_WIN_CLASS_FILTERED : BLOOD_ICMP_WIN_CLASS_UNREACHABLE;
    case IP_DEST_UNREACHABLE:
    case IP_DEST_NET_UNREACHABLE:
    case IP_DEST_HOST_UNREACHABLE:
    case IP_DEST_PORT_UNREACHABLE:
        return BLOOD_ICMP_WIN_CLASS_UNREACHABLE;
    default:
        return BLOOD_ICMP_WIN_CLASS_OTHER;
    }
}

static void free_slot(win_slot_t *s) {
    if (s->event != NULL) CloseHandle(s->event);
    free(s->payload);
    free(s->reply_buf);
    memset(s, 0, sizeof(*s));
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
    if (opts->dscp != 0) return ENOTSUP;
    if (opts->mode == BLOOD_ICMP_MODE_RAW) return ENOTSUP;
    if (opts->source.family != BLOOD_ICMP_FAM_NONE && opts->source.family != opts->family) {
        return EAFNOSUPPORT;
    }

    const int v6 = (opts->family == BLOOD_ICMP_FAM_V6);
    if (v6 && opts->dont_fragment != 0) return ENOTSUP;

    int wsa_err = ensure_wsa();
    if (wsa_err != 0) return wsa_err;

    uint32_t if_index = opts->if_index;
    if (iface_len > 0) {
        uint32_t resolved = 0;
        int32_t rc = blood_icmp_if_index(iface_ptr, iface_len, &resolved);
        if (rc != 0) return rc;
        if_index = resolved;
    }

    HANDLE ih = v6 ? Icmp6CreateFile() : IcmpCreateFile();
    if (ih == INVALID_HANDLE_VALUE) return EACCES;

    win_icmp_handle_t *h = (win_icmp_handle_t *)calloc(1, sizeof(*h));
    if (h == NULL) {
        IcmpCloseHandle(ih);
        return ENOMEM;
    }
    h->icmp_handle = ih;
    h->family = opts->family;
    h->dont_fragment = opts->dont_fragment;
    h->if_index = if_index;
    h->source = opts->source;

    *out_handle = (int64_t)(intptr_t)h;
    *out_fd = -1;
    *out_local_id = 0;
    *out_is_raw = 0;
    return 0;
}

int32_t blood_icmp_close(int64_t handle) {
    if (handle == 0) return 0;
    win_icmp_handle_t *h = (win_icmp_handle_t *)(intptr_t)handle;
    if (h->icmp_handle != INVALID_HANDLE_VALUE) {
        /* Cancel pending async IRPs first, wait for every kernel completion to release
         * reply_buf/event safely, and only then close the ICMP handle. */
        (void)CancelIoEx(h->icmp_handle, NULL);
    }
    for (int i = 0; i < BLOOD_WIN_MAX_INFLIGHT; ++i) {
        if (h->slots[i].active) {
            if (!h->slots[i].completed && h->slots[i].event != NULL) {
                WaitForSingleObject(h->slots[i].event, INFINITE);
            }
            free_slot(&h->slots[i]);
        }
    }
    if (h->icmp_handle != INVALID_HANDLE_VALUE) {
        IcmpCloseHandle(h->icmp_handle);
        h->icmp_handle = INVALID_HANDLE_VALUE;
    }
    free(h);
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
    if (handle == 0 || dst == NULL || out_info == NULL) return EINVAL;
    if (packet_len < 8 || packet_ptr == NULL) return EINVAL;

    win_icmp_handle_t *h = (win_icmp_handle_t *)(intptr_t)handle;
    if (dst->family != h->family) return EAFNOSUPPORT;

    win_slot_t *slot = NULL;
    for (int i = 0; i < BLOOD_WIN_MAX_INFLIGHT; ++i) {
        if (!h->slots[i].active) {
            slot = &h->slots[i];
            break;
        }
    }
    if (slot == NULL) return EAGAIN;

    /* Strip the 8-byte ICMP header; Windows IP Helper builds the Echo Request header itself. */
    size_t pay_len = packet_len - 8;
    if (pay_len > 65000) return EMSGSIZE;

    memset(slot, 0, sizeof(*slot));
    slot->payload_len = (uint16_t)pay_len;
    slot->payload = (uint8_t *)malloc(pay_len > 0 ? pay_len : 1);
    slot->reply_buf_len = (DWORD)(pay_len + sizeof(ICMPV6_ECHO_REPLY) + 256);
    slot->reply_buf = (uint8_t *)calloc(1, slot->reply_buf_len);
    slot->event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (slot->payload == NULL || slot->reply_buf == NULL || slot->event == NULL) {
        free_slot(slot);
        return ENOMEM;
    }
    if (pay_len > 0) memcpy(slot->payload, packet_ptr + 8, pay_len);

    slot->ident = ident;
    slot->seq = seq;
    slot->target = *dst;
    addr_to_sockaddr_inet(dst, &slot->dst_addr);

    if (h->source.family != BLOOD_ICMP_FAM_NONE) {
        if (addr_to_sockaddr_inet(&h->source, &slot->src_addr) != 0) {
            free_slot(slot);
            return EINVAL;
        }
    } else if (h->if_index != 0) {
        MIB_IPFORWARD_ROW2 row;
        memset(&row, 0, sizeof(row));
        if (GetBestRoute2(NULL, h->if_index, NULL, &slot->dst_addr, 0, &row, &slot->src_addr) != NO_ERROR) {
            free_slot(slot);
            return ENETUNREACH;
        }
    } else {
        slot->src_addr.si_family = slot->dst_addr.si_family;
    }

    slot->opts.Ttl = ttl ? ttl : 128;
    slot->opts.Flags = h->dont_fragment ? IP_FLAG_DF : 0;
    DWORD eff_timeout = timeout_ms ? (DWORD)timeout_ms : 1500u;

    int64_t wall_ns = win_wall_ns();
    int64_t mono_ns = win_mono_ns();
    DWORD count = 0;
    if (h->family == BLOOD_ICMP_FAM_V6) {
        count = Icmp6SendEcho2(
            h->icmp_handle, slot->event, NULL, NULL,
            &slot->src_addr.Ipv6, &slot->dst_addr.Ipv6,
            slot->payload, slot->payload_len, &slot->opts,
            slot->reply_buf, slot->reply_buf_len, eff_timeout
        );
    } else {
        count = IcmpSendEcho2Ex(
            h->icmp_handle, slot->event, NULL, NULL,
            slot->src_addr.Ipv4.sin_addr.s_addr, slot->dst_addr.Ipv4.sin_addr.s_addr,
            slot->payload, slot->payload_len, &slot->opts,
            slot->reply_buf, slot->reply_buf_len, eff_timeout
        );
    }
    DWORD err = count ? NO_ERROR : GetLastError();
    slot->active = 1;
    if (count > 0) {
        slot->completed = 1;
        slot->needs_parse = 0;
        slot->immediate_err = NO_ERROR;
        SetEvent(slot->event);
    } else if (err != ERROR_IO_PENDING) {
        slot->completed = 1;
        slot->needs_parse = 0;
        slot->immediate_err = err;
        SetEvent(slot->event);
    } else {
        slot->needs_parse = 1;
    }

    memset(out_info, 0, sizeof(*out_info));
    out_info->sent_mono_ns = mono_ns;
    out_info->sent_wall_ns = wall_ns;
    out_info->bytes_sent = packet_len;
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
    win_icmp_handle_t *h = (win_icmp_handle_t *)(intptr_t)handle;
    const int v6 = (h->family == BLOOD_ICMP_FAM_V6);

    for (;;) {
        win_slot_t *ready = NULL;
        for (int i = 0; i < BLOOD_WIN_MAX_INFLIGHT; ++i) {
            if (!h->slots[i].active) continue;
            if (h->slots[i].completed || WaitForSingleObject(h->slots[i].event, 0) == WAIT_OBJECT_0) {
                ready = &h->slots[i];
                break;
            }
        }
        if (ready == NULL) return EAGAIN;

        memset(out_rx, 0, sizeof(*out_rx));
        out_rx->rx_mono_ns = win_mono_ns();
        out_rx->rx_wall_ns = win_wall_ns();
        out_rx->origin = BLOOD_ICMP_ORIGIN_IPHELPER;
        out_rx->ident = ready->ident;
        out_rx->seq = ready->seq;
        out_rx->target = ready->target;

        if (ready->immediate_err != NO_ERROR) {
            DWORD status = ready->immediate_err;
            out_rx->peer = ready->target;
            out_rx->rtt_ns_override = 0;
            out_rx->os_errno = (int32_t)status;
            if (status == IP_REQ_TIMED_OUT) {
                free_slot(ready);
                continue;
            }
            out_rx->kind = BLOOD_ICMP_RX_WIN_ERROR;
            out_rx->win_class = classify_ip_status(status, v6);
            free_slot(ready);
            return 0;
        }

        DWORD count = 1;
        DWORD err = NO_ERROR;
        if (ready->needs_parse) {
            count = v6
                ? Icmp6ParseReplies(ready->reply_buf, ready->reply_buf_len)
                : IcmpParseReplies(ready->reply_buf, ready->reply_buf_len);
            err = count ? NO_ERROR : GetLastError();
        }

        DWORD status = err;
        DWORD rtt_ms = 0;
        if (count > 0) {
            if (v6) {
                ICMPV6_ECHO_REPLY rep;
                memcpy(&rep, ready->reply_buf, sizeof(rep));
                status = rep.Status;
                rtt_ms = rep.RoundTripTime;
                out_rx->peer.family = BLOOD_ICMP_FAM_V6;
                memcpy(out_rx->peer.ip, rep.Address.sin6_addr, 16);
                if (IN6_IS_ADDR_LINKLOCAL((const struct in6_addr *)rep.Address.sin6_addr)) {
                    out_rx->peer.scope_id = rep.Address.sin6_scope_id;
                }
                if (status == IP_SUCCESS && ready->payload_len > 0 &&
                    ready->reply_buf_len >= sizeof(ICMPV6_ECHO_REPLY) + ready->payload_len) {
                    size_t copy_n = (ready->payload_len < buf_len) ? (size_t)ready->payload_len : buf_len;
                    memcpy(buf_ptr, ready->reply_buf + sizeof(ICMPV6_ECHO_REPLY), copy_n);
                    out_rx->packet_len = (uint64_t)copy_n;
                }
            } else {
                ICMP_ECHO_REPLY rep;
                memcpy(&rep, ready->reply_buf, sizeof(rep));
                status = rep.Status;
                rtt_ms = rep.RoundTripTime;
                out_rx->peer.family = BLOOD_ICMP_FAM_V4;
                memcpy(out_rx->peer.ip, &rep.Address, 4);
                if (rep.Data != NULL && rep.DataSize > 0) {
                    size_t copy_n = (rep.DataSize < buf_len) ? (size_t)rep.DataSize : buf_len;
                    memcpy(buf_ptr, rep.Data, copy_n);
                    out_rx->packet_len = (uint64_t)copy_n;
                }
            }
        } else {
            out_rx->peer = ready->target;
        }

        out_rx->rtt_ns_override = (int64_t)rtt_ms * 1000000LL;
        out_rx->os_errno = (int32_t)status;
        if (status == IP_SUCCESS) {
            out_rx->kind = BLOOD_ICMP_RX_WIN_REPLY;
            free_slot(ready);
            return 0;
        }
        if (status == IP_REQ_TIMED_OUT) {
            free_slot(ready);
            continue;
        }
        out_rx->kind = BLOOD_ICMP_RX_WIN_ERROR;
        out_rx->win_class = classify_ip_status(status, v6);
        free_slot(ready);
        return 0;
    }
}

int32_t blood_icmp_wait(int64_t handle, int32_t timeout_ms, int32_t *out_ready) {
    if (handle == 0 || out_ready == NULL) return EINVAL;
    win_icmp_handle_t *h = (win_icmp_handle_t *)(intptr_t)handle;
    *out_ready = 0;

    HANDLE events[BLOOD_WIN_MAX_INFLIGHT];
    DWORD count = 0;
    for (int i = 0; i < BLOOD_WIN_MAX_INFLIGHT; ++i) {
        if (h->slots[i].active && h->slots[i].event != NULL) {
            events[count++] = h->slots[i].event;
        }
    }
    if (count == 0) {
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
        return 0;
    }
    DWORD wait_ms = (timeout_ms < 0) ? INFINITE : (DWORD)timeout_ms;
    DWORD rc = WaitForMultipleObjects(count, events, FALSE, wait_ms);
    if (rc >= WAIT_OBJECT_0 && rc < WAIT_OBJECT_0 + count) {
        *out_ready = 1;
        return 0;
    }
    if (rc == WAIT_TIMEOUT) return 0;
    return EIO;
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
    uint32_t if_index = 0;
    if (iface_len > 0) {
        int32_t rc = blood_icmp_if_index(iface_ptr, iface_len, &if_index);
        if (rc != 0) return rc;
    }

    SOCKADDR_INET dest;
    if (addr_to_sockaddr_inet(dst, &dest) != 0) return EINVAL;

    MIB_IPFORWARD_ROW2 row;
    SOCKADDR_INET src;
    memset(&row, 0, sizeof(row));
    memset(&src, 0, sizeof(src));
    if (GetBestRoute2(NULL, if_index, NULL, &dest, 0, &row, &src) != NO_ERROR) return ENETUNREACH;

    sockaddr_inet_to_addr(&src, out_src);
    *out_if_index = (uint32_t)row.InterfaceIndex;
    *out_if_name_written = 0;
    if (out_if_name != NULL && out_if_name_len > 0 && row.InterfaceIndex != 0) {
        (void)blood_icmp_if_name((uint32_t)row.InterfaceIndex, out_if_name, out_if_name_len, out_if_name_written);
    }
    return 0;
}

int32_t blood_icmp_if_index(const uint8_t *name_ptr, size_t name_len, uint32_t *out_index) {
    if (out_index == NULL || name_ptr == NULL || name_len == 0 || name_len >= IF_NAMESIZE) return EINVAL;
    *out_index = 0;
    char buf[IF_NAMESIZE];
    for (size_t i = 0; i < name_len; ++i) {
        if (name_ptr[i] == 0) return EINVAL;
    }
    memcpy(buf, name_ptr, name_len);
    buf[name_len] = '\0';
    NET_IFINDEX idx = if_nametoindex(buf);
    if (idx == 0) return ENODEV;
    *out_index = (uint32_t)idx;
    return 0;
}

int32_t blood_icmp_if_name(uint32_t index, uint8_t *out_ptr, size_t out_len, uint64_t *out_written) {
    if (out_written == NULL || out_ptr == NULL || out_len == 0 || index == 0) return EINVAL;
    *out_written = 0;
    char buf[IF_NAMESIZE];
    if (if_indextoname((NET_IFINDEX)index, buf) == NULL) return ENODEV;
    size_t n = strlen(buf);
    if (n > out_len) return ENOBUFS;
    memcpy(out_ptr, buf, n);
    *out_written = (uint64_t)n;
    return 0;
}

int32_t blood_icmp_now_ns(int64_t *out_mono_ns, int64_t *out_wall_ns) {
    if (out_mono_ns == NULL || out_wall_ns == NULL) return EINVAL;
    *out_mono_ns = win_mono_ns();
    *out_wall_ns = win_wall_ns();
    return 0;
}
