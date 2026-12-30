/* Windows temporary C11 stub for `net.pcap.io`.
 *
 * TEMPORARY SHIM (GAP-NET-07): Live Layer-2 capture & injection on Windows requires an
 * external Npcap/WinPcap kernel driver (`wpcap.dll`), which is not bundled with the OS.
 * All live entrypoints cleanly return `BLOOD_PCAP_ERR_NOSYS` (`-ENOSYS` equivalent) so
 * Windows builds link with zero warnings and offline `Capture.Mock` + `net.pcap` codecs
 * remain fully functional. */
#include "pcap_abi.h"

/* TEMPORARY SHIM (GAP-NET-07): Windows Npcap gap — returns unsupported (`BLOOD_PCAP_ERR_NOSYS`). */
int32_t blood_pcap_open(
    const uint8_t *iface_ptr,
    size_t iface_len,
    uint32_t snaplen,
    uint8_t promisc,
    int64_t *out_handle
) {
    (void)iface_ptr;
    (void)iface_len;
    (void)snaplen;
    (void)promisc;
    if (out_handle != NULL) *out_handle = 0;
    return BLOOD_PCAP_ERR_NOSYS;
}

/* TEMPORARY SHIM (GAP-NET-07): Windows Npcap gap — returns unsupported. */
int32_t blood_pcap_recv(
    int64_t handle,
    uint8_t *buf_ptr,
    size_t buf_len,
    int32_t timeout_ms,
    blood_pcap_rx_meta_t *out_meta
) {
    (void)handle;
    (void)buf_ptr;
    (void)buf_len;
    (void)timeout_ms;
    (void)out_meta;
    return BLOOD_PCAP_ERR_NOSYS;
}

/* TEMPORARY SHIM (GAP-NET-07): Windows Npcap gap — returns unsupported. */
int32_t blood_pcap_inject(
    int64_t handle,
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint64_t *out_sent
) {
    (void)handle;
    (void)frame_ptr;
    (void)frame_len;
    (void)out_sent;
    return BLOOD_PCAP_ERR_NOSYS;
}

/* TEMPORARY SHIM (GAP-NET-07): Windows Npcap gap — returns unsupported. */
int32_t blood_pcap_linktype(int64_t handle, uint32_t *out_linktype) {
    (void)handle;
    (void)out_linktype;
    return BLOOD_PCAP_ERR_NOSYS;
}

/* TEMPORARY SHIM (GAP-NET-07): Windows Npcap gap — returns unsupported. */
int32_t blood_pcap_snaplen(int64_t handle, uint32_t *out_snaplen) {
    (void)handle;
    (void)out_snaplen;
    return BLOOD_PCAP_ERR_NOSYS;
}

/* TEMPORARY SHIM (GAP-NET-07): Windows Npcap gap — returns unsupported. */
int32_t blood_pcap_fd(int64_t handle, int32_t *out_fd) {
    (void)handle;
    (void)out_fd;
    return BLOOD_PCAP_ERR_NOSYS;
}

/* TEMPORARY SHIM (GAP-NET-07): Windows Npcap gap — no-op close. */
int32_t blood_pcap_close(int64_t handle) {
    (void)handle;
    return BLOOD_PCAP_ERR_NOSYS;
}
