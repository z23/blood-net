# `net.tuntap` (Temporary OS TUN/TAP Shim & Mockable `Interface` Service)

> **Temporary shim — marked for removal (`anomalyco/blood#3972`, `GAP-NET-06`).** Live OS operations delegate to a narrow C11 FFI shim (`blood_tuntap_*`) with zero `std.Unsafe` in Blood code, isolated for removal once Blood's standard library exposes virtual network interfaces natively.

## Platform Support

| Platform | TUN (L3 IP) | TAP (L2 Ethernet) | Notes |
|---|---|---|---|
| Linux | `/dev/net/tun` (`IFF_TUN \| IFF_NO_PI`) | `/dev/net/tun` (`IFF_TAP \| IFF_NO_PI`) | Requires `CAP_NET_ADMIN` or root |
| macOS | `PF_SYSTEM` / `UTUN_CONTROL_NAME` | `Error.Unsupported` (`-ENOTSUP`) | Transparent 4-byte `utun` AF header framing via zero-copy `readv`/`writev` |
| Windows | `Error.Unsupported` (`-ENOSYS`) | `Error.Unsupported` (`-ENOSYS`) | Stubbed until Wintun or native stdlib TUN lands |
| All OS (Mock) | `Interface.Mock` (`MockDevice`) | `Interface.Mock` (`MockDevice`) | Deterministic in-memory single & paired virtual RX/TX queues, privilege-free |
