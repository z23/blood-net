# net.icmp

IPv4 and IPv6 ICMP sockets (`SOCK_DGRAM` and `SOCK_RAW`), ping/traceroute/PMTUD engines, and a mockable `net.icmp.Icmp` probing service for Blood.

> **Temporary FFI shim — marked for future removal.** The C11 OS shims (`icmp_linux.c`, `icmp_darwin.c`, `icmp_windows.c`) exist until Blood's `std.sys.Net` supports ICMP/raw sockets and kernel packet timestamps natively (`anomalyco/blood#1848`, `GAP-NET-07`, and `GAP-NET-08` in `docs/UPSTREAM_BLOOD_GAPS.md`).

## Features

- **Unprivileged by default, with `SOCK_RAW` fallback (`SocketMode.Dgram`, `Raw`, `DgramOrRaw`):**
  - **Linux:** `SOCK_DGRAM` (`IP_RECVERR`/`IPV6_RECVERR`) or `SOCK_RAW` (delivers full wire ICMP errors including RFC 4884/4950 MPLS & RFC 5837 interface extensions), source-IP `bind`, `SO_TIMESTAMPNS`, `IPV6_RECVPKTINFO`, TTL/hop-limit with default restoration, DSCP, `IP_MTU_DISCOVER`/`IPV6_MTU_DISCOVER`, `SO_BINDTODEVICE`, and `getifaddrs`-backed `route_source`.
  - **macOS:** `SOCK_DGRAM` or `SOCK_RAW`, source-IP `bind`, `IP_BOUND_IF`/`IPV6_BOUND_IF`, DSCP, `IP_DONTFRAG` (IPv4), 1 MiB default socket buffers, `getifaddrs`-backed `route_source`, and pure-Blood wire decoding (`net.wire`).
  - **Windows:** IP Helper (`IcmpCreateFile`/`Icmp6CreateFile`, `IcmpSendEcho2Ex`/`Icmp6SendEcho2` with configurable timeout and source IP, `GetBestRoute2`).
- **High-level probing engines (`ping_series`, `traceroute`, `discover_pmtu`):** pure over `service Icmp`, working identically against `Icmp.Live` and `Icmp.Mock`.
- **Linear socket handle (`Socket`):** compile-time guarantee against descriptor leaks; exposes `raw_fd()` on POSIX for external `poll`/`epoll`/`kqueue` loops.

## Trust boundary

`net.icmp` compiles a narrow platform C11 shim (`icmp_linux.c`, `icmp_darwin.c`, or `icmp_windows.c`) and exports only `blood_icmp_*` symbols behind `net.icmp.Sys`. There is zero `std.Unsafe` in Blood code.

When adding `net.icmp` as a direct dependency:

```blood
Dep {
    name: "net.icmp"
    source: .Git { url: "https://github.com/z23/blood-net.git", tag: "v0.1.0", path: "pkg/icmp" }
    allow_ffi: true
}
```

Because `net.icmp.Sys` is owned by your direct dependency, your `main` or `test` can write `provide { net.icmp.Sys, net.icmp.Icmp.Live }` without adding an `ffi:` block to your own `package.blood`.
