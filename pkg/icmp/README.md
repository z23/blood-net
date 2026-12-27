# net.icmp

Unprivileged IPv4 and IPv6 ICMP datagram sockets and a mockable `net.icmp.Icmp` probing service for Blood.

## Features

- **Unprivileged by default** (no root / `CAP_NET_RAW` required):
  - **Linux:** `SOCK_DGRAM` + `IPPROTO_ICMP` / `IPPROTO_ICMPV6`, `IP_RECVERR` / `IPV6_RECVERR` (`MSG_ERRQUEUE` + `SO_EE_OFFENDER`), `SO_TIMESTAMPNS`, `IPV6_RECVPKTINFO`, `IP_TTL` / `IPV6_UNICAST_HOPS`, `IP_TOS` / `IPV6_TCLASS` (DSCP), `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER` (DF), and `SO_BINDTODEVICE`.
  - **macOS:** `SOCK_DGRAM` + `IPPROTO_ICMP` / `IPPROTO_ICMPV6`, `IP_BOUND_IF` / `IPV6_BOUND_IF`, `IP_TOS` / `IPV6_TCLASS`, `IP_DONTFRAG` (IPv4), 1 MiB default socket buffers, with outer IPv4 header and quoted-error decoding in pure Blood (`net.wire`).
  - **Windows:** IP Helper (`IcmpCreateFile` / `Icmp6CreateFile`, `IcmpSendEcho2Ex` / `Icmp6SendEcho2`, `GetBestRoute2`).
- **Linear socket handle (`Socket`):** compile-time guarantee against descriptor leaks; exposes `raw_fd()` on POSIX for external `poll`/`epoll`/`kqueue` loops.
- **Mockable `Icmp` service:** swap `Icmp.Live` for `Icmp.Mock` in tests for deterministic multi-hop traces, Packet Too Big / MTU events, and timeouts with zero sockets.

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
