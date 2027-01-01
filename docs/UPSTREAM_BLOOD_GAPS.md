# Upstream `anomalyco/blood` Standard Library & Core Package Gaps

This file tracks networking, socket, TLS, cryptographic, and gRPC capabilities needed across all **55 packages** in `z23/blood-net` (Waves 0–4D) that are currently absent from Blood `0.0.30`.

Note: Blood `0.0.28` introduced the swappable `tls.Tls` capability and native AWS-LC backends (`tls.awslc`, `crypto.awslc`) with TLS 1.3 client and server support, replacing `tls.openssl` / `crypto.openssl`, and Blood `0.0.29` added RSA/P-256/P-384 ops to `crypto.Crypto`. Blood `0.0.30` is a point release with no public `std/` or `pkg/` API changes. The gaps below reflect what remains missing as of `0.0.30`.

Every temporary C11 FFI shim in `blood-net` (`pkg/icmp`, `pkg/netlink`, `pkg/sockopt`, `pkg/pcap/io`, `pkg/tuntap`) links to an upstream `anomalyco/blood` issue below so shims can be retired cleanly as Blood's standard library expands.

---

## 1. Feature Requests Filed Upstream from `blood-net`

All 9 genuinely missing capabilities (verified non-duplicate against open/closed `anomalyco/blood` issues and PRs as of `v0.0.28`) have been filed upstream:

| ID | Upstream Issue | Area | Feature Request | Motivating `blood-net` Packages | Temporary Workaround |
|---|---|---|---|---|---|
| `GAP-NET-01` | [`anomalyco/blood#13603`](https://github.com/anomalyco/blood/issues/13603) | `std.sys.Net` | Unicast TTL/Hop-Limit (`IP_TTL`/`IPV6_UNICAST_HOPS`), GTSM (`IP_MINTTL`/`IPV6_MINHOPCOUNT`), inbound TTL (`IP_RECVTTL`/`IPV6_RECVHOPLIMIT`), and DSCP/TOS (`IP_TOS`/`IPV6_TCLASS`) without `.Ffi` *(distinct from `#12183` multicast TTL and `#1968` ECN)* | `net.bfd`, `net.bgp.io`, `net.icmp`, `net.twamp`, `net.ospf`, `net.vrrp`, `net.multicast` | `pkg/sockopt` C11 shim |
| `GAP-NET-02` / `GAP-NET-03` | [`anomalyco/blood#13604`](https://github.com/anomalyco/blood/issues/13604) | `std.sys.Net` | Capability-safe interface binding (`SO_BINDTODEVICE` Linux, `IP_BOUND_IF`/`IPV6_BOUND_IF` macOS/BSD) and UDP bind options (`SO_REUSEADDR`/`SO_REUSEPORT`) without `.Ffi` *(distinct from `#1589` FFI `Libc.setsockopt` and `#5885` TCP restart)* | `net.dhcp`, `net.icmp`, `net.bfd`, `net.bgp.io`, `net.pcep.io`, `net.snmp`, `net.syslog`, `net.ipfix.io`, `net.sflow.io`, `net.ntp`, `net.twamp`, `net.gtp`, `net.l2tp`, `net.wireguard`, `net.ike` | `pkg/sockopt` C11 shim |
| `GAP-NET-04` | [`anomalyco/blood#13605`](https://github.com/anomalyco/blood/issues/13605) | `std.sys.Net` | `TCP_MD5SIG` (RFC 2385) and `TCP_AO` (RFC 5925) socket options | `net.bgp.io`, `net.ldp`, `net.pcep.io` | `pkg/sockopt` Linux C11 shim |
| `GAP-NET-08` | [`anomalyco/blood#13606`](https://github.com/anomalyco/blood/issues/13606) | `std.sys.Net` | Kernel RX/TX packet timestamps (`SO_TIMESTAMPNS` / `SO_TIMESTAMPING`) on UDP/raw sockets | `net.ntp`, `net.ptp`, `net.twamp` (TWAMP/STAMP), `net.icmp`, `net.bfd` | `pkg/sockopt` & `pkg/icmp` |
| `GAP-NET-07` | [`anomalyco/blood#13607`](https://github.com/anomalyco/blood/issues/13607) | `std.sys.Net` | Raw L2 packet capture/injection sockets (`AF_PACKET` Linux / `/dev/bpf*` macOS/BSD) and raw IP | `net.pcap.io`, `net.l2`, `net.pppoe`, `net.dhcp`, `net.ospf`, `net.isis`, `net.vrrp`, `net.rsvp`, `net.multicast` | Narrow C11 shims (`pkg/icmp`, `pkg/pcap/io`) |
| `GAP-NET-06` | [`anomalyco/blood#13608`](https://github.com/anomalyco/blood/issues/13608) | `std.sys.Net` | `IPPROTO_SCTP` socket support (RFC 9260) | `net.ipfix.io` (RFC 7011 §10.2 mandatory-to-implement transport) | Omitted (TCP/UDP/TLS 1.3 only) |
| `GAP-TLS-01` | [`anomalyco/blood#13609`](https://github.com/anomalyco/blood/issues/13609) | `pkg/tls` | General-purpose DTLS 1.2 / 1.3 transport (RFC 6347 / 9147) beyond WebRTC-scoped `#4161` | `net.radius` (RFC 7360), `net.syslog` (RFC 6012), `net.snmp` (RFC 6353), `net.ipfix.io` (RFC 7011 §10.3) | Blocked (TCP/TLS 1.3 only) |
| `GAP-CRYPTO-03` | [`anomalyco/blood#13610`](https://github.com/anomalyco/blood/issues/13610) | `std.crypto` | Constant-time finite-field MODP Diffie-Hellman (RFC 3526 Groups 14/15/16) / arbitrary-exponent modular exponentiation *(note: `pkg/tls.rsa_modpow` accepts small odd public exponents only)* | `net.ike` (RFC 3526 Group 14 MODP-2048) | Clean-room constant-time 2048-bit 32×64-bit CIOS Montgomery in `pkg/ike/modp2048.blood` |
| `GAP-GRPC-01` | [`anomalyco/blood#13611`](https://github.com/anomalyco/blood/issues/13611) | `pkg/grpc` | Mutable, owned, or auto-wiped request `payload` buffer in `grpc.ServerHandler.message` so handlers can zeroize incoming private keys/passwords | `net.gnsi` (`Certz`/`Credentialz`), `net.gnoi` (`Cert`/`System`) | Decoded `Secret` structs are zeroized; caller-owned raw wire `payload` awaits `grpc` drop |

---

## 2. Pre-Existing Open Upstream Issues (Tracked & Cross-Referenced)

| Upstream Issue | Legacy Gap ID | Summary | `blood-net` Impact |
|---|---|---|---|
| `anomalyco/blood#10563` | `GAP-NET-05` | `[std.sys] Support Unix-domain datagram sockets (SOCK_DGRAM) and Linux abstract namespace addresses` | `net.syslog` (`/dev/log`; currently shimmed in `pkg/sockopt`) |
| `anomalyco/blood#315` | `GAP-NET-09` | `[http] Expose the TCP peer address to servers` *(tracks `std.sys.Net.peer_addr`; `#325` merged here)* | `net.tacacs`, `net.radius`, `net.bgp.io`, `net.pcep.io`, `net.ssh`, `net.ipfix.io`, `net.syslog`, `z23/blood-acs` |
| `anomalyco/blood#3836` | — | `[std] Return peer address from accept` | All TCP servers/collectors |
| `anomalyco/blood#9062` | — | `[std.sys.Net] Add local_addr(fd)` | `net.bfd`, `net.bgp.io`, `net.dhcp`, `net.icmp`, `net.wireguard`, `net.ike` (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#1560` | — | `[std] Net.local_addrs omits IPv6 & interfaces` | `net.dhcp`, `net.ospf`, `net.isis`, `net.vrrp`, `net.icmp`, `net.multicast` |
| `anomalyco/blood#9795` | — | `[std.sys.Net] Socket read/write timeout setters / deadline helpers` | Eliminates blocking `Net.send` hang hazard (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#12183` | `GAP-NET-10` | `[std.sys.Net] UDP multicast options (IPv4/IPv6 join/leave, TTL, loop)` | `net.dhcp`, `net.ptp`, `net.ntp`, `net.ospf`, `net.vrrp`, `net.multicast` (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#1508` | `GAP-NET-10` | `[std.sys.Net] IP_PKTINFO/IPV6_PKTINFO & original-dest ancillary data` | Multi-homed UDP servers (`net.dns`, `net.dhcp`, `net.ntp`, `net.radius`, `net.snmp`, `net.wireguard`, `net.ike`) |
| `anomalyco/blood#1968` | — | `[std.sys.Net] Per-datagram ECN ancillary data` | `net.twamp`/STAMP ECN telemetry & `net.tunnel` RFC 6040 ECN propagation |
| `anomalyco/blood#1848` | — | `[std.sys.Net] Protocol-specific / ICMP sockets` | Future replacement for `pkg/icmp` C11 shim |
| `anomalyco/blood#3972` | `GAP-NET-10` | `[std.sys] Cross-platform TUN interface` | Future replacement for `pkg/tuntap` C11 shim |
| `anomalyco/blood#1589` | — | `[std.os] Libc.setsockopt bytes (SO_BINDTODEVICE)` | Related FFI-level issue alongside `#13604` |
| `anomalyco/blood#5885` | — | `[std] a server restarted at once often finds its own port still taken` | Related `SO_REUSEADDR` issue alongside `#13604` |
| `anomalyco/blood#177` | — | `[tls] TLS 1.2 client support` *(has-pr)* | RadSec (`net.radius`), legacy AD LDAPS/StartTLS (`net.ldap`), older gear management/TR-069 |
| `anomalyco/blood#4160` | — | `[tls] TLS 1.2 server support` | RadSec, Syslog-TLS, TACACS+ TLS, NETCONF-TLS, PCEP-TLS, IPFIX-TLS servers |
| `anomalyco/blood#1694` | — | `[tls] Client certificate authentication (mTLS)` *(has-pr)* | RFC 8040 RESTCONF, RFC 7589 NETCONF-TLS, RFC 6614 RadSec, RFC 9887 TACACS+ TLS, RFC 8253 PCEP-TLS, LDAP `EXTERNAL`, gNMI/gNOI/gRIBI/gNSI mTLS |
| `anomalyco/blood#2227` | `GAP-TLS-02` (`GAP-TLS-EKM`) | `[pkg/tls] TLS 1.3 (P-384/P-521, mTLS, resumption, EKM)` | RFC 8915 NTS-KE (`net.ntp`), EAP-TLS MSK/EMSK (`net.radius`), AD LDAP Channel Binding RFC 5929 (`net.ldap`) |
| `anomalyco/blood#10561` | `GAP-TLS-02` (`GAP-TLS-EKM`) | `[tls.openssl] Server TLS, mTLS, optional TLS 1.2, EKM` *(server TLS shipped in `tls.awslc` in `0.0.28`; mTLS, TLS 1.2, and EKM remain open)* | Audited TLS backend across all 16 TLS-enabled transport packages |
| `anomalyco/blood#2936` | — | `feat(http): custom CA bundles and mTLS client identities` | `net.restconf`, `net.gnmi`, `net.gnoi`, `net.gribi`, `net.gnsi`, `net.dns` (DoH), `net.whois` (RDAP), `net.tr069` |
| `anomalyco/blood#9193` | — | `pkg/tls & pkg/http: custom cert verification (self-signed / TOFU)` | Lab/router self-signed certs across management/OpenConfig/TR-069 |
| `anomalyco/blood#1817` | — | `[quic] Client certificates and server-side mTLS` | `net.dns` DoQ (RFC 9250) |
| `anomalyco/blood#4161` | — | `[pkg] DTLS 1.2 and SRTP (WebRTC)` | WebRTC-scoped DTLS (complemented by `#13609` for general-purpose DTLS 1.2/1.3) |
| `anomalyco/blood#5126` & `#8926` | `GAP-CRYPTO-02` | `[std] Public AES block cipher in std.crypto, for modes other than GCM` & AES block decryption | `net.ntp` (NTS AES-SIV-CMAC-256 & AES-CMAC), `net.twamp` (AES-ECB/CBC), `net.snmp` (AES-CFB-128) — currently clean-room pure-Blood FIPS 197 AES |
| `anomalyco/blood#11696`, `#1620`, `#1856`, `#7885`, `#5127` | `GAP-CRYPTO-01` | Asymmetric ECDSA (P-256/P-384/P-521) & RSA sign/verify/keygen in `crypto.Crypto` / `std.crypto` / `pkg/tls` | `net.dns` (DNSSEC), `net.ssh`, `net.ike` |
| `anomalyco/blood#11755` | — | `[pkg/crypto] Unkeyed SHA-256/384/512 digests` | Audited crypto backend across all hashing/HMAC packages |

---

## 3. Temporary C11 Shim Inventory

All **55 packages** in `z23/blood-net` contain **zero `std.Unsafe`**. **49 packages** compile as pure Blood with zero C code. Only the **5 narrow C11 shims** below contain `.c` sources — each declares `caps: []`, isolates every foreign call as `priv` on a `Sys` service, and will be retired once the corresponding upstream Blood issues ship:

| Package | Path | C Symbol Prefix | Platforms Implemented | Retiring Upstream Issues |
|---|---|---|---|---|
| `net.icmp` | `pkg/icmp` | `blood_icmp_*` | Linux (`icmp_linux.c`), macOS (`icmp_darwin.c`), Windows (`icmp_windows.c`) | `#1848`, `#13606`, `#13607` |
| `net.netlink` | `pkg/netlink` | `blood_nl_*` | Linux (`netlink_linux.c`); macOS/Windows stub (`netlink_stub.c`) | Linux-specific `NETLINK_ROUTE` OS binding (no cross-platform stdlib equivalent) |
| `net.sockopt` | `pkg/sockopt` | `blood_sockopt_*` | Linux & macOS (`sockopt_posix.c`), Windows subset (`sockopt_windows.c`) | `#13603`, `#13604`, `#13605`, `#13606`, `#10563`, `#315`, `#3836`, `#9062`, `#9795`, `#12183`, `#1589` |
| `net.pcap.io` | `pkg/pcap/io` | `blood_pcap_*` | Linux `AF_PACKET` & macOS `/dev/bpf*` (`pcap_posix.c`); Windows stub (`pcap_windows.c`) | `#13607` |
| `net.tuntap` | `pkg/tuntap` | `blood_tuntap_*` | Linux `/dev/net/tun` & macOS `utun` (`tuntap_posix.c`); Windows stub (`tuntap_windows.c`) | `#3972` |

*Note:* `net.cli` (`pkg/cli`) sets `allow_ffi: true` only on Blood's own first-party `pkg/pty` dependency and compiles **zero custom C code**.
