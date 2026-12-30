# Upstream `anomalyco/blood` Standard Library & Core Package Gaps

This file tracks networking, socket, TLS, and cryptographic capabilities needed by `z23/blood-net` that are currently absent from Blood `0.0.28`.

Note: Blood `0.0.28` introduced the swappable `tls.Tls` capability and native AWS-LC backends (`tls.awslc`, `crypto.awslc`) with TLS 1.3 client and server support, replacing `tls.openssl` / `crypto.openssl`. The gaps below reflect what remains missing after `0.0.28`.

Every temporary C11 FFI shim in `blood-net` (e.g., `pkg/sockopt`, `pkg/icmp`, `pkg/netlink`, `pkg/tuntap`, `pkg/pcap/io`) links to an ID in this document or an existing `anomalyco/blood` issue so shims can be removed cleanly as Blood's standard library expands.

---

## 1. New Feature Requests to Submit Upstream (No Existing Open Issue)

| ID | Area | Feature Request | Motivating `blood-net` Packages | Temporary Workaround |
|---|---|---|---|---|
| `GAP-NET-01` | `std.sys.Net` | Unicast TTL/Hop-Limit (`IP_TTL`/`IPV6_UNICAST_HOPS`), GTSM (`IP_MINTTL`/`IPV6_MINHOPCOUNT`), inbound TTL (`IP_RECVTTL`/`IPV6_RECVHOPLIMIT`), and DSCP/TOS (`IP_TOS`/`IPV6_TCLASS`) without `.Ffi` *(note: `#12183` covers multicast TTL only; `#1968` covers ECN only)* | `net.bfd` (RFC 5881 §5 GTSM + CS6), `net.bgp.io` (RFC 5082 GTSM), `net.icmp`, `net.twamp`, `net.ospf` | `pkg/sockopt` C11 shim |
| `GAP-NET-02` | `std.sys.Net` | Capability-safe interface binding (`SO_BINDTODEVICE` Linux, `IP_BOUND_IF`/`IPV6_BOUND_IF` macOS/BSD) without `.Ffi` *(note: `#1589` only covers `std.os.Libc.setsockopt` under `.Ffi`)* | `net.dhcp`, `net.icmp`, `net.bfd`, `net.bgp.io`, VRF-aware clients | `pkg/sockopt` C11 shim |
| `GAP-NET-03` | `std.sys.Net` | UDP bind options (`SO_REUSEADDR` / `SO_REUSEPORT`) — `ListenOptions` currently applies only to TCP `Net.listen`, not UDP `Net.bind` / `bind_udp` | `net.dhcp`, `net.snmp`, `net.syslog`, `net.ipfix.io`, `net.sflow.io`, `net.bfd`, `net.ntp` | `pkg/sockopt` C11 shim |
| `GAP-NET-04` | `std.sys.Net` | `TCP_MD5SIG` (RFC 2385) and `TCP_AO` (RFC 5925) socket options | `net.bgp.io` (carrier/IXP BGP-4 peering) | `pkg/sockopt` Linux C11 shim |
| `GAP-NET-05` | `std.sys.Unix` | `AF_UNIX` datagram sockets (`SOCK_DGRAM`: bind/send_to/recv_from) — `std.sys.Unix` currently exposes `SOCK_STREAM` only | `net.syslog` (`/dev/log` local syslog) | `pkg/sockopt` C11 shim |
| `GAP-NET-06` | `std.sys.Net` | `IPPROTO_SCTP` socket support | `net.ipfix.io` (RFC 7011 §10.2 mandatory-to-implement transport) | Omitted (TCP/UDP/TLS only) |
| `GAP-NET-07` | `std.sys.Net` | Raw IP (`SOCK_RAW`) & L2 packet sockets (`AF_PACKET` Linux / BPF macOS/BSD) | `net.dhcp` (unconfigured-NIC L2 DORA), `net.icmp` (raw fallback + RFC 4884/4950 MPLS extensions), `net.pcap.io`, `net.l2`, `net.pppoe`, `net.ospf`, `net.vrrp`, `net.multicast` | Narrow C11 shims (`pkg/icmp`, `pkg/pcap/io`) |
| `GAP-NET-08` | `std.sys.Net` | Kernel RX/TX packet timestamps (`SO_TIMESTAMPNS` / `SO_TIMESTAMPING`) on UDP/raw sockets | `net.ntp`, `net.ptp`, `net.twamp` (TWAMP/STAMP), `net.icmp`, `net.bfd` | `pkg/sockopt` (`SO_TIMESTAMPNS`/`SO_TIMESTAMP`) |
| `GAP-NET-09` | `std.sys.Net` | `peer_addr(fd)` (`getpeername`) alongside `#9062`'s `local_addr(fd)` *(note: `#3836` covers `accept`, not existing `Fd`s)* | `net.tacacs`, `net.radius`, `net.bgp.io`, `z23/blood-acs` | `pkg/sockopt` C11 shim |
| `GAP-TLS-01` | `pkg/tls` | General-purpose DTLS 1.2 / 1.3 transport (RFC 6347 / 9147) beyond WebRTC-scoped `#4161` | `net.radius` (RFC 7360), `net.syslog` (RFC 6012), `net.snmp` (RFC 6353), `net.ipfix.io` (RFC 7011 §10.3) | Blocked (TCP/TLS 1.3 only) |
| `GAP-CRYPTO-01` | `std.crypto` | Public RSA sign/verify, P-384/P-521 ECDSA, and constant-time AES-ECB/CFB/CTR in `std.crypto` | `net.dns` (DNSSEC validation), `net.ssh` (RSA/ECDSA host keys & AES-CTR), `net.snmp` (constant-time AES-CFB-128), `net.ike` | Table-lookup AES in `net.snmp`; Ed25519/X25519/AEAD prioritized |

---

## 2. Already Requested Upstream (Track & Reference)

| Upstream Issue | Summary | `blood-net` Impact |
|---|---|---|
| `anomalyco/blood#177` | `[tls] TLS 1.2 client support` *(has-pr)* | RadSec, legacy AD LDAPS/StartTLS, older gear RESTCONF/gNMI/NETCONF-TLS |
| `anomalyco/blood#4160` | `[tls] TLS 1.2 server support` | RadSec / Syslog-TLS / NETCONF-TLS servers |
| `anomalyco/blood#1694` | `[tls] Client certificate authentication (mTLS)` *(has-pr)* | RFC 8040 RESTCONF, RFC 7589 NETCONF-TLS, RFC 6614 RadSec, RFC 9887 TACACS+ TLS, LDAP `EXTERNAL`, gNMI mTLS |
| `anomalyco/blood#2227` | `[pkg/tls] TLS 1.3 (P-384/P-521, mTLS, resumption, EKM)` | EKM (`export_keying_material`) for EAP-TLS MSK/EMSK & AD LDAP Channel Binding (RFC 5929) |
| `anomalyco/blood#10561` | `[tls.openssl] Server TLS, mTLS, optional TLS 1.2, EKM` *(server TLS shipped in `tls.awslc` in `0.0.28`; mTLS, TLS 1.2, and EKM remain open)* | Audited TLS backend across all TLS-enabled packages |
| `anomalyco/blood#2936` | `feat(http): custom CA bundles and mTLS client identities` | `net.restconf` & `net.gnmi` production TLS |
| `anomalyco/blood#9193` | `pkg/tls & pkg/http: custom cert verification (self-signed / TOFU)` | Lab/router self-signed certs |
| `anomalyco/blood#1817` | `[quic] Client certificates and server-side mTLS` | `net.dns` DoQ |
| `anomalyco/blood#4161` | `[pkg] DTLS 1.2 and SRTP (WebRTC)` | Partial overlap with `GAP-TLS-01` |
| `anomalyco/blood#3836` | `[std] Return peer address from accept` | All TCP servers/collectors (`net.tacacs`, `net.radius`, `net.bgp.io`, `net.syslog`, `net.ipfix.io`) |
| `anomalyco/blood#9062` | `[std.sys.Net] Add local_addr(fd)` | `net.bfd`, `net.bgp.io`, `net.dhcp`, `net.icmp` (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#1560` | `[std] Net.local_addrs omits IPv6 & interfaces` | `net.dhcp`, `net.ospf`, `net.isis`, `net.vrrp`, `net.icmp` |
| `anomalyco/blood#9795` | `[std.sys.Net] Socket read/write timeout setters / deadline helpers` | Eliminates blocking `Net.send` hang hazard (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#12183` | `[std.sys.Net] UDP multicast options (IPv4/IPv6 join/leave, TTL, loop)` | `net.dhcp`, `net.ptp`, `net.ntp`, `net.ospf`, `net.vrrp`, `net.multicast` (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#1508` | `[std.sys.Net] IP_PKTINFO/IPV6_PKTINFO & original-dest ancillary data` | Multi-homed UDP servers |
| `anomalyco/blood#1968` | `[std.sys.Net] Per-datagram ECN ancillary data` | `net.twamp`/STAMP ECN telemetry |
| `anomalyco/blood#1848` | `[std.sys.Net] Protocol-specific / ICMP sockets` | Future replacement for `pkg/icmp` C11 shim |
| `anomalyco/blood#3972` | `[std.sys] Cross-platform TUN interface` | Future replacement for `pkg/tuntap` C11 shim |
| `anomalyco/blood#1589` | `[std.os] Libc.setsockopt bytes (SO_BINDTODEVICE)` | Related to `GAP-NET-02` |
| `anomalyco/blood#1620` | `[std.crypto] P-256 ECDH and ECDSA primitives` | DNSSEC ECDSAP256SHA256 & `net.ssh` |
| `anomalyco/blood#11755` | `[pkg/crypto] Unkeyed SHA-256/384/512 digests` | Audited crypto backend |
