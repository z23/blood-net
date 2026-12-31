# Upstream `anomalyco/blood` Standard Library & Core Package Gaps

This file tracks networking, socket, TLS, cryptographic, and gRPC capabilities needed across all **55 packages** in `z23/blood-net` (Waves 0–4D) that are currently absent from Blood `0.0.28`.

Note: Blood `0.0.28` introduced the swappable `tls.Tls` capability and native AWS-LC backends (`tls.awslc`, `crypto.awslc`) with TLS 1.3 client and server support, replacing `tls.openssl` / `crypto.openssl`. The gaps below reflect what remains missing after `0.0.28`.

Every temporary C11 FFI shim in `blood-net` (`pkg/icmp`, `pkg/netlink`, `pkg/sockopt`, `pkg/pcap/io`, `pkg/tuntap`) links to an ID in this document or an existing `anomalyco/blood` issue so shims can be removed cleanly as Blood's standard library expands.

---

## 1. New Feature Requests to Submit Upstream (No Existing Open Issue)

| ID | Area | Feature Request | Motivating `blood-net` Packages | Temporary Workaround |
|---|---|---|---|---|
| `GAP-NET-01` | `std.sys.Net` | Unicast TTL/Hop-Limit (`IP_TTL`/`IPV6_UNICAST_HOPS`), GTSM (`IP_MINTTL`/`IPV6_MINHOPCOUNT`), inbound TTL (`IP_RECVTTL`/`IPV6_RECVHOPLIMIT`), and DSCP/TOS (`IP_TOS`/`IPV6_TCLASS`) without `.Ffi` *(note: `#12183` covers multicast TTL only; `#1968` covers ECN only)* | `net.bfd` (RFC 5881 §5 GTSM + CS6), `net.bgp.io` (RFC 5082 GTSM), `net.icmp`, `net.twamp`, `net.ospf`, `net.vrrp`, `net.multicast` | `pkg/sockopt` C11 shim (`set_ttl`, `set_min_ttl`, `set_recv_ttl`, `set_dscp`, `configure_gtsm`, `recv_from_meta`) |
| `GAP-NET-02` | `std.sys.Net` | Capability-safe interface binding (`SO_BINDTODEVICE` Linux, `IP_BOUND_IF`/`IPV6_BOUND_IF` macOS/BSD) without `.Ffi` *(note: `#1589` only covers `std.os.Libc.setsockopt` under `.Ffi`)* | `net.dhcp`, `net.icmp`, `net.bfd`, `net.bgp.io`, `net.pcep.io`, `net.ntp`, `net.twamp`, `net.wireguard`, `net.ike`, VRF-aware clients | `pkg/sockopt` C11 shim (`set_bind_device`) |
| `GAP-NET-03` | `std.sys.Net` | UDP bind options (`SO_REUSEADDR` / `SO_REUSEPORT`) — `ListenOptions` currently applies only to TCP `Net.listen`, not UDP `Net.bind` / `bind_udp` | `net.dhcp`, `net.snmp`, `net.syslog`, `net.ipfix.io`, `net.sflow.io`, `net.bfd`, `net.ntp`, `net.twamp`, `net.gtp`, `net.l2tp`, `net.wireguard`, `net.ike` | `pkg/sockopt` C11 shim (`set_reuse_addr`, `set_reuse_port`) |
| `GAP-NET-04` | `std.sys.Net` | `TCP_MD5SIG` (RFC 2385) and `TCP_AO` (RFC 5925) socket options | `net.bgp.io` (carrier/IXP BGP-4 peering), `net.ldp` (RFC 5036 §2.9), `net.pcep.io` | `pkg/sockopt` Linux C11 shim (`set_tcp_md5sig`) |
| `GAP-NET-05` | `std.sys.Unix` | `AF_UNIX` datagram sockets (`SOCK_DGRAM`: bind/send\_to/recv\_from) — `std.sys.Unix` currently exposes `SOCK_STREAM` only | `net.syslog` (`/dev/log` local syslog) | `pkg/sockopt` C11 shim (`UnixDgramSocket`, `unix_dgram_send`) |
| `GAP-NET-06` | `std.sys.Net` | `IPPROTO_SCTP` socket support | `net.ipfix.io` (RFC 7011 §10.2 mandatory-to-implement transport) | Omitted (TCP/UDP/TLS 1.3 only) |
| `GAP-NET-07` | `std.sys.Net` | Raw IP (`SOCK_RAW`) & L2 packet sockets (`AF_PACKET` Linux / BPF macOS/BSD) | `net.dhcp` (unconfigured-NIC L2 DORA), `net.icmp` (raw fallback + RFC 4884/4950/5837 extensions), `net.pcap.io`, `net.l2`, `net.pppoe`, `net.ospf`, `net.isis`, `net.vrrp`, `net.rsvp`, `net.multicast` | Narrow C11 shims (`pkg/icmp`, `pkg/pcap/io`) |
| `GAP-NET-08` | `std.sys.Net` | Kernel RX/TX packet timestamps (`SO_TIMESTAMPNS` / `SO_TIMESTAMPING`) on UDP/raw sockets | `net.ntp`, `net.ptp`, `net.twamp` (TWAMP/STAMP), `net.icmp`, `net.bfd` | `pkg/sockopt` (`set_timestampns`, `recv_from_meta`) & `pkg/icmp` |
| `GAP-NET-09` | `std.sys.Net` | `peer_addr(fd)` (`getpeername`) alongside `#9062`'s `local_addr(fd)` *(note: `#3836` covers `accept`, not existing `Fd`s)* | `net.tacacs`, `net.radius`, `net.bgp.io`, `net.pcep.io`, `net.ssh`, `net.ipfix.io`, `net.syslog`, `z23/blood-acs` | `pkg/sockopt` C11 shim (`peer_addr`, `local_addr`) |
| `GAP-NET-10` | `std.sys.Net` / `std.sys` | Capability-safe `IP_PKTINFO`/`IPV6_PKTINFO` ancillary data (`#1508`), `SO_REUSEPORT` (`GAP-NET-03`) & IPv4/IPv6 multicast socket options (`#12183`) without `.Ffi`, plus cross-platform `AF_PACKET`/BPF (`GAP-NET-07`) and TUN/TAP (`#3972`) | Multi-homed UDP servers (`net.dns`, `net.dhcp`, `net.ntp`, `net.radius`, `net.snmp`, `net.wireguard`, `net.ike`), L2/capture (`net.pcap.io`, `net.l2`, `net.pppoe`), virtual tunnels (`net.tuntap`, `net.tunnel`) | `pkg/sockopt`, `pkg/pcap/io`, and `pkg/tuntap` C11 shims |
| `GAP-TLS-01` | `pkg/tls` | General-purpose DTLS 1.2 / 1.3 transport (RFC 6347 / 9147) beyond WebRTC-scoped `#4161` | `net.radius` (RFC 7360), `net.syslog` (RFC 6012), `net.snmp` (RFC 6353), `net.ipfix.io` (RFC 7011 §10.3) | Blocked (TCP/TLS 1.3 only) |
| `GAP-TLS-02` (`GAP-TLS-EKM`) | `pkg/tls` (`tls.Tls` / `tls.io.Stream`) | TLS 1.3 Exported Keying Material (RFC 8446 §7.5 `export_keying_material(label, context, len)`) on `tls.Tls` / `tls.io.Stream` *(cross-references `anomalyco/blood#2227` & `#10561`)* | `net.ntp` (RFC 8915 §4.3 NTS-KE C2S/S2C key export), `net.radius` (RFC 5216 / 9190 EAP-TLS MSK/EMSK), `net.ldap` (RFC 5929 Channel Binding) | `net.ntp` builds the RFC 8915 §4.3 exporter context (`nts_ekm_context`) and accepts caller-supplied `NtsKeys` in `NtsKeResponse.into_session` until upstream EKM lands |
| `GAP-CRYPTO-01` | `std.crypto` | Public RSA sign/verify, P-384/P-521 ECDSA, and constant-time block-cipher modes in `std.crypto` *(currently only partially exposed as helper functions in `pkg/tls`)* | `net.dns` (DNSSEC validation), `net.ssh` (RSA/ECDSA host keys & AES-CTR), `net.snmp` (AES-CFB-128), `net.ike` (ECDSA/RSA auth) | `net.ssh` & `net.ike` call `pkg/tls` P-256/P-384/RSA-verify helpers; Ed25519/X25519/AEAD prioritized |
| `GAP-CRYPTO-02` | `std.crypto` | Constant-time AES-ECB, AES-CBC, AES-CFB-128, AES-CMAC (RFC 4493), and AES-SIV (RFC 5297) in `std.crypto` | `net.ntp` (RFC 8915 NTS `AEAD_AES_SIV_CMAC_256` & RFC 8573 AES-CMAC), `net.twamp` (RFC 5357/4656 AES-128-ECB + AES-128-CBC), `net.snmp` (RFC 3826 AES-128/192/256 CFB-128) | Clean-room pure-Blood FIPS 197 table-lookup AES implementations in `pkg/ntp/aes_siv.blood`, `pkg/twamp/control.blood`, and `pkg/snmp/usm.blood` (with `std.crypto.ct_eq` & `std.crypto.Wipe`) |
| `GAP-CRYPTO-03` | `std.crypto` | Constant-time big-integer / finite-field MODP DH (RFC 3526 Groups 14/15/16) and RSA signing / PKCS#1 / PSS keygen in `std.crypto` *(note: `pkg/tls` already exposes `p256_*`, `p384_*`, `ecdsa_p256_sign`, `ecdsa_p384_sign`, `ecdsa_verify`, `rsa_key_ok`, `rsa_pkcs1_verify`, `rsa_pss_verify`, and `rsa_modpow` for small public exponents only)* | `net.ike` (RFC 3526 Group 14 MODP-2048 DH & RSA auth signing), `net.ssh` (RSA host-key signing/keygen), `net.dns` (DNSSEC RSA signing) | Clean-room constant-time 2048-bit 32×64-bit CIOS Montgomery MODP-2048 in `pkg/ike/modp2048.blood`; `net.ssh`/`net.ike` verify RSA signatures via `pkg/tls` while using Ed25519/ECDSA for signing |
| `GAP-GRPC-01` | `pkg/grpc` (`grpc.ServerHandler`) | Mutable or owned/wipeable request payload buffer in `grpc.ServerHandler.message(mut srv, mut call, payload: Vec<u8>)` — currently `payload: Vec<u8>` is an immutable borrow, preventing handlers from calling `std.crypto.Wipe.wipe_in_place` on raw incoming wire bytes containing private keys, TLS key pairs, or passwords | `net.gnsi` (`ServerAdapter` handling `Credentialz` passwords/host keys & `Certz` private keys), `net.gnoi` (`Server` handling `Cert` key pairs & `System` credentials) | Decoded `Secret`/credential structs are zeroized inside handlers, but the caller-owned wire `payload` buffer remains unwipeable until `grpc` releases it |

---

## 2. Already Requested Upstream (Track & Reference)

| Upstream Issue | Summary | `blood-net` Impact |
|---|---|---|
| `anomalyco/blood#177` | `[tls] TLS 1.2 client support` *(has-pr)* | RadSec (`net.radius`), legacy AD LDAPS/StartTLS (`net.ldap`), older gear RESTCONF/gNMI/gNOI/gRIBI/gNSI/NETCONF-TLS/TR-069 |
| `anomalyco/blood#4160` | `[tls] TLS 1.2 server support` | RadSec (`net.radius`), Syslog-TLS (`net.syslog`), TACACS+ TLS (`net.tacacs`), NETCONF-TLS (`net.netconf`), PCEP-TLS (`net.pcep.io`), IPFIX-TLS (`net.ipfix.io`) servers |
| `anomalyco/blood#1694` | `[tls] Client certificate authentication (mTLS)` *(has-pr)* | RFC 8040 RESTCONF, RFC 7589 NETCONF-TLS, RFC 6614 RadSec, RFC 9887 TACACS+ TLS, RFC 8253 PCEP-TLS, LDAP `EXTERNAL`, gNMI/gNOI/gRIBI/gNSI mTLS |
| `anomalyco/blood#2227` | `[pkg/tls] TLS 1.3 (P-384/P-521, mTLS, resumption, EKM)` | `GAP-TLS-02` (`GAP-TLS-EKM`): RFC 8915 NTS-KE (`net.ntp`), EAP-TLS MSK/EMSK (`net.radius`), AD LDAP Channel Binding RFC 5929 (`net.ldap`) |
| `anomalyco/blood#10561` | `[tls.openssl] Server TLS, mTLS, optional TLS 1.2, EKM` *(server TLS shipped in `tls.awslc` in `0.0.28`; mTLS, TLS 1.2, and EKM remain open)* | Audited TLS backend across all 16 TLS-enabled transport packages |
| `anomalyco/blood#2936` | `feat(http): custom CA bundles and mTLS client identities` | `net.restconf`, `net.gnmi`, `net.gnoi`, `net.gribi`, `net.gnsi`, `net.dns` (DoH), `net.whois` (RDAP), `net.tr069` |
| `anomalyco/blood#9193` | `pkg/tls & pkg/http: custom cert verification (self-signed / TOFU)` | Lab/router self-signed certs across `net.netconf`, `net.restconf`, `net.gnmi`, `net.gnoi`, `net.gribi`, `net.gnsi`, `net.tr069` |
| `anomalyco/blood#1817` | `[quic] Client certificates and server-side mTLS` | `net.dns` DoQ (RFC 9250) |
| `anomalyco/blood#4161` | `[pkg] DTLS 1.2 and SRTP (WebRTC)` | Partial overlap with `GAP-TLS-01` |
| `anomalyco/blood#3836` | `[std] Return peer address from accept` | All TCP servers/collectors (`net.tacacs`, `net.radius`, `net.bgp.io`, `net.pcep.io`, `net.syslog`, `net.ipfix.io`, `net.ssh`, `net.netconf`) |
| `anomalyco/blood#9062` | `[std.sys.Net] Add local_addr(fd)` | `net.bfd`, `net.bgp.io`, `net.dhcp`, `net.icmp`, `net.wireguard`, `net.ike` (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#1560` | `[std] Net.local_addrs omits IPv6 & interfaces` | `net.dhcp`, `net.ospf`, `net.isis`, `net.vrrp`, `net.icmp`, `net.multicast` |
| `anomalyco/blood#9795` | `[std.sys.Net] Socket read/write timeout setters / deadline helpers` | Eliminates blocking `Net.send` hang hazard across TCP/UDP transports (temporarily shimmed in `pkg/sockopt`) |
| `anomalyco/blood#12183` | `[std.sys.Net] UDP multicast options (IPv4/IPv6 join/leave, TTL, loop)` | `net.dhcp`, `net.ptp`, `net.ntp`, `net.ospf`, `net.vrrp`, `net.multicast` (temporarily shimmed in `pkg/sockopt`; see `GAP-NET-10`) |
| `anomalyco/blood#1508` | `[std.sys.Net] IP_PKTINFO/IPV6_PKTINFO & original-dest ancillary data` | Multi-homed UDP servers (`net.dns`, `net.dhcp`, `net.ntp`, `net.radius`, `net.snmp`, `net.wireguard`, `net.ike`; see `GAP-NET-10`) |
| `anomalyco/blood#1968` | `[std.sys.Net] Per-datagram ECN ancillary data` | `net.twamp`/STAMP ECN telemetry & `net.tunnel` RFC 6040 ECN propagation |
| `anomalyco/blood#1848` | `[std.sys.Net] Protocol-specific / ICMP sockets` | Future replacement for `pkg/icmp` C11 shim |
| `anomalyco/blood#3972` | `[std.sys] Cross-platform TUN interface` | Future replacement for `pkg/tuntap` C11 shim |
| `anomalyco/blood#1589` | `[std.os] Libc.setsockopt bytes (SO_BINDTODEVICE)` | Related to `GAP-NET-02` |
| `anomalyco/blood#1620` | `[std.crypto] P-256 ECDH and ECDSA primitives` | DNSSEC `ECDSAP256SHA256` (`net.dns`), `net.ssh`, and `net.ike` |
| `anomalyco/blood#11755` | `[pkg/crypto] Unkeyed SHA-256/384/512 digests` | Audited crypto backend across all hashing/HMAC packages |

---

## 3. Temporary C11 Shim Inventory

All **55 packages** in `z23/blood-net` contain **zero `std.Unsafe`**. **49 packages** compile as pure Blood with zero C code. Only the **5 narrow C11 shims** below contain `.c` sources — each declares `caps: []`, isolates every foreign call as `priv` on a `Sys` service, and will be retired once the corresponding upstream Blood feature ships:

| Package | Path | C Symbol Prefix | Platforms Implemented | Retiring Upstream Issue / GAP ID |
|---|---|---|---|---|
| `net.icmp` | `pkg/icmp` | `blood_icmp_*` | Linux (`icmp_linux.c`), macOS (`icmp_darwin.c`), Windows (`icmp_windows.c`) | `anomalyco/blood#1848`, `GAP-NET-07`, `GAP-NET-08` |
| `net.netlink` | `pkg/netlink` | `blood_nl_*` | Linux (`netlink_linux.c`); macOS/Windows return `Error.Unsupported` (`netlink_stub.c`) | Linux-specific `NETLINK_ROUTE` OS binding (no cross-platform stdlib equivalent) |
| `net.sockopt` | `pkg/sockopt` | `blood_sockopt_*` | Linux & macOS (`sockopt_posix.c`), Windows subset (`sockopt_windows.c`) | `GAP-NET-01`–`05`, `GAP-NET-08`, `GAP-NET-09`, `GAP-NET-10`, `#1589`, `#3836`, `#9062`, `#9795`, `#12183` |
| `net.pcap.io` | `pkg/pcap/io` | `blood_pcap_*` | Linux `AF_PACKET` & macOS `/dev/bpf*` (`pcap_posix.c`); Windows stub (`pcap_windows.c`) | `GAP-NET-07`, `GAP-NET-10` |
| `net.tuntap` | `pkg/tuntap` | `blood_tuntap_*` | Linux `/dev/net/tun` & macOS `utun` (`tuntap_posix.c`); Windows stub (`tuntap_windows.c`) | `anomalyco/blood#3972`, `GAP-NET-10` *(tagged `#3972` / `GAP-NET-06` in `pkg/tuntap` comments)* |

*Note:* `net.cli` (`pkg/cli`) sets `allow_ffi: true` only on Blood's own first-party `pkg/pty` dependency and compiles **zero custom C code**.
