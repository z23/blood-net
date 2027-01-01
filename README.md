# blood-net

Networking, ISP, routing, AAA, telemetry, OpenConfig management, and cryptographic transport libraries for the [Blood](https://github.com/anomalyco/blood) programming language (`blood 0.0.30`).

- **Documentation & package catalog:** [net.bloodpkgs.org](https://net.bloodpkgs.org) (GitHub Pages: `z23.github.io/blood-net`)
- **Upstream standard-library & shim tracker:** [`docs/UPSTREAM_BLOOD_GAPS.md`](docs/UPSTREAM_BLOOD_GAPS.md)

**63 packages** · **990+ passing tests** · **0 `std.Unsafe`** · **CI on Linux & macOS**

## Architecture & Trust Boundary

- **Zero `std.Unsafe`:** Every package in `z23/blood-net` contains zero `std.Unsafe`.
- **Pure (`caps: []`) vs. Companion `*.io` Split:** **57 of 63 packages** compile as pure Blood with zero C code — **22 strictly pure** (`caps: []`, zero host capabilities) wire codecs, parsers, and sans-I/O state machines, plus **35 capability-bounded** pure-Blood I/O packages declaring minimal explicit `caps`. Pure codecs pair with dedicated `*.io` transport/capture companions (`net.bgp.io`, `net.pcep.io`, `net.ipfix.io`, `net.sflow.io`, `net.pcap.io`, `net.ldp.io`, `net.ospf.io`, `net.isis.io`, `net.vrrp.io`, `net.rsvp.io`, `net.multicast.io`, `net.l2.io`, `net.wireguard.tun`) so offline parsers, simulators, and analyzers never need OS capabilities.
- **5 Narrow Temporary C11 FFI Shims:** Only [`net.icmp`](pkg/icmp), [`net.netlink`](pkg/netlink), [`net.sockopt`](pkg/sockopt), [`net.pcap.io`](pkg/pcap/io), and [`net.tuntap`](pkg/tuntap) compile platform C11 shims (`caps: []`, zero `std.Unsafe`, all foreign symbols `priv` behind a `Sys` service). Each shim is explicitly tagged for retirement in [`docs/UPSTREAM_BLOOD_GAPS.md`](docs/UPSTREAM_BLOOD_GAPS.md) once Blood's standard library exposes the underlying OS primitive natively. Additionally, [`net.cli`](pkg/cli) delegates PTY handling to Blood's first-party `pkg/pty` (`allow_ffi: true`, zero custom C code).
- **Explicit `tls.Tls` Capability & Pre-Alpha Crypto Notice:** All TLS 1.3, HTTPS, and gRPC transports declare explicit `tls.Tls` capability so applications select `tls.awslc.Live`, `tls.Unaudited`, or `tls.Disabled` at their program root. Blood `0.x`'s `std.crypto` and `pkg/tls` are early pre-alpha and unaudited; secrets across `blood-net` implement redacted `Show` and in-place volatile zeroization (`std.crypto.Wipe`).

---

## Available Packages (63)

### 1. Core Primitives & Temporary OS Shims (6)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.prefix` | [`pkg/prefix`](pkg/prefix) | pure (`caps: []`) | IPv4/IPv6 CIDR prefix math, IPv4-mapped canonicalization, CIDR summarization, and O(prefix\_len) binary radix Longest-Prefix-Match (LPM) tries (`MapV4`, `MapV6`, `Map`) |
| `net.pool` | [`pkg/pool`](pkg/pool) | pure (`caps: []`) | Sans-I/O network resilience primitives: monotonic `Deadline`, exponential `Backoff` with jitter (RFC 5080/8415), `CircuitBreaker`, multi-endpoint failover `EndpointPool`, and `TokenBucket` rate limiting |
| `net.sockopt` | [`pkg/sockopt`](pkg/sockopt) | `ffi` (`caps: []`) | *Temporary C11 shim (`GAP-NET-01`–`05`, `08`, `09`):* unicast TTL/GTSM/DSCP, `SO_BINDTODEVICE`/`IP_BOUND_IF`, `SO_REUSEADDR`/`SO_REUSEPORT`, socket timeouts, `SO_TIMESTAMPNS` + `recv_from_meta`, `TCP_MD5SIG`, IPv4/IPv6 multicast join/leave, `local_addr`/`peer_addr`, and `AF_UNIX` `SOCK_DGRAM` |
| `net.tuntap` | [`pkg/tuntap`](pkg/tuntap) | `ffi` (`caps: []`) | *Temporary C11 shim (`#3972`):* OS TUN/TAP virtual network interfaces (Linux `/dev/net/tun` `IFF_TUN`/`IFF_TAP`, macOS `utun` `PF_SYSTEM`), linear `Device`, and deterministic in-memory `Interface.Mock` (`MockDevice.pair`) |
| `net.pcap` | [`pkg/pcap`](pkg/pcap) | pure (`caps: []`) | Classic libpcap (μs/ns, LE/BE) and PCAPNG (`SHB`/`IDB`/`EPB`/`SPB`/`ISB`/`NRB` + options) streaming reader (`ClassicReader`, `NgReader`), auto-detector, and writer (`NgWriter`) |
| `net.pcap.io` | [`pkg/pcap/io`](pkg/pcap/io) | `ffi` (`caps: []`) | *Temporary C11 shim (`GAP-NET-07`):* live Layer-2 packet capture & injection (`AF_PACKET` on Linux, `/dev/bpf*` on macOS), linear `LiveHandle`/`Session`, and deterministic `Capture.Mock` |

### 2. Wire, Probing & Timing / SLA (8)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.wire` | [`pkg/wire`](pkg/wire) | pure (`caps: []`) | RFC 1071 incremental/one-shot checksums, IPv4/IPv6 + extension-header, UDP/TCP, and ICMPv4/ICMPv6 packet, quoted-error, and RFC 4884/4950/5837 MPLS/interface extension codecs |
| `net.icmp` | [`pkg/icmp`](pkg/icmp) | `ffi` (`caps: []`) | *Temporary C11 shim (`#1848`, `GAP-NET-07`/`08`):* unprivileged `SOCK_DGRAM` and `SOCK_RAW` IPv4/IPv6 ICMP sockets (Linux `IP_RECVERR`/timestamps, macOS Darwin, Windows IP Helper), `ping_series`, `traceroute`, `discover_pmtu`, linear `Socket`, and `Icmp.Mock` |
| `net.dns` | [`pkg/dns`](pkg/dns) | `Clock, Fs, Net, Process, Random, Scheduler` | Clean-room DNS library (RFC 1035/1995/4034/5155/5936/6698/6891/7858/7871/7873/8484/8914/8945/9460): DNSSEC (`DNSKEY`/`DS`/`RRSIG`/`NSEC`/`NSEC3` + `verify_rrsig`, trust-anchor chain walking, and NSEC/NSEC3 denial of existence), `HTTPS`/`SVCB`, `NAPTR`/`TLSA`/`SSHFP`, EDNS0, TSIG, AXFR/IXFR, `/etc/resolv.conf` & `/etc/hosts`, `ResponseCache`, `StubResolver`, UDP/TCP/DoT (TLS 1.3)/DoH clients, `UdpServer`/`TcpServer`, and `Dns.Mock` |
| `net.bfd` | [`pkg/bfd`](pkg/bfd) | `Clock, Net, Random` | Clean-room BFD & Seamless BFD (RFC 5880/5881/5883/7130/7880/7881/8562): Control & Echo codecs, MD5/SHA-1 `KeyChain` + modular replay window, GTSM TTL checks, async/S-BFD/LAG (`LagBundle`)/Multipoint (`MultipointHead`/`MultipointTail`) FSMs, SipHash `SessionTable`, `UdpEndpoint`, `Runner`, and `Bfd.Mock` |
| `net.ntp` | [`pkg/ntp`](pkg/ntp) | `Clock, Fs, Net, Random` | Clean-room RFC 5905 NTPv4/SNTP codec, KoD, clock offset/delay math, RFC 7822 Extension Fields, RFC 8915 NTS-KE (TLS 1.3 `NtsKeClient`/`NtsKeServer`) + RFC 5297 `AEAD_AES_SIV_CMAC_256` packet authentication, reusable UDP `Client`/`Server`, and `Ntp.Mock` |
| `net.twamp` | [`pkg/twamp`](pkg/twamp) | `Clock, Net, Random` | Clean-room RFC 5357 TWAMP-Control/Test/Light (unauthenticated, authenticated, encrypted AES-128-CBC + PBKDF2-HMAC-SHA1) and RFC 8762/8972 STAMP (+ TLV extensions) codecs, live TCP/UDP `ControlClient`/`ControlServer`/`UdpSender`/`UdpReflector`, and OWD/RTT/jitter/loss `StatsCollector` |
| `net.ptp` | [`pkg/ptp`](pkg/ptp) | pure (`caps: []`) | IEEE 1588-2008 / 1588-2019 (PTPv2 / PTPv2.1) wire codec, TLVs, Best Master Clock Algorithm (`run_bmca`), E2E/P2P delay computation, and sans-I/O `ClockDiscipline` |
| `net.whois` | [`pkg/whois`](pkg/whois) | `Clock, Fs, Net, Process, Random, Scheduler` | RFC 3912 WHOIS TCP `Client` with referral chasing, RFC 9082/9083/9224 RDAP JSON `RdapClient` + IANA `BootstrapTable` over `pkg/http`, RFC 2622/4012 IRR/RPSL parser + `IrrClient`/`IrrSession`, and `Transport.Mock` |

### 3. Routing, IGP, MPLS & Multicast (18)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.bgp` | [`pkg/bgp`](pkg/bgp) | pure (`caps: []`) | BGP-4 (RFC 4271/4360/4364/4724/4760/6793/7313/7432/7606/7752/7911/8092/8277/8955/9072/9252/9494/9514/9830: Extended/Large Communities, ADD-PATH, Labeled/VPN/EVPN/FlowSpec/BGP-LS/SR-Policy/SRv6 NLRIs, RFC 7606 treat-as-withdraw, `Fsm`, `Rib`, `RoutePolicy`, best-path), RPKI-RTR + ROV (`VrpTable`) + ASPA (`AspaTable`), and BMP v3 (`BmpStream`) |
| `net.bgp.io` | [`pkg/bgp/io`](pkg/bgp/io) | `Clock, Net` | Live TCP transport companion for `net.bgp`: BGP-4 speaker (`BgpPeer`), passive `BgpListener`, BMP v3 collector (`BmpCollector`/`BmpSession`), and RPKI-to-Router client (`RtrClient`) with `borrow_fd()` hooks for optional `net.sockopt` TCP-MD5/GTSM/VRF |
| `net.mrt` | [`pkg/mrt`](pkg/mrt) | pure (`caps: []`) | RFC 6396 / RFC 8050 MRT binary dump streaming `Reader` and `Writer` (`TABLE_DUMP`, `TABLE_DUMP_V2`, `BGP4MP`, `BGP4MP_ET`, `ADD_PATH`, `OSPFv2`/`OSPFv3`) integrated with `net.bgp` |
| `net.ospf` | [`pkg/ospf`](pkg/ospf) | pure (`caps: []`) | OSPFv2 (RFC 2328) & OSPFv3 (RFC 5340) packet & LSA codecs (Router, Network, Summary, AS-External, NSSA, Opaque/TE, Link, Intra-Area-Prefix), Fletcher-16, RFC 5709/7474 crypto auth, `Neighbor` FSM, `elect_dr_bdr`, `LsdbV2`/`LsdbV3`, and Dijkstra SPF (`compute_v2_spf` / `compute_spf_v3`) |
| `net.ospf.io` | [`pkg/ospf/io`](pkg/ospf/io) | `Capture` | Live OSPFv2 speaker over `net.pcap.io`: Hello transmit/receive, neighbor FSM, LSDB install, and SPF |
| `net.isis` | [`pkg/isis`](pkg/isis) | pure (`caps: []`) | IS-IS (ISO/IEC 10589, RFC 1195/5305/5308/8667/9352) PDU & TLV codecs (L1/L2 LAN & P2P IIH, LSP, CSNP, PSNP; Extended IS/IP/IPv6, TE, SR-MPLS/SRv6 sub-TLVs, HMAC-MD5/SHA-256 auth), ISO Fletcher-16, `Lsdb`, Dijkstra SPF (`compute_spf`), `elect_dis`, and P2P/LAN adjacency FSMs |
| `net.isis.io` | [`pkg/isis/io`](pkg/isis/io) | `Capture` | Live IS-IS P2P speaker over Ethernet LLC via `net.pcap.io` |
| `net.vrrp` | [`pkg/vrrp`](pkg/vrrp) | pure (`caps: []`) | VRRPv2 (RFC 3768) & VRRPv3 (RFC 9568) IPv4/IPv6 packet codecs, pseudo-header checksums, virtual MAC helpers, and sans-I/O Init/Backup/Master `Router` FSM |
| `net.vrrp.io` | [`pkg/vrrp/io`](pkg/vrrp/io) | `Capture` | Live VRRP speaker driving the sans-I/O `Router` FSM over `net.pcap.io` |
| `net.pcep` | [`pkg/pcep`](pkg/pcep) | pure (`caps: []`) | PCEP (RFC 5440/8231/8281/8664/8253): stateful PCE, PCE-initiated LSPs, SR-TE ERO/NAI objects & TLVs, incremental `Framer`, and sans-I/O `Session` FSM |
| `net.pcep.io` | [`pkg/pcep/io`](pkg/pcep/io) | `Clock, Fs, Net, Random` | Live TCP and RFC 8253 PCEP-over-TLS 1.3 (StartTLS) `Peer` & `Listener` companion for `net.pcep` with explicit `tls.Tls` |
| `net.ldp` | [`pkg/ldp`](pkg/ldp) | pure (`caps: []`) | LDP (RFC 5036/7552/4447/8077) PDU, message, TLV, and FEC codecs (Hello, Initialization, KeepAlive, Notification, Address, Label Mapping/Request/Withdraw/Release), incremental `Framer`, `Lib` binding store, and sans-I/O `Session` FSM |
| `net.ldp.io` | [`pkg/ldp/io`](pkg/ldp/io) | `Clock, Net` | Live TCP LDP speaker (`LdpPeer`) and passive `LdpListener` |
| `net.rsvp` | [`pkg/rsvp`](pkg/rsvp) | pure (`caps: []`) | RSVP & RSVP-TE (RFC 2205/2747/2961/3209/4090) packet, Bundle, and object codecs (`Path`/`Resv`/`Hello`/`ERO`/`RRO`/`FastReroute`/`Detour`), HMAC-MD5/SHA-1 Integrity, `HelloPeer`, and `LspStateTable` |
| `net.rsvp.io` | [`pkg/rsvp/io`](pkg/rsvp/io) | `Capture` | Live RSVP Hello/Path/Resv speaker over `net.pcap.io` |
| `net.multicast` | [`pkg/multicast`](pkg/multicast) | pure (`caps: []`) | IP Multicast control-plane codecs & state machines: IGMPv2/v3 (RFC 2236/3376), MLDv1/v2 (RFC 2710/3810), PIM-SM (RFC 7761), `QuerierState`, `GroupFilterState`, `elect_pim_dr`, and `compare_pim_assert` |
| `net.multicast.io` | [`pkg/multicast/io`](pkg/multicast/io) | `Capture` | Live PIM-SM Hello speaker over `net.pcap.io` |
| `net.netlink` | [`pkg/netlink`](pkg/netlink) | `ffi` (`caps: []`) | *Temporary C11 shim (`netlink_linux.c` + cross-platform stub):* Linux `NETLINK_ROUTE` policy-aware FIB lookups, route/ECMP/RFC 5549/MPLS/SRv6/rule/nexthop/link/addr/neighbor dumps & mutations, multicast `Monitor`, and `Netlink.Mock`/`MockMutable` |

### 4. Layer 2, Tunnels, Access & CPE (7)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.l2` | [`pkg/l2`](pkg/l2) | pure (`caps: []`) | Layer-2 & link-control codecs: Ethernet II/802.3 (with FCS CRC-32), 802.1Q/802.1ad QinQ, ARP (RFC 826), ICMPv6 NDP (RFC 4861), LLDP (802.1AB), CDP, LACP (802.1AX), STP/RSTP/MSTP BPDU (802.1D/1w/1s), EAPOL/802.1X, and MACsec SecTAG (802.1AE) |
| `net.l2.io` | [`pkg/l2/io`](pkg/l2/io) | `Capture` | Live Layer-2 Ethernet/LLDP speaker over `net.pcap.io` |
| `net.tunnel` | [`pkg/tunnel`](pkg/tunnel) | pure (`caps: []`) | Overlay & encapsulation codecs: MPLS label stacks, Pseudowire Control Word & ACH (RFC 3032/4385/5586), GRE/NVGRE (RFC 2784/2890/7637), VXLAN/VXLAN-GPE (RFC 7348), GENEVE + TLVs (RFC 8926), IP-in-IP/6in4/4in6 + RFC 6040 ECN, and SRv6 SRH + HMAC (RFC 8754) |
| `net.pppoe` | [`pkg/pppoe`](pkg/pppoe) | pure (`caps: []`) | PPPoE Discovery & Session (RFC 2516/4638) and PPP control/auth codecs (LCP, PAP, CHAP-MD5, IPCP RFC 1332, IPv6CP RFC 5072) plus sans-I/O `DiscoveryClient`, `AccessConcentrator`, `LcpFsm`, and `NcpFsm` |
| `net.l2tp` | [`pkg/l2tp`](pkg/l2tp) | `Clock, Net, Random` | L2TPv2 (RFC 2661) & L2TPv3 (RFC 3931) UDP/IP codecs, RFC 2661 §4.3 AVP hiding, challenge auth, sans-I/O `TunnelMachine`/`SessionMachine` FSMs, live UDP `Endpoint` (including `send_v3`/`recv_v3`), L2TPv2 `TunnelClient`/`TunnelServer`, and live L2TPv3 `V3Tunnel` SCCRQ/SCCRP/SCCCN |
| `net.gtp` | [`pkg/gtp`](pkg/gtp) | `Clock, Net, Random` | 3GPP GTPv1-U (TS 29.281), GTPv1-C (TS 29.060), and GTPv2-C (TS 29.274) headers, extension headers (QFI), Information Elements, TBCD/IMSI/APN/PLMN helpers, and live UDP `Endpoint` |
| `net.tr069` | [`pkg/tr069`](pkg/tr069) | `Clock, Fs, Net, Process, Random, Scheduler` | Broadband Forum TR-069 CWMP v1.4 SOAP/XML RPC codecs, HTTP Digest/Basic `CwmpHttpClient` & Connection Request over `pkg/http` + `pkg/xml`, and TR-369 USP v1.3 Protobuf Record & Msg codecs over `pkg/proto` |

### 5. AAA, DHCP & Device CLI (6)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.radius` | [`pkg/radius`](pkg/radius) | `Clock, Fs, Net, Random` | RADIUS library, UDP/TCP/RadSec (TLS 1.3) clients, and UDP/TCP/RadSec servers + CoA/DM (RFC 2865–2869/2548/2759/3748/5080/5176/5216/5997/6613/6614/6929/8044): PAP/CHAP/MS-CHAPv2/MPPE, EAP/EAP-TLS/PEAP/TTLS framing, `Dictionary`, `DedupCache`, proxy, Blast-RADIUS enforcement, `PooledClient`, and `Radius.Mock` |
| `net.tacacs` | [`pkg/tacacs`](pkg/tacacs) | `Clock, Fs, Net, Random` | RFC 8907 TACACS+ & RFC 9887 TLS 1.3 clients (`TcpClient`, `TlsClient`, multiplexed `SINGLE_CONNECT` `MuxClient`/`TlsMuxClient`, `PooledClient`) and reusable servers (`TcpServer`, `TlsServer`), ASCII/PAP/CHAP/MS-CHAPv1/v2, Authorization AV-pairs, Accounting, and `Tacacs.Mock` |
| `net.ldap` | [`pkg/ldap`](pkg/ldap) | `Clock, Fs, Net, Random` | LDAPv3 library & linear `Client`/`ClientPool` (RFC 4511–4516/2696/2849/3062/4532/5802): strict ASN.1 BER, all 21 ops, SASL (`PLAIN`/`EXTERNAL`/`CRAM-MD5`/`SCRAM-SHA-1`/`SCRAM-SHA-256`), RFC 4512 `Schema`, LDIF, VLV/Sync/DirSync/PPolicy controls, referral chasing, LDAPS/StartTLS/`ldapi://`, AD & POSIX helpers, and `Ldap.Mock` |
| `net.dhcp` | [`pkg/dhcp`](pkg/dhcp) | `Clock, Net, Random` | DHCPv4 (RFC 2131/3046/3118/3442/3925/4388/6926: Option 82/43/124/125/121/119, Delayed Auth, `LeaseFsmV4`, DORA) & DHCPv6 (RFC 8415/3633/5007/5460/6939: DUIDs, `IA_NA`/`IA_PD`, Relay, `LeaseFsmV6`, SARR), Bulk Leasequery TCP clients & framers, `UdpServerV4`/`UdpServerV6`, `UdpClient`, and `Dhcp.Mock` |
| `net.cli` | [`pkg/cli`](pkg/cli) | `pty` (`Clock`, `allow_ffi`) | Interactive SSH/Telnet PTY device CLI driver over Blood's `pkg/pty` + `pkg/regex`: **17 NOS profiles** (IOS/NX-OS/IOS-XR/ASA/EOS/Junos/RouterOS/SR OS/MD-CLI/VRP/FortiOS/PAN-OS/VyOS/SONiC/FRR/6WIND VSR/Linux), ANSI stripping, paging, config transactions (`commit`/`commit_confirmed`/`rollback`), `net.textfsm` structured output parsing (`send_command_textfsm`, `parse_textfsm_builtin`) alongside whitespace-table/KV parsers, and `Cli.Mock` |
| `net.textfsm` | [`pkg/textfsm`](pkg/textfsm) | pure (`caps: []`) | Clean-room TextFSM-compatible CLI structured output template parser & finite-state engine (`Template`, `Table`, `Row`) with built-in ISP/network-device starter templates |

### 6. Telemetry & Observability (7)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.syslog` | [`pkg/syslog`](pkg/syslog) | `Clock, Fs, Net, Random` | RFC 5424 & RFC 3164 Syslog codecs, vendor BSD parsers (Cisco/Junos/FortiGate/PAN-OS), `Filter`/`Batcher`, RFC 6587 TCP & RFC 5425 TLS 1.3 clients, RELP (`RelpClient`/`RelpServer`), `/dev/log` Unix stream, UDP/TCP/TLS/Unix collectors, and `Syslog.Mock` |
| `net.snmp` | [`pkg/snmp`](pkg/snmp) | `Clock, Net, Random` | SNMPv1/v2c/v3 (USM: AES-128/192/256 CFB-128, aes192c/aes256c, DES/3DES, MD5/SHA-1/SHA-256/384/512) codecs, UDP (`UdpClient`, `V3Client`) & RFC 3430 `TcpClient`, `TrapReceiver`, reusable `Agent`/`TcpAgent`, `MibRegistry` + `net.mib` SMIv2 loader (`load_smi_text`, `load_mib_tree`, `format_varbind_with_tree`), `pivot_table()`, and `Snmp.Mock` |
| `net.mib` | [`pkg/mib`](pkg/mib) | pure (`caps: []`) | Clean-room SMIv1 / SMIv2 MIB parser (RFC 2578/2579/2580), embedded standard MIBs (`SNMPv2-SMI`, `SNMPv2-TC`, `SNMPv2-MIB`, `IF-MIB`), OID `Tree` resolver, enum/BITS formatting, and table index decoder |
| `net.ipfix` | [`pkg/ipfix`](pkg/ipfix) | pure (`caps: []`) | RFC 7011/5103/6313 IPFIX (v10), RFC 3954 NetFlow v9, and NetFlow v5 codecs, structured data (`BasicList`/`SubTemplateList`), exporter-scoped SipHash `TemplateCache` with withdrawal & TTL, `SequenceTracker`, IANA IE registry, and `TcpStream` framer |
| `net.ipfix.io` | [`pkg/ipfix/io`](pkg/ipfix/io) | `Clock, Fs, Net, Random` | Live UDP, TCP, and TLS 1.3 collectors (`UdpCollector`, `TcpCollector`, `TlsCollector`) and exporters (`UdpExporter`, `TcpExporter`, `TlsExporter`) companion for `net.ipfix` |
| `net.sflow` | [`pkg/sflow`](pkg/sflow) | pure (`caps: []`) | sFlow v5 datagram codec: compact/expanded Flow & Counter samples (MPLS/NAT/URL/TCP/VLAN/LAG/Optical SFP/PFC/Processor/Host/MIB-2/HTTP/App) and tunnel-aware L2/QinQ/MPLS/GRE/VXLAN/GENEVE sampled-header parser |
| `net.sflow.io` | [`pkg/sflow/io`](pkg/sflow/io) | `Clock, Net` | Live UDP/6343 `UdpCollector`, per-agent sequence-loss `AgentTracker`, and `SamplingScaler` bps/pps estimator companion for `net.sflow` |

### 7. Management, OpenConfig & Schemas (7)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.netconf` | [`pkg/netconf`](pkg/netconf) | `Clock, Fs, Net, Process, Random` | NETCONF 1.0/1.1 framing, RFC 6241/7950/8639/8641/6022/5717/6243/8526 RPCs & YANG-Push, server `<rpc>` dispatcher, pure-Blood `net.ssh` RFC 6242 client/server transport (`NativeSshSession`/`SshServerSession`) alongside `ssh -s netconf` subprocess transport, RFC 7589 TLS 1.3 client/server (`TlsSession`/`TlsServer`) & RFC 8071 `CallHomeListener`, and `Netconf.Mock` |
| `net.restconf` | [`pkg/restconf`](pkg/restconf) | `Clock, Fs, Net, Process, Random, Scheduler` | RFC 8040 RESTCONF, RFC 8072 YANG Patch (JSON & XML), RFC 8527 NMDA `/ds/` operations, YANG Library discovery, conditional ETag/304 & `If-Modified-Since`, and streaming `EventStream` SSE notifications over `pkg/http` + `pkg/xml` |
| `net.gnmi` | [`pkg/gnmi`](pkg/gnmi) | `Clock, Fs, Net, Process, Random, Scheduler` | OpenConfig gNMI v0.10.0 Protobuf codecs (`pkg/proto`), path parser/formatter, extensions (`MasterArbitration`, `History`, `Commit`), `Client`, bidi `SubscribeStream`, `ServerAdapter`, and `Gnmi.Mock` over `pkg/grpc` |
| `net.gnoi` | [`pkg/gnoi`](pkg/gnoi) | `Clock, Fs, Net, Process, Random, Scheduler` | OpenConfig gNOI (`System`, `Cert`, `File`, `Interface`, `BGP`, `OS`) Protobuf codecs, unary & streaming `Client` (`PingStream`, `TracerouteStream`, `FileGetStream`/`FilePutStream`, `OsInstallStream`, `CertInstallStream`/`CertRotateStream`), and multi-service `Server` adapter over `pkg/grpc` |
| `net.gribi` | [`pkg/gribi`](pkg/gribi) | `Clock, Fs, Net, Process, Random, Scheduler` | OpenConfig gRIBI (`Modify` bidi `ModifyStream`, `Get`, `Flush`, AFT IPv4/IPv6/MPLS/MAC/NextHop/NextHopGroup, election IDs, ACK/persistence modes), `Client`, `Server`, `AftStore`, and `Gribi.Mock` over `pkg/grpc` |
| `net.gnsi` | [`pkg/gnsi`](pkg/gnsi) | `Clock, Fs, Net, Process, Random, Scheduler` | OpenConfig gNSI (`Authz`, `Pathz`, `Certz`, `Credentialz`, `Acctz`) Protobuf codecs, rotation & accounting stream `Client`, multi-service `ServerAdapter`, and redacted `Secret` handling over `pkg/grpc` |
| `net.yang` | [`pkg/yang`](pkg/yang) | pure (`caps: []`) | Clean-room YANG 1.0 / 1.1 (RFC 6020 / RFC 7950) lexer, AST, multi-module `SchemaContext` resolver (imports/includes/groupings/augments/identities/deviations), path lookup, and leaf value validation |

### 8. Pure-Blood Cryptographic Transports (4)

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.ssh` | [`pkg/ssh`](pkg/ssh) | `Clock, Fs, Net, Random` | Pure-Blood SSH-2 (RFC 4251–4254/5647/8308/8332/8709, OpenSSH `chacha20-poly1305`, strict-kex): `curve25519-sha256` KEX, Ed25519/ECDSA-P256/RSA host-key verification & `known_hosts`, AEAD transport, publickey/password/keyboard-interactive userauth, multiplexed channels (`exec`, `shell`+PTY, `subsystem` incl. `"netconf"`, `direct-tcpip`), SFTP v3 `SftpClient`, and live TCP `Client`/`Server` |
| `net.wireguard` | [`pkg/wireguard`](pkg/wireguard) | `Clock, Net, Random` | Pure-Blood WireGuard (`Noise_IKpsk2` Initiation/Response/Cookie/Transport Data, X25519, BLAKE2s-256, ChaCha20-Poly1305, XChaCha20-Poly1305, TAI64N, MAC1/MAC2 DoS cookies, RFC 6479 2048-bit `ReplayWindow`, key rotation & secret zeroization, live UDP `Endpoint`, and AllowedIPs cryptokey routing) |
| `net.wireguard.tun` | [`pkg/wireguard/tun`](pkg/wireguard/tun) | `Clock, Net, Random, Interface` | TUN <-> WireGuard data-plane pump using AllowedIPs longest-prefix lookup |
| `net.ike` | [`pkg/ike`](pkg/ike) | `Clock, Fs, Net, Random` | Pure-Blood IKEv2 (RFC 7296/7427/7634/8031): all core payloads, NAT-T UDP/4500 framing, DH Groups 14 (clean-room CIOS Montgomery MODP-2048) / 19 (P-256) / 20 (P-384) / 31 (Curve25519), `SKEYSEED`/`prf+` key schedule, AEAD `SK` encryption, RFC 4303 ESP `seal_esp`/`open_esp`, PSK/ECDSA/Ed25519/RSA auth, sans-I/O `Sa` FSM, and live UDP `Endpoint` |

---

## Examples

- [`examples/ping`](examples/ping) (`blood_net.ping`): unprivileged ICMP ping and TTL hop-sweep CLI built on `net.icmp` and `net.wire`

## Using from Another Blood Project

Install any package individually from the `v0.9.3` release tag (`@v0.9.3`) on Blood `0.0.30` (or follow `--branch main` / pin `--rev <sha>`). When a package requires transitive grants (e.g., `pkg/http`, `pkg/grpc`, `pkg/tls`, or intra-workspace deps), `blood pkg add` prints the exact `Grant` entries for your `package.blood` / `workspace.blood`:

```sh
# Strictly pure codecs, parsers & FSMs (zero FFI, zero host capabilities)
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/prefix --name net.prefix
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/wire --name net.wire
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/bgp --name net.bgp
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/ospf --name net.ospf
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/l2 --name net.l2
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/ipfix --name net.ipfix
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/sflow --name net.sflow
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/pcap --name net.pcap
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/mib --name net.mib
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/textfsm --name net.textfsm
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/yang --name net.yang

# Companion *.io live transports (zero FFI)
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/bgp/io --name net.bgp.io --caps Clock,Net
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/pcep/io --name net.pcep.io --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/ipfix/io --name net.ipfix.io --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/sflow/io --name net.sflow.io --caps Clock,Net

# Narrow temporary C11 FFI shims (zero std.Unsafe; allow_ffi only)
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/icmp --name net.icmp --allow-ffi
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/netlink --name net.netlink --allow-ffi
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/sockopt --name net.sockopt --allow-ffi
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/tuntap --name net.tuntap --allow-ffi
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/pcap/io --name net.pcap.io --allow-ffi

# Interactive SSH/Telnet PTY CLI driver (uses Blood's pkg/pty + pkg/regex)
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/cli --name net.cli --caps Clock --allow-ffi

# Pure-Blood cryptographic transports (zero FFI)
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/ssh --name net.ssh --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/wireguard --name net.wireguard --caps Clock,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/ike --name net.ike --caps Clock,Fs,Net,Random

# AAA, DHCP, Timing, Probing & Telemetry (zero FFI)
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/radius --name net.radius --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/tacacs --name net.tacacs --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/ldap --name net.ldap --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/dhcp --name net.dhcp --caps Clock,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/bfd --name net.bfd --caps Clock,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/ntp --name net.ntp --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/twamp --name net.twamp --caps Clock,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/snmp --name net.snmp --caps Clock,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/syslog --name net.syslog --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/netconf --name net.netconf --caps Clock,Fs,Net,Process,Random

# HTTP / gRPC / OpenConfig packages (explicit tls.Tls capability)
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/dns --name net.dns --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/whois --name net.whois --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/restconf --name net.restconf --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/gnmi --name net.gnmi --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/gnoi --name net.gnoi --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/gribi --name net.gribi --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/gnsi --name net.gnsi --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.9.3 --path pkg/tr069 --name net.tr069 --caps Clock,Fs,Net,Process,Random,Scheduler
```

## Development

```sh
blood check
blood lint
blood test
python3 scripts/check_bytes_consume.py
python3 scripts/check_cumulative_deadlines.py
python3 scripts/check_decoder_capacity.py
python3 scripts/check_ffi_no_inline_asm.py
python3 scripts/check_utf8_str_slicing.py
blood run blood_net.ping.main -- 127.0.0.1
blood run blood_net.ping.main -- --trace 1.1.1.1 8
```
