const VERSION = "v0.9.5";
const REPO = "https://github.com/z23/blood-net/tree/main";

function installCmd(path, name, flags = "") {
  return `blood pkg add github:z23/blood-net@${VERSION} --path ${path} --name ${name}${flags ? ` ${flags}` : ""}`;
}

const PACKAGES = [
  // 1. Core Primitives & Temporary OS Shims (6)
  {
    name: "net.prefix",
    path: "pkg/prefix",
    cat: "core",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 1918 · 3021 · 3849 · 4193 · 4291 · 5737 · 6598",
    desc: "IPv4/IPv6 CIDR prefix math, IPv4-mapped canonicalization, CIDR summarization, and O(prefix_len) binary radix Longest-Prefix-Match (LPM) tries.",
    apis: ["Ipv4Prefix", "Ipv6Prefix", "IpPrefix", "MapV4", "MapV6", "Map", "canonicalize_ip"],
    install: installCmd("pkg/prefix", "net.prefix"),
  },
  {
    name: "net.pool",
    path: "pkg/pool",
    cat: "core",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 5080 · RFC 8415 (Exponential Backoff & Jitter)",
    desc: "Sans-I/O network resilience primitives: monotonic deadlines, exponential backoff with jitter, circuit breakers, multi-endpoint failover pools, and token-bucket rate limiters.",
    apis: ["Deadline", "Backoff", "CircuitBreaker", "EndpointPool", "TokenBucket"],
    install: installCmd("pkg/pool", "net.pool"),
  },
  {
    name: "net.sockopt",
    path: "pkg/sockopt",
    cat: "core",
    badge: "ffi · temp shim",
    badgeClass: "badge-ffi",
    rfcs: "RFC 2385 (TCP-MD5) · RFC 5082 / 5881 (GTSM) · AF_UNIX DGRAM",
    desc: "Temporary C11 shim (zero std.Unsafe) for OS socket options not yet in std.sys.Net: unicast TTL/GTSM/DSCP, SO_BINDTODEVICE/IP_BOUND_IF, SO_REUSEADDR/PORT, timeouts, SO_TIMESTAMPNS + recv_from_meta, TCP_MD5SIG, IPv6 multicast, local/peer addr, and AF_UNIX SOCK_DGRAM.",
    apis: ["configure_gtsm", "set_dscp", "set_bind_device", "set_reuse_port", "set_tcp_md5sig", "recv_from_meta", "UnixDgramSocket", "peer_addr"],
    install: installCmd("pkg/sockopt", "net.sockopt", "--allow-ffi"),
  },
  {
    name: "net.tuntap",
    path: "pkg/tuntap",
    cat: "core",
    badge: "ffi · temp shim",
    badgeClass: "badge-ffi",
    rfcs: "Linux /dev/net/tun (IFF_TUN/IFF_TAP) · macOS utun PF_SYSTEM",
    desc: "Temporary C11 shim (zero std.Unsafe, #3972) for OS TUN/TAP virtual network interfaces with linear Device handles, MTU query, stats, and deterministic in-memory Interface.Mock pairs.",
    apis: ["Device.open", "Device.read", "Device.write", "Device.mtu", "Interface.Live", "Interface.Mock", "MockDevice.pair"],
    install: installCmd("pkg/tuntap", "net.tuntap", "--allow-ffi"),
  },
  {
    name: "net.pcap",
    path: "pkg/pcap",
    cat: "core",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "Classic libpcap (μs/ns, LE/BE) · PCAPNG (SHB/IDB/EPB/SPB/ISB/NRB)",
    desc: "Pure-Blood classic PCAP and PCAPNG streaming reader, format auto-detector, bounded decoder, and writer with option blocks and timestamp precision preservation.",
    apis: ["decode_auto", "ClassicReader", "NgReader", "NgWriter", "encode_classic", "encode_ng", "CaptureFile"],
    install: installCmd("pkg/pcap", "net.pcap"),
  },
  {
    name: "net.pcap.io",
    path: "pkg/pcap/io",
    cat: "core",
    badge: "ffi · temp shim",
    badgeClass: "badge-ffi",
    rfcs: "Linux AF_PACKET · macOS /dev/bpf* · Capture.Mock",
    desc: "Temporary C11 shim (zero std.Unsafe, GAP-NET-07) for live Layer-2 packet capture and frame injection paired with net.pcap and deterministic Capture.Mock.",
    apis: ["LiveHandle.open", "LiveHandle.recv", "LiveHandle.inject", "Session.open", "Capture.Live", "Capture.Mock", "MockState"],
    install: installCmd("pkg/pcap/io", "net.pcap.io", "--allow-ffi"),
  },

  // 2. Wire, Probing & Timing / SLA (8)
  {
    name: "net.wire",
    path: "pkg/wire",
    cat: "probing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 768 · 791 · 792 · 1071 · 4443 · 4884 · 4950 · 5837 · 8200 · 9293",
    desc: "RFC 1071 incremental/one-shot checksums, IPv4/IPv6 + extension-header, UDP/TCP, and ICMPv4/ICMPv6 packet, quoted-error, and RFC 4884/4950/5837 MPLS/interface extension codecs.",
    apis: ["Checksum", "internet_checksum", "parse_ipv4_header", "parse_ipv6_header", "encode_echo_v4", "decode_icmpv4", "decode_icmpv6", "parse_icmp_extensions"],
    install: installCmd("pkg/wire", "net.wire"),
  },
  {
    name: "net.icmp",
    path: "pkg/icmp",
    cat: "probing",
    badge: "ffi · temp shim",
    badgeClass: "badge-ffi",
    rfcs: "RFC 1191 · 4884 · 4950 · 5837 · 8201 · Linux/macOS/Windows ICMP",
    desc: "Temporary C11 shim (#1848) for unprivileged SOCK_DGRAM and SOCK_RAW IPv4/IPv6 ICMP sockets, ping_series, traceroute, discover_pmtu, kernel timestamps, linear Socket, and Icmp.Mock.",
    apis: ["Socket", "ping_series", "traceroute", "discover_pmtu", "route_source", "compute_rtt_ns", "Icmp.Live", "Icmp.Mock"],
    install: installCmd("pkg/icmp", "net.icmp", "--allow-ffi"),
  },
  {
    name: "net.dns",
    path: "pkg/dns",
    cat: "probing",
    badge: "http + tls caps",
    badgeClass: "badge-caps",
    rfcs: "RFC 1035 · 1995 · 4034 · 5155 · 5936 · 6698 · 6891 · 7858 (DoT) · 8484 (DoH) · 8945 (TSIG) · 9460",
    desc: "Clean-room DNS library: DNSSEC (DNSKEY/DS/RRSIG/NSEC/NSEC3 + verify_rrsig), HTTPS/SVCB, NAPTR/TLSA/SSHFP, EDNS0, TSIG, AXFR/IXFR, resolv.conf & hosts parsers, ResponseCache, StubResolver, UDP/TCP/DoT/DoH clients, UdpServer/TcpServer, and Dns.Mock.",
    apis: ["UdpClient", "TcpClient", "DotClient", "DohClient", "StubResolver", "ResponseCache", "verify_rrsig", "UdpServer", "Dns.Live", "Dns.Mock"],
    install: installCmd("pkg/dns", "net.dns", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },
  {
    name: "net.bfd",
    path: "pkg/bfd",
    cat: "probing",
    badge: "caps: Clock, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 5880 · 5881 (GTSM/Echo) · 5883 · 7130 (LAG) · 7880 · 7881 (S-BFD) · 8562 (Multipoint)",
    desc: "Clean-room BFD & Seamless BFD: Control & Echo codecs, MD5/SHA-1 KeyChain + replay window, GTSM TTL checks, async/S-BFD/LAG/Multipoint FSMs, SipHash SessionTable, UdpEndpoint, Runner, and Bfd.Mock.",
    apis: ["Session", "SbfdInitiator", "SbfdReflector", "LagBundle", "MultipointHead", "KeyChain", "SessionTable", "UdpEndpoint", "Runner", "Bfd.Live"],
    install: installCmd("pkg/bfd", "net.bfd", "--caps Clock,Net,Random"),
  },
  {
    name: "net.ntp",
    path: "pkg/ntp",
    cat: "probing",
    badge: "tls · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 5905 (NTPv4/SNTP) · RFC 7822 (EF) · RFC 8915 (NTS) · RFC 5297 (AES-SIV)",
    desc: "Pure-Blood NTPv4/SNTP codec, KoD, clock offset/delay math, RFC 7822 Extension Fields, RFC 8915 NTS-KE (TLS 1.3 NtsKeClient/NtsKeServer) + RFC 5297 AES-SIV-CMAC-256 packet protection, UDP Client/Server, and Ntp.Mock.",
    apis: ["Client", "Server", "NtsKeClient", "NtsKeServer", "NtsSession", "aes_siv_aead_seal", "encode_packet", "Ntp.Live", "Ntp.Mock"],
    install: installCmd("pkg/ntp", "net.ntp", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.twamp",
    path: "pkg/twamp",
    cat: "probing",
    badge: "caps: Clock, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 4656 · RFC 5357 (TWAMP) · RFC 5938 · RFC 8762 · RFC 8972 (STAMP + TLVs)",
    desc: "Pure-Blood TWAMP-Control/Test/Light (unauthenticated, authenticated, encrypted AES-128-CBC + PBKDF2) and STAMP (+ TLV extensions) active SLA codecs, live TCP/UDP sender & reflector, and OWD/RTT/jitter/loss statistics.",
    apis: ["ControlClient", "ControlServer", "UdpSender", "UdpReflector", "StampSenderPacket", "StampTlv", "StatsCollector", "SlaStats"],
    install: installCmd("pkg/twamp", "net.twamp", "--caps Clock,Net,Random"),
  },
  {
    name: "net.ptp",
    path: "pkg/ptp",
    cat: "probing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "IEEE 1588-2008 (PTPv2) · IEEE 1588-2019 (PTPv2.1)",
    desc: "Pure-Blood PTPv2/v2.1 wire codec, TLVs, Best Master Clock Algorithm (BMCA) comparator, E2E/P2P delay computation, and sans-I/O clock discipline helpers.",
    apis: ["encode_message", "decode_message", "run_bmca", "select_best_master", "compute_e2e_two_step", "compute_p2p_link_delay", "ClockDiscipline"],
    install: installCmd("pkg/ptp", "net.ptp"),
  },
  {
    name: "net.whois",
    path: "pkg/whois",
    cat: "probing",
    badge: "pkg/http caps",
    badgeClass: "badge-caps",
    rfcs: "RFC 3912 (WHOIS) · RFC 9082/9083/9224 (RDAP) · RFC 2622/4012 (IRR/RPSL)",
    desc: "Pure-Blood WHOIS TCP client with referral chasing, RDAP JSON client + IANA bootstrap resolver over pkg/http, IRR/RPSL object parser & IRRd client/session, and Transport.Mock.",
    apis: ["Client", "RdapClient", "BootstrapTable", "IrrClient", "IrrSession", "RpslObject", "Transport.Live", "Transport.Mock"],
    install: installCmd("pkg/whois", "net.whois", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },

  // 3. Routing, IGP, MPLS & Multicast (12)
  {
    name: "net.bgp",
    path: "pkg/bgp",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 4271 · 4760 · 6793 · 6810/8210 (RTR) · 7432 (EVPN) · 7606 · 7752/9514 (BGP-LS) · 7854/8671/9069 (BMP) · 7911 · 8092 · 8955 · 9252/9830",
    desc: "Pure-Blood BGP-4 (Extended/Large Communities, ADD-PATH, Labeled/VPN/EVPN/FlowSpec/BGP-LS/SR-Policy/SRv6 NLRIs, RFC 7606, Fsm, Rib, RoutePolicy), RPKI-RTR + ROV (VrpTable) + ASPA (AspaTable), and BMP v3 stream framers.",
    apis: ["encode_message", "decode_update_rfc7606", "Fsm", "Rib", "RoutePolicy", "VrpTable", "AspaTable", "BmpStream", "decode_bgpls_nlri", "decode_sr_policy_nlri"],
    install: installCmd("pkg/bgp", "net.bgp"),
  },
  {
    name: "net.bgp.io",
    path: "pkg/bgp/io",
    cat: "routing",
    badge: "caps: Clock, Net",
    badgeClass: "badge-caps",
    rfcs: "RFC 4271 (BGP-4) · RFC 7854 (BMP v3) · RFC 6810/8210 (RPKI-RTR)",
    desc: "Live TCP transport companion for net.bgp: BgpPeer speaker, BmpCollector/BmpSession listener, and RtrClient with borrow_fd() hooks for optional net.sockopt TCP-MD5/GTSM/VRF.",
    apis: ["BgpPeer.connect", "BgpPeer.establish", "BgpPeer.poll_actions", "BgpPeer.borrow_fd", "BmpCollector.bind", "BmpSession.next_message", "RtrClient.connect"],
    install: installCmd("pkg/bgp/io", "net.bgp.io", "--caps Clock,Net"),
  },
  {
    name: "net.mrt",
    path: "pkg/mrt",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 6396 · RFC 8050 (MRT / ADD-PATH / BGP4MP_ET)",
    desc: "Pure-Blood Multi-Threaded Routing Toolkit (MRT) streaming Reader and Writer for TABLE_DUMP, TABLE_DUMP_V2, BGP4MP, BGP4MP_ET, ADD_PATH, and OSPFv2/OSPFv3 integrated with net.bgp.",
    apis: ["Reader", "Writer", "decode_record", "encode_record", "extract_rib_routes", "PeerIndexTable", "RibRoute"],
    install: installCmd("pkg/mrt", "net.mrt"),
  },
  {
    name: "net.ospf",
    path: "pkg/ospf",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 2328 (OSPFv2) · RFC 3101 · 3630 · 5250 · 5340 (OSPFv3) · 5709 · 7474",
    desc: "Pure-Blood OSPFv2 & OSPFv3 packet and LSA codecs (Router, Network, Summary, External, NSSA, Opaque/TE, Link, Intra-Area-Prefix), Fletcher-16, crypto auth, Neighbor FSM, DR/BDR election, LSDB, and Dijkstra SPF solver.",
    apis: ["Neighbor", "elect_dr_bdr", "LsdbV2", "compute_v2_spf", "sign_v2_packet", "verify_v3_packet", "SpfResult"],
    install: installCmd("pkg/ospf", "net.ospf"),
  },
  {
    name: "net.isis",
    path: "pkg/isis",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "ISO/IEC 10589 · RFC 1195 · 5305 · 5308 · 5310 · 8667 (SR-MPLS) · 9352 (SRv6)",
    desc: "Pure-Blood IS-IS PDU & TLV codecs (L1/L2 LAN & P2P IIH, LSP, CSNP, PSNP; Extended IS/IP/IPv6, TE, SR-MPLS/SRv6 sub-TLVs, HMAC-MD5/SHA-256 auth), ISO Fletcher-16, LSDB, DIS election, and P2P/LAN adjacency FSMs.",
    apis: ["encode_pdu", "decode_pdu", "apply_lsp_checksum", "Lsdb", "Adjacency", "LanCircuit", "elect_dis", "sign_pdu"],
    install: installCmd("pkg/isis", "net.isis"),
  },
  {
    name: "net.vrrp",
    path: "pkg/vrrp",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 3768 (VRRPv2) · RFC 5798 · RFC 9568 (VRRPv3)",
    desc: "Pure-Blood VRRPv2 & VRRPv3 IPv4/IPv6 packet codecs, pseudo-header checksum verification, virtual MAC helpers, and sans-I/O Init/Backup/Master Router state machine.",
    apis: ["encode_packet", "decode_packet", "verify_received_packet", "Router", "virtual_mac_v4", "virtual_mac_v6"],
    install: installCmd("pkg/vrrp", "net.vrrp"),
  },
  {
    name: "net.pcep",
    path: "pkg/pcep",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 5440 · 8231 (Stateful) · 8253 (StartTLS) · 8281 (PCE-Init) · 8664 (SR-TE)",
    desc: "Pure-Blood Path Computation Element Protocol (PCEP) wire codecs, objects/TLVs, SR-TE ERO/NAI, incremental TCP Framer, and sans-I/O Session FSM.",
    apis: ["encode_message", "decode_message", "Framer", "Session", "SrEroSubobject", "OpenObject", "LspObject"],
    install: installCmd("pkg/pcep", "net.pcep"),
  },
  {
    name: "net.pcep.io",
    path: "pkg/pcep/io",
    cat: "routing",
    badge: "tls · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 5440 · RFC 8253 (PCEP-over-TLS 1.3 StartTLS)",
    desc: "Live TCP and RFC 8253 PCEP-over-TLS 1.3 (StartTLS) Peer and Listener companion for net.pcep with explicit tls.Tls capability.",
    apis: ["Peer.connect", "Peer.connect_starttls", "Peer.establish", "Peer.poll_actions", "Listener.bind", "Listener.accept_starttls"],
    install: installCmd("pkg/pcep/io", "net.pcep.io", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.ldp",
    path: "pkg/ldp",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 3032 · 4447 · 5036 (LDP) · 5561 · 7552 (IPv6) · 8077",
    desc: "Pure-Blood Label Distribution Protocol (LDP) PDU, message, TLV, and FEC codecs (Hello, Init, KeepAlive, Notification, Address, Label Mapping/Withdraw/Release), incremental Framer, Lib store, and sans-I/O Session FSM.",
    apis: ["encode_pdu", "decode_pdu", "Framer", "Session", "Lib", "FecElement", "LabelMappingMessage"],
    install: installCmd("pkg/ldp", "net.ldp"),
  },
  {
    name: "net.rsvp",
    path: "pkg/rsvp",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 2205 · 2747 (Integrity) · 2961 (Refresh Reduction) · 3209 (RSVP-TE) · 4090 (FRR)",
    desc: "Pure-Blood RSVP & RSVP-TE packet, Bundle, and object codecs (Path, Resv, Hello, ERO, RRO, FastReroute, Detour), HMAC-MD5/SHA-1 Integrity, HelloPeer, and LspStateTable.",
    apis: ["encode_message", "decode_message", "build_te_path", "build_te_resv", "sign_message_hmac_sha1", "HelloPeer", "LspStateTable"],
    install: installCmd("pkg/rsvp", "net.rsvp"),
  },
  {
    name: "net.multicast",
    path: "pkg/multicast",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 2236 (IGMPv2) · 3376 (IGMPv3) · 2710/3810 (MLDv1/v2) · 7761 (PIM-SM)",
    desc: "Pure-Blood IP Multicast control-plane codecs and membership/querier state machines: IGMPv2/v3, MLDv1/v2, PIM-SM, QuerierState, GroupFilterState, PIM DR election, and Assert comparator.",
    apis: ["encode_igmp", "decode_igmp", "encode_mld", "decode_mld", "encode_pim", "decode_pim", "QuerierState", "GroupFilterState", "elect_pim_dr"],
    install: installCmd("pkg/multicast", "net.multicast"),
  },
  {
    name: "net.netlink",
    path: "pkg/netlink",
    cat: "routing",
    badge: "ffi · temp shim",
    badgeClass: "badge-ffi",
    rfcs: "Linux NETLINK_ROUTE · RFC 5549 · Cross-Platform Stub",
    desc: "Temporary C11 shim (zero std.Unsafe) for policy-aware Linux FIB lookups, route/ECMP/MPLS/SRv6/rule/nexthop/link/addr/neighbor dumps & mutations, multicast Monitor, and Netlink.Mock/MockMutable.",
    apis: ["route_for", "RouteQuery", "Monitor.open", "Monitor.next_event", "MemoryStore", "Netlink.Live", "Netlink.Mock", "Netlink.MockMutable"],
    install: installCmd("pkg/netlink", "net.netlink", "--allow-ffi"),
  },

  // 4. Layer 2, Tunnels, Access & CPE (6)
  {
    name: "net.l2",
    path: "pkg/l2",
    cat: "l2-access",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "IEEE 802.3 · 802.1Q/1ad · 802.1AB (LLDP) · 802.1AX (LACP) · 802.1D/1w/1s (STP) · 802.1X · 802.1AE (MACsec) · RFC 826 · 4861",
    desc: "Pure-Blood Layer-2 & link-control codecs: Ethernet II/802.3 + FCS CRC-32, QinQ, ARP, ICMPv6 NDP, LLDP, CDP, LACP, STP/RSTP/MSTP BPDU, EAPOL/802.1X, and MACsec SecTAG.",
    apis: ["encode_ethernet_frame", "decode_ethernet_frame", "encode_lldp", "decode_lldp", "encode_lacpdu", "encode_bpdu", "decode_cdp", "SecTag"],
    install: installCmd("pkg/l2", "net.l2"),
  },
  {
    name: "net.tunnel",
    path: "pkg/tunnel",
    cat: "l2-access",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 2003 · 2473 · 2784/2890 (GRE) · 3032/4385 (MPLS/PW) · 6040 (ECN) · 7348 (VXLAN) · 7637 · 8754 (SRv6) · 8926 (GENEVE)",
    desc: "Pure-Blood overlay and encapsulation codecs: MPLS label stacks & PW Control Word/ACH, GRE/NVGRE, VXLAN/VXLAN-GPE, GENEVE + TLVs, IP-in-IP/6in4/4in6 + RFC 6040 ECN, and SRv6 SRH + HMAC.",
    apis: ["MplsStack", "encode_gre", "decode_gre", "encode_geneve", "VxlanPacket", "Srh", "encap_ipv4_in_ipv6", "rfc6040_encap_ecn"],
    install: installCmd("pkg/tunnel", "net.tunnel"),
  },
  {
    name: "net.pppoe",
    path: "pkg/pppoe",
    cat: "l2-access",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 1332 (IPCP) · 1334 (PAP) · 1661 (LCP) · 1994 (CHAP) · 2516/4638 (PPPoE) · 5072 (IPv6CP)",
    desc: "Pure-Blood PPPoE Discovery & Session and PPP control/auth codecs (LCP, PAP, CHAP-MD5, IPCP, IPv6CP) plus sans-I/O DiscoveryClient, AccessConcentrator, LcpFsm, and NcpFsm.",
    apis: ["encode_discovery", "decode_discovery", "DiscoveryClient", "AccessConcentrator", "LcpFsm", "NcpFsm", "compute_ac_cookie"],
    install: installCmd("pkg/pppoe", "net.pppoe"),
  },
  {
    name: "net.l2tp",
    path: "pkg/l2tp",
    cat: "l2-access",
    badge: "caps: Clock, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 2661 (L2TPv2) · RFC 3931 (L2TPv3)",
    desc: "Pure-Blood L2TPv2 & L2TPv3 headers, AVPs, RFC 2661 §4.3 AVP hiding, challenge auth, sans-I/O TunnelMachine/SessionMachine FSMs, and live UDP Endpoint/TunnelClient/TunnelServer.",
    apis: ["encode_v2_packet", "decode_v2_packet", "encode_v3_udp_packet", "hide_avp_value", "TunnelMachine", "SessionMachine", "TunnelClient", "TunnelServer"],
    install: installCmd("pkg/l2tp", "net.l2tp", "--caps Clock,Net,Random"),
  },
  {
    name: "net.gtp",
    path: "pkg/gtp",
    cat: "l2-access",
    badge: "caps: Clock, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "3GPP TS 29.281 (GTPv1-U) · TS 29.060 (GTPv1-C) · TS 29.274 (GTPv2-C)",
    desc: "Pure-Blood 3GPP GTPv1-U, GTPv1-C, and GTPv2-C headers, extension headers (QFI), Information Elements, TBCD/IMSI/APN/PLMN helpers, and live UDP Endpoint.",
    apis: ["encode_v1_packet", "decode_v1_packet", "build_v1_gpdu_qfi", "encode_v2_header", "Plmn", "Endpoint.bind", "Endpoint.v2_echo", "Endpoint.v2_request"],
    install: installCmd("pkg/gtp", "net.gtp", "--caps Clock,Net,Random"),
  },
  {
    name: "net.tr069",
    path: "pkg/tr069",
    cat: "l2-access",
    badge: "http + xml + proto",
    badgeClass: "badge-caps",
    rfcs: "Broadband Forum TR-069 (CWMP v1.4) · TR-369 (USP v1.3) · RFC 7616/7617",
    desc: "Pure-Blood TR-069 CWMP v1.4 SOAP/XML RPC codecs, Digest/Basic HTTP client & Connection Request over pkg/http + pkg/xml, and TR-369 USP v1.3 Protobuf Record & Msg codecs over pkg/proto.",
    apis: ["encode_cwmp_envelope", "decode_cwmp_envelope", "CwmpHttpClient", "send_connection_request", "encode_usp_record", "decode_usp_record", "encode_usp_msg"],
    install: installCmd("pkg/tr069", "net.tr069", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },

  // 5. AAA, DHCP & Device CLI (6)
  {
    name: "net.radius",
    path: "pkg/radius",
    cat: "aaa-cli",
    badge: "tls · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 2865–2869 · 2548 · 2759 · 3748 · 5080 · 5176 · 5216 · 5997 · 6613 · 6614 (RadSec) · 6929 · 8044",
    desc: "Clean-room RADIUS library, UDP/TCP/RadSec (TLS 1.3) clients, and UDP/TCP/RadSec servers + CoA/DM: PAP/CHAP/MS-CHAPv2/MPPE, EAP/EAP-TLS/PEAP/TTLS framing, Dictionary, DedupCache, proxy, Blast-RADIUS enforcement, PooledClient, and Radius.Mock.",
    apis: ["UdpClient", "TcpClient", "RadSecClient", "UdpServer", "RadSecServer", "Dictionary", "EapTlsFramer", "DedupCache", "Radius.Live", "Radius.Mock"],
    install: installCmd("pkg/radius", "net.radius", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.tacacs",
    path: "pkg/tacacs",
    cat: "aaa-cli",
    badge: "tls · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 8907 (TACACS+) · RFC 2433 · RFC 2759 · RFC 9887 (TLS 1.3)",
    desc: "Clean-room TACACS+ & RFC 9887 TLS 1.3 clients (TcpClient, TlsClient, multiplexed SINGLE_CONNECT MuxClient/TlsMuxClient, PooledClient) and reusable servers (TcpServer, TlsServer), ASCII/PAP/CHAP/MS-CHAPv1/v2, AV-pairs, Accounting, and Tacacs.Mock.",
    apis: ["TcpClient", "TlsClient", "MuxClient", "TlsMuxClient", "TcpServer", "TlsServer", "AvPair", "Tacacs.Live", "Tacacs.Mock"],
    install: installCmd("pkg/tacacs", "net.tacacs", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.ldap",
    path: "pkg/ldap",
    cat: "aaa-cli",
    badge: "tls · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 4511–4516 · 2696 · 2849 (LDIF) · 3062 · 4532 · 5802/7677 (SCRAM) · MS-ADTS",
    desc: "Clean-room LDAPv3 library & linear Client/ClientPool: strict ASN.1 BER, all 21 ops, SASL (PLAIN/EXTERNAL/CRAM-MD5/SCRAM-SHA-1/SHA-256), RFC 4512 Schema, LDIF, VLV/Sync/DirSync/PPolicy controls, referral chasing, LDAPS/StartTLS/ldapi://, AD & POSIX helpers, and Ldap.Mock.",
    apis: ["Client", "ClientPool", "ScramClient", "Schema", "LdifRecord", "Stream", "encode_ad_unicode_pwd", "Ldap.Live", "Ldap.Mock"],
    install: installCmd("pkg/ldap", "net.ldap", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.dhcp",
    path: "pkg/dhcp",
    cat: "aaa-cli",
    badge: "caps: Clock, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 2131 · 3046 · 3118 · 3442 · 3925 · 4388 · 5007 · 5460 · 6926 · 8415 · 8910",
    desc: "DHCPv4 & DHCPv6 codecs, LeaseFsmV4/LeaseFsmV6, Option 82/43/124/125/121/119, RFC 3118 & RFC 8415 §20 auth, Bulk Leasequery TCP v4/v6 clients & framers, UdpServerV4/UdpServerV6, UdpClient, and Dhcp.Mock.",
    apis: ["LeaseFsmV4", "LeaseFsmV6", "BulkLeasequeryV4Client", "BulkLeasequeryV6Client", "UdpServerV4", "UdpServerV6", "UdpClient", "Dhcp.Live", "Dhcp.Mock"],
    install: installCmd("pkg/dhcp", "net.dhcp", "--caps Clock,Net,Random"),
  },
  {
    name: "net.cli",
    path: "pkg/cli",
    cat: "aaa-cli",
    badge: "pty · Clock, allow_ffi",
    badgeClass: "badge-ffi",
    rfcs: "OpenSSH/Telnet PTY · 17 NOS Profiles · TextFSM Integration",
    desc: "Netmiko/Scrapli-style interactive SSH/Telnet PTY driver over Blood's pkg/pty + pkg/regex: 17 NOS profiles (IOS/NX-OS/IOS-XR/ASA/EOS/Junos/RouterOS/SR OS/MD-CLI/VRP/FortiOS/PAN-OS/VyOS/SONiC/FRR/6WIND VSR/Linux), ANSI stripping, paging, config transactions (commit/commit_confirmed/rollback), net.textfsm structured parsing, and Cli.Mock.",
    apis: ["Session.connect_ssh", "Session.connect_telnet", "Session.send_command", "Session.send_command_textfsm", "Session.send_config_set", "Session.commit_confirmed", "parse_textfsm_builtin", "Cli.Mock"],
    install: installCmd("pkg/cli", "net.cli", "--caps Clock --allow-ffi"),
  },
  {
    name: "net.textfsm",
    path: "pkg/textfsm",
    cat: "aaa-cli",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "TextFSM Template Grammar · Starter ISP/NOS Templates",
    desc: "Clean-room TextFSM-compatible CLI structured output template parser and finite-state engine with built-in starter templates for common network device commands.",
    apis: ["Template.parse", "Template.parse_text", "builtin_template", "builtin_template_names", "Table", "Row"],
    install: installCmd("pkg/textfsm", "net.textfsm"),
  },

  // 6. Telemetry & Observability (7)
  {
    name: "net.syslog",
    path: "pkg/syslog",
    cat: "telemetry",
    badge: "tls · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 3164 · RFC 5424 · RFC 5425 (TLS 1.3) · RFC 5426 · RFC 6587 · RELP",
    desc: "RFC 5424 & RFC 3164 Syslog codecs, vendor BSD parsers (Cisco/Junos/FortiGate/PAN-OS), Filter & Batcher, TCP/TLS 1.3/RELP/Unix clients, UDP/TCP/TLS/Unix collectors, and Syslog.Mock.",
    apis: ["encode_rfc5424_strict", "decode_auto", "Filter", "Batcher", "TcpClient", "TlsClient", "RelpClient", "UdpCollector", "TlsCollector", "Syslog.Mock"],
    install: installCmd("pkg/syslog", "net.syslog", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.snmp",
    path: "pkg/snmp",
    cat: "telemetry",
    badge: "caps: Clock, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 1157 · 3412 · 3414 · 3416 · 3430 (TCP) · 3826 · 7860",
    desc: "Clean-room SNMPv1/v2c/v3 (USM: AES-128/192/256 CFB-128, aes192c/aes256c, DES/3DES, MD5/SHA-1/SHA-256/384/512) library: UDP & TCP clients, TrapReceiver, reusable Agent/TcpAgent, MibRegistry + net.mib SMIv2 loader integration, pivot_table(), and Snmp.Mock.",
    apis: ["UdpClient", "V3Client", "TcpClient", "TrapReceiver", "Agent", "MibRegistry.load_smi_text", "format_varbind_with_tree", "pivot_table", "Snmp.Live", "Snmp.Mock"],
    install: installCmd("pkg/snmp", "net.snmp", "--caps Clock,Net,Random"),
  },
  {
    name: "net.mib",
    path: "pkg/mib",
    cat: "telemetry",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 1155/1212 (SMIv1) · RFC 2578/2579/2580 (SMIv2) · RFC 2863 · 3418",
    desc: "Clean-room SMIv1/SMIv2 MIB parser and OID tree resolver with embedded standard MIBs (SNMPv2-SMI, SNMPv2-TC, SNMPv2-MIB, IF-MIB), symbolic OID resolution, enum/BITS formatting, and table index decoding.",
    apis: ["parse_module", "Tree.with_standard_mibs", "Tree.load_source", "Tree.resolve_symbolic", "Tree.format_oid", "Tree.decode_index"],
    install: installCmd("pkg/mib", "net.mib"),
  },
  {
    name: "net.ipfix",
    path: "pkg/ipfix",
    cat: "telemetry",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 7011 (IPFIX v10) · RFC 5103 · RFC 6313 · RFC 3954 (NetFlow v9) · NetFlow v5",
    desc: "Pure-Blood IPFIX v10, NetFlow v9, and NetFlow v5 codecs, structured data (BasicList/SubTemplateList), exporter-scoped SipHash TemplateCache with withdrawal & TTL, SequenceTracker, IANA IE registry, and TcpStream framer.",
    apis: ["decode_packet_from", "encode_ipfix", "encode_netflow_v9", "TemplateCache", "SequenceTracker", "TcpStream", "lookup_ie"],
    install: installCmd("pkg/ipfix", "net.ipfix"),
  },
  {
    name: "net.ipfix.io",
    path: "pkg/ipfix/io",
    cat: "telemetry",
    badge: "tls · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 7011 (UDP/TCP/TLS 1.3) · RFC 3954 · NetFlow v5",
    desc: "Live UDP, TCP, and TLS 1.3 collectors and exporters companion for net.ipfix with explicit tls.Tls capability and borrow_fd() hooks for optional net.sockopt tuning.",
    apis: ["UdpCollector", "UdpExporter", "TcpCollector", "TcpExporter", "TlsCollector", "TlsExporter"],
    install: installCmd("pkg/ipfix/io", "net.ipfix.io", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.sflow",
    path: "pkg/sflow",
    cat: "telemetry",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "sFlow v5 · RFC 2863 · IEEE 802.3ad · 802.1Qbb · VXLAN/GENEVE/GRE/MPLS",
    desc: "Pure-Blood sFlow v5 codec: compact/expanded Flow & Counter samples (MPLS/NAT/URL/TCP/VLAN/LAG/Optical SFP/PFC/Processor/Host/MIB-2/HTTP/App) and tunnel-aware L2/QinQ/MPLS/GRE/VXLAN/GENEVE sampled-header parser.",
    apis: ["decode_datagram", "encode_datagram", "parse_header_summary", "InterfaceCounters", "OpticalSfpCounters", "LagPortStats", "HostCpuCounters"],
    install: installCmd("pkg/sflow", "net.sflow"),
  },
  {
    name: "net.sflow.io",
    path: "pkg/sflow/io",
    cat: "telemetry",
    badge: "caps: Clock, Net",
    badgeClass: "badge-caps",
    rfcs: "sFlow v5 UDP/6343 Collector · Sequence Tracking · Rate Scaling",
    desc: "Live UDP/6343 collector listener, per-agent sequence-loss AgentTracker, and SamplingScaler bps/pps estimator companion for net.sflow.",
    apis: ["UdpCollector.bind_default", "UdpCollector.recv_tracked", "AgentTracker", "SamplingScaler", "send_datagram"],
    install: installCmd("pkg/sflow/io", "net.sflow.io", "--caps Clock,Net"),
  },

  // 7. Management, OpenConfig & Schemas (7)
  {
    name: "net.netconf",
    path: "pkg/netconf",
    cat: "mgmt",
    badge: "tls + ssh + xml · Process",
    badgeClass: "badge-caps",
    rfcs: "RFC 6241 · 6242 · 5277 · 5717 · 6022 · 6243 · 7589 (TLS) · 8071 (Call Home) · 8526 · 8639/8641 (YANG-Push)",
    desc: "NETCONF 1.0/1.1 framing, RPC/NMDA/YANG-Push codecs, server <rpc> dispatcher, pure-Blood net.ssh RFC 6242 client/server transport (NativeSshSession/SshServerSession) alongside ssh -s netconf subprocess transport, RFC 7589 TLS 1.3 client/server & RFC 8071 Call Home listener, and Netconf.Mock.",
    apis: ["Session", "NativeSshSession", "SshServerSession", "TlsSession", "TlsServer", "CallHomeListener", "FrameDecoder", "body_get_data", "Netconf.LiveTls", "Netconf.Mock"],
    install: installCmd("pkg/netconf", "net.netconf", "--caps Clock,Fs,Net,Process,Random"),
  },
  {
    name: "net.restconf",
    path: "pkg/restconf",
    cat: "mgmt",
    badge: "pkg/http + pkg/xml",
    badgeClass: "badge-caps",
    rfcs: "RFC 8040 (RESTCONF & SSE) · RFC 8072 (YANG Patch) · RFC 8525 · RFC 8527 (NMDA)",
    desc: "RESTCONF client over http.Client + pkg/xml: host-meta discovery, percent-encoded list keys, §4.8 query params, HEAD/OPTIONS, ETag/304 & If-Modified-Since, JSON & XML YANG Patch, NMDA /ds/ operations, and streaming EventStream SSE notifications.",
    apis: ["discover_root", "get_data", "get_datastore", "yang_patch", "subscribe_events", "EventStream", "SseStream", "invoke_rpc"],
    install: installCmd("pkg/restconf", "net.restconf", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },
  {
    name: "net.gnmi",
    path: "pkg/gnmi",
    cat: "mgmt",
    badge: "pkg/grpc + pkg/proto",
    badgeClass: "badge-caps",
    rfcs: "OpenConfig gNMI v0.10.0",
    desc: "OpenConfig gNMI Protobuf codecs, path parser/formatter, extensions (MasterArbitration/History/Commit), Capabilities/Get/Set + linear bidi SubscribeStream client, ServerAdapter, and Gnmi.Mock over grpc.Channel.",
    apis: ["parse_path", "Client.capabilities", "Client.get", "Client.set", "Client.subscribe", "SubscribeStream", "ServerAdapter", "Gnmi.Mock"],
    install: installCmd("pkg/gnmi", "net.gnmi", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },
  {
    name: "net.gnoi",
    path: "pkg/gnoi",
    cat: "mgmt",
    badge: "pkg/grpc + pkg/proto",
    badgeClass: "badge-caps",
    rfcs: "OpenConfig gNOI (System · Cert · File · Interface · BGP · OS)",
    desc: "Pure-Blood OpenConfig gNOI Protobuf codecs, unary & streaming Client (Time, Reboot, Ping, Traceroute, File Get/Put, Cert Install/Rotate, BGP Clear, OS Install/Activate/Verify), and multi-service Server adapter with explicit tls.Tls.",
    apis: ["Client.connect", "Client.time", "Client.ping", "Client.traceroute", "Client.file_get", "Client.cert_rotate", "Client.os_install", "Server"],
    install: installCmd("pkg/gnoi", "net.gnoi", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },
  {
    name: "net.gribi",
    path: "pkg/gribi",
    cat: "mgmt",
    badge: "pkg/grpc + pkg/proto",
    badgeClass: "badge-caps",
    rfcs: "OpenConfig gRIBI (Modify · Get · Flush · AFT · Election)",
    desc: "Pure-Blood OpenConfig gRIBI Protobuf codecs, bidi ModifyStream, Get, Flush, AFT IPv4/IPv6/MPLS/MAC/PolicyForwarding/NextHop/NextHopGroup entries, 128-bit election IDs, AftStore, Server, and Gribi.Mock with explicit tls.Tls.",
    apis: ["open_client", "Client.modify_stream", "ModifyStream.send_operations", "Client.get", "Client.flush", "AftStore", "Server", "Gribi.Mock"],
    install: installCmd("pkg/gribi", "net.gribi", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },
  {
    name: "net.gnsi",
    path: "pkg/gnsi",
    cat: "mgmt",
    badge: "pkg/grpc + pkg/proto",
    badgeClass: "badge-caps",
    rfcs: "OpenConfig gNSI (Authz · Pathz · Certz · Credentialz · Acctz)",
    desc: "Pure-Blood OpenConfig gNSI Protobuf codecs, policy/certificate/credential rotation & accounting streams Client, multi-service ServerAdapter, and redacted Secret handling with explicit tls.Tls.",
    apis: ["Client.connect", "Client.authz_rotate", "Client.pathz_rotate", "Client.certz_rotate", "Client.credentialz_rotate_account", "Client.acctz_record_subscribe", "ServerAdapter"],
    install: installCmd("pkg/gnsi", "net.gnsi", "--caps Clock,Fs,Net,Process,Random,Scheduler"),
  },
  {
    name: "net.yang",
    path: "pkg/yang",
    cat: "mgmt",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 6020 (YANG 1.0) · RFC 7950 (YANG 1.1) · RFC 7951",
    desc: "Clean-room YANG 1.0/1.1 lexer, AST, multi-module SchemaContext resolver (imports/includes/groupings/augments/identities/deviations), path lookup, and leaf value validation.",
    apis: ["lex", "parse_module", "SchemaContext", "resolve_typedef", "lookup_path", "validate_path", "validate_leaf_value"],
    install: installCmd("pkg/yang", "net.yang"),
  },

  // 8. Pure-Blood Cryptographic Transports (3)
  {
    name: "net.ssh",
    path: "pkg/ssh",
    cat: "crypto",
    badge: "pure-blood · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 4251–4254 · 4256 · 5647 · 8308 · 8332 · 8709 · 8731 · OpenSSH ChaCha20-Poly1305",
    desc: "Pure-Blood SSH-2: curve25519-sha256 KEX, strict-kex, Ed25519/ECDSA-P256/RSA host-key verification & known_hosts, AEAD transport, publickey/password/keyboard-interactive auth, multiplexed channels (exec, shell+PTY, subsystem incl. 'netconf', direct-tcpip), SFTP v3 SftpClient, and live TCP Client/Server.",
    apis: ["Client.connect", "Client.exec", "Client.open_subsystem", "Client.open_shell", "Client.open_sftp", "SftpClient", "Server.bind", "HostKeyVerifier", "parse_known_hosts"],
    install: installCmd("pkg/ssh", "net.ssh", "--caps Clock,Fs,Net,Random"),
  },
  {
    name: "net.wireguard",
    path: "pkg/wireguard",
    cat: "crypto",
    badge: "pure-blood · Clock, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "Noise_IKpsk2 · RFC 7748 (X25519) · RFC 7693 (BLAKE2s) · RFC 6479 (2048-bit Replay)",
    desc: "Pure-Blood WireGuard: Noise_IKpsk2 handshake Initiation/Response/Cookie/Transport Data, X25519, BLAKE2s-256, ChaCha20-Poly1305, XChaCha20-Poly1305, TAI64N, MAC1/MAC2 DoS cookies, RFC 6479 2048-bit ReplayWindow, key rotation & secret zeroization, and live UDP Endpoint.",
    apis: ["Endpoint.bind", "Endpoint.add_peer", "Endpoint.handshake_with", "Endpoint.send_data", "Endpoint.recv_data", "PeerSession", "ReplayWindow", "CookieGenerator", "StaticPrivateKey.generate"],
    install: installCmd("pkg/wireguard", "net.wireguard", "--caps Clock,Net,Random"),
  },
  {
    name: "net.ike",
    path: "pkg/ike",
    cat: "crypto",
    badge: "pure-blood · Clock, Fs, Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 7296 (IKEv2) · RFC 3526 (MODP-2048) · RFC 3948 (NAT-T) · RFC 7427 · RFC 7634 · RFC 8031",
    desc: "Pure-Blood IKEv2: all core payloads, NAT-T UDP/4500 framing, DH Groups 14 (clean-room CIOS Montgomery MODP-2048) / 19 (P-256) / 20 (P-384) / 31 (Curve25519), SKEYSEED/prf+ key schedule, AEAD SK encryption, PSK/ECDSA/Ed25519/RSA auth, sans-I/O Sa FSM, and live UDP Endpoint.",
    apis: ["Sa.new_initiator", "Sa.new_responder", "Endpoint", "DhKeyPair.generate", "derive_keys", "encrypt_sk_message", "ProposalSelector.default_aead", "decode_udp4500"],
    install: installCmd("pkg/ike", "net.ike", "--caps Clock,Fs,Net,Random"),
  },
];

const EXAMPLES = {
  icmp: {
    title: "Unprivileged IPv4/IPv6 ICMP Echo via net.icmp",
    code: `provide { net.icmp.Sys, net.icmp.Icmp.Live } {
    let target = net.icmp.Peer.v4(std.sys.Ipv4Addr.from_octets([1, 1, 1, 1]))
    let route = net.icmp.Icmp.route_source(target, "")?

    match net.icmp.Icmp.probe(target, net.icmp.ProbeRequest {
        seq: 1,
        ttl: 64,
        timeout_ms: 1500,
        payload: [0x62, 0x6c, 0x6f, 0x6f, 0x64],
    })? {
        .Reply { responder, rtt_ns, .. } =>
            std.sys.Stdio.write_out("reply from \${responder} via \${route.source} in \${rtt_ns / 1_000_000} ms\\n")?,
        .Hop { responder, rtt_ns, .. } =>
            std.sys.Stdio.write_out("hop \${responder} in \${rtt_ns / 1_000_000} ms\\n")?,
        .Error { responder, class, .. } =>
            std.sys.Stdio.write_out("icmp error \${class} from \${responder}\\n")?,
        .Timeout => std.sys.Stdio.write_out("timeout\\n")?,
    }
}`,
  },
  bgp: {
    title: "BGP-4 peering with net.bgp (pure) + net.bgp.io (live TCP)",
    code: `provide { std.sys.Net.Live, std.sys.Poll.Live, std.sys.Clock.Live } {
    let addr = std.sys.SocketAddr.v4(std.sys.Ipv4Addr.from_octets([198, 51, 100, 1]), 179)
    let cfg = net.bgp.SessionConfig {
        local_asn: 64512,
        peer_asn: 64513,
        local_bgp_id: std.sys.Ipv4Addr.from_octets([192, 0, 2, 1]),
        hold_time: 90,
    }
    let peer = net.bgp.io.BgpPeer.connect(addr, cfg, 5000)?
    defer net.bgp.io.BgpPeer.close(move peer)

    // Optional: pass peer.borrow_fd() to net.sockopt.configure_gtsm / set_tcp_md5sig
    let neg = peer.establish(5000)?
    let actions = peer.poll_actions(1000)?
    let _ = (neg, actions)
}`,
  },
  ssh: {
    title: "Pure-Blood SSH-2 exec & NETCONF subsystem via net.ssh",
    code: `provide { std.sys.Net.Live, std.sys.Poll.Live, std.sys.Clock.Live, std.sys.Random.Live } {
    let key = net.ssh.PrivateKey.ed25519_generate()?
    let auth = net.ssh.ClientAuth.publickey("netops", move key)
    let known = net.ssh.parse_known_hosts(known_hosts_text)?
    let verifier = net.ssh.HostKeyVerifier.KnownHosts {
        host: "pe-mel01.isp.example",
        port: 22,
        entries: known,
    }

    let addr = std.sys.SocketAddr.v4(std.sys.Ipv4Addr.from_octets([198, 51, 100, 10]), 22)
    let client = net.ssh.Client.connect(addr, move auth, verifier)?
    defer net.ssh.Client.close(move client)

    let out = client.exec("show bgp summary")?
    let netconf_ch = client.open_subsystem("netconf")?
    let _ = (out.exit_status, netconf_ch)
}`,
  },
  wireguard: {
    title: "Pure-Blood WireGuard Noise_IKpsk2 tunnel via net.wireguard",
    code: `provide { std.sys.Net.Live, std.sys.Poll.Live, std.sys.Clock.Live, std.sys.Random.Live } {
    let local_key = net.wireguard.StaticPrivateKey.generate()?
    let bind_addr = std.sys.SocketAddr.v4(std.sys.Ipv4Addr.from_octets([0, 0, 0, 0]), 51820)
    let ep = net.wireguard.Endpoint.bind(bind_addr, local_key)?
    defer net.wireguard.Endpoint.close(move ep)

    let peer_addr = std.sys.SocketAddr.v4(std.sys.Ipv4Addr.from_octets([198, 51, 100, 20]), 51820)
    let _slot = ep.add_peer(peer_public_key, .None, .Some(peer_addr))?

    ep.handshake_with(peer_public_key, 5000)?
    ep.send_data(peer_public_key, inner_ip_packet.view_of(), 2000)?
    let reply = ep.recv_data(2000)?
    let _ = reply
}`,
  },
  cli: {
    title: "Interactive SSH CLI session (17 NOS profiles) via net.cli",
    code: `provide { pty.PtySys, std.os.Libc, std.sys.Clock.Live } {
    let sess = net.cli.Session.connect_ssh(net.cli.SshOptions {
        host: "pe-mel01.isp.example",
        username: "netops",
        identity_file: .Some("/home/ops/.ssh/id_ed25519"),
        enable_secret: .Some("en4ble"),
        platform: .CiscoIos,
    })?
    defer { let _ = net.cli.Session.close(move sess) }

    let res = sess.send_command_checked("show ip interface brief")?
    let table = net.cli.parse_whitespace_table(res.output)
    let _cfg = sess.send_config_set(["interface Loopback99", "description telemetry"])?
    let _ = table
}`,
  },
  dhcp: {
    title: "Relayed DHCPv4 DORA (Option 82) & DHCPv6 IA_PD (/56) via net.dhcp",
    code: `provide { std.sys.Net.Live, std.sys.Poll.Live, std.sys.Clock.Live, std.sys.Random.Live, net.dhcp.Dhcp.Live } {
    let bng_v4 = std.sys.SocketAddr.v4(std.sys.Ipv4Addr.from_octets([198, 51, 100, 1]), 67)
    let disc = net.dhcp.build_v4_discover(
        0x1020_3040,
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x42],
        std.sys.Ipv4Addr.from_octets([100, 64, 10, 1]),
        [.CircuitId(std.bytes.of_str("olt01 eth 1/1/1:400")), .VrfName("VRF-RES")],
    )
    let lease4 = net.dhcp.Dhcp.dora_v4(bng_v4, disc, 2000)?

    let sol = net.dhcp.build_v6_solicit(net.dhcp.SolicitConfig {
        transaction_id: 0x0012_3456,
        client_id: net.dhcp.Duid.ethernet([0x02, 0x00, 0x00, 0x00, 0x00, 0x42]),
        ia_na_id: .Some(1),
        ia_pd_id: .Some(2),
        prefix_len_hint: 56,
    })
    let relayed = net.dhcp.wrap_v6_relay_forw(
        0,
        std.sys.Ipv6Addr.parse("2001:db8:1::1")?,
        std.sys.Ipv6Addr.parse("fe80::1")?,
        sol,
        [.InterfaceId(std.bytes.of_str("xe-0/0/1.400"))],
    )?
    let bng_v6 = std.sys.SocketAddr.v6(std.sys.Ipv6Addr.parse("2001:db8:1::1")?, 547)
    let lease6 = net.dhcp.Dhcp.sarr_v6(bng_v6, relayed, 2000)?
    let _ = (lease4, lease6)
}`,
  },
  netlink: {
    title: "Policy-aware Linux FIB route lookup via net.netlink",
    code: `provide { net.netlink.Sys, net.netlink.Netlink.Live } {
    let route = net.netlink.Netlink.route_lookup(net.netlink.RouteQuery {
        dst: .V4(std.sys.Ipv4Addr.from_octets([1, 1, 1, 1])),
        dscp: 46,
        ip_proto: net.netlink.IPPROTO_ICMP,
    })?
    let links = net.netlink.Netlink.list_links()?
    let neighs = net.netlink.Netlink.list_neighbors(.Unspec)?
    let _ = (route, links, neighs)
}`,
  },
  gnmi: {
    title: "OpenConfig gNMI Capabilities, Get, and Bidi Subscribe via net.gnmi",
    code: `provide { std.sys.Host, http.DnsLookup, std.tasks.PoolTasks, tls.Disabled } {
    let cfg = grpc.ChannelConfig.cleartext("127.0.0.1", 6030)?.with_private_ips()
    let ch = grpc.Channel.open(move cfg)?
    let client = net.gnmi.Client.new(
        move ch,
        .Some(net.gnmi.Credentials { username: "netops", password: "secret" }),
    )
    defer net.gnmi.Client.close(move client)

    let path = net.gnmi.parse_path("openconfig:/interfaces/interface[name=Ethernet1/1]/state/counters")?
    let resp = client.get(
        net.gnmi.GetRequest { paths: [path.clone()], data_type: .State, encoding: .Proto },
        grpc.CallOptions.default(),
    )?

    let sub = client.subscribe(
        .Subscribe(net.gnmi.SubscriptionList {
            mode: .Stream,
            subscriptions: [net.gnmi.Subscription { path, mode: .Sample, sample_interval_ns: 10_000_000_000 }],
        }),
        grpc.CallOptions.default(),
    )?
    while sub.recv(mut client)? is .Some(msg) {
        // Handle Update notifications and SyncResponse(true)
    }
    net.gnmi.SubscribeStream.close(move sub, mut client)
    let _ = resp
}`,
  },
  "gnoi-gribi": {
    title: "OpenConfig gNOI System Ops & gRIBI AFT Modify Stream",
    code: `provide { std.sys.Host, http.DnsLookup, std.tasks.PoolTasks, tls.awslc.Live } {
    // gNOI System Time & streaming Ping
    let gnoi = net.gnoi.Client.connect(net.gnoi.ClientConfig {
        target: "https://pe-mel01.isp.example:9339",
    })?
    defer net.gnoi.Client.close(move gnoi)
    let now = gnoi.time(grpc.CallOptions.default())?
    let ping = gnoi.ping(net.gnoi.PingRequest { destination: "1.1.1.1", count: 3 }, grpc.CallOptions.default())?
    while ping.recv(mut gnoi)? is .Some(_reply) {}
    net.gnoi.PingStream.close(move ping, mut gnoi)

    // gRIBI bidirectional Modify stream (SINGLE_PRIMARY + IPv4 AFT entry)
    let gribi = net.gribi.open_client(net.gribi.LiveConfig {
        host: "pe-mel01.isp.example",
        port: 9340,
        use_tls: true,
    })?
    defer net.gribi.Client.close(move gribi)

    let stream = gribi.modify_stream(grpc.CallOptions.default())?
    stream.send_params(mut gribi, net.gribi.SessionParameters {
        redundancy: .SinglePrimary,
        persistence: .Preserve,
        ack_type: .RibAndFibAck,
    })?
    stream.send_election_id(mut gribi, net.gribi.Uint128 { high: 0, low: 1 })?
    stream.send_operations(mut gribi, [net.gribi.AftOperation {
        id: 1,
        network_instance: "DEFAULT",
        op: .Add,
        entry: .Some(.Ipv4(net.gribi.Ipv4Entry { prefix: "203.0.113.0/24", next_hop_group: .Some(10) })),
        election_id: .Some(net.gribi.Uint128 { high: 0, low: 1 }),
    }])?
    let _ack = stream.recv_response(mut gribi)?
    net.gribi.ModifyStream.close(move stream, mut gribi)
    let _ = now
}`,
  },
};

let activeCat = "all";
let searchQuery = "";

function escapeHtml(s) {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderPackages() {
  const grid = document.getElementById("pkg-grid");
  const q = searchQuery.trim().toLowerCase();
  const visible = PACKAGES.filter((p) => {
    if (activeCat !== "all" && p.cat !== activeCat) return false;
    if (!q) return true;
    const hay = `${p.name} ${p.path} ${p.rfcs} ${p.desc} ${p.apis.join(" ")}`.toLowerCase();
    return hay.includes(q);
  });

  if (visible.length === 0) {
    grid.innerHTML = `<div class="empty-state">No packages matching "${escapeHtml(searchQuery)}".</div>`;
    return;
  }

  grid.innerHTML = visible
    .map((p, idx) => {
      const codeId = `pkg-cmd-${idx}`;
      const apis = p.apis.map((a) => `<span class="api-tag">${escapeHtml(a)}</span>`).join("");
      return `
        <article class="pkg-card">
          <div>
            <div class="pkg-head">
              <div class="pkg-name"><a href="${REPO}/${p.path}">${escapeHtml(p.name)}</a></div>
              <span class="badge ${p.badgeClass}">${escapeHtml(p.badge)}</span>
            </div>
            <div class="pkg-rfcs">${escapeHtml(p.rfcs)}</div>
            <p class="pkg-desc">${escapeHtml(p.desc)}</p>
            <div class="pkg-apis">${apis}</div>
          </div>
          <div class="pkg-install">
            <code id="${codeId}">${escapeHtml(p.install)}</code>
            <button class="copy-btn" type="button" data-copy-target="${codeId}">Copy</button>
          </div>
        </article>`;
    })
    .join("");
}

function renderExample(key) {
  const ex = EXAMPLES[key] || EXAMPLES.icmp;
  document.getElementById("example-title").textContent = ex.title;
  document.getElementById("example-code").textContent = ex.code;
}

document.addEventListener("click", (ev) => {
  const copyBtn = ev.target.closest("button.copy-btn");
  if (copyBtn) {
    const id = copyBtn.getAttribute("data-copy-target");
    const el = document.getElementById(id);
    if (!el) return;
    navigator.clipboard.writeText(el.textContent).then(() => {
      const prev = copyBtn.textContent;
      copyBtn.textContent = "Copied";
      copyBtn.classList.add("copied");
      setTimeout(() => {
        copyBtn.textContent = prev;
        copyBtn.classList.remove("copied");
      }, 1400);
    });
    return;
  }

  const filterBtn = ev.target.closest("button.filter-btn");
  if (filterBtn) {
    activeCat = filterBtn.getAttribute("data-cat");
    document.querySelectorAll("button.filter-btn").forEach((b) => b.classList.toggle("active", b === filterBtn));
    renderPackages();
    return;
  }

  const tabBtn = ev.target.closest("button.tab-btn");
  if (tabBtn) {
    const key = tabBtn.getAttribute("data-example");
    document.querySelectorAll("button.tab-btn").forEach((b) => b.classList.toggle("active", b === tabBtn));
    renderExample(key);
  }
});

document.getElementById("pkg-search").addEventListener("input", (ev) => {
  searchQuery = ev.target.value;
  renderPackages();
});

renderPackages();
renderExample("icmp");
