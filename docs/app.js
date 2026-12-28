const VERSION = "v0.7.0";
const REPO = "https://github.com/z23/blood-net/tree/main";

const PACKAGES = [
  {
    name: "net.wire",
    path: "pkg/wire",
    cat: "probing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 791 · RFC 792 · RFC 1071 · RFC 4443 · RFC 8200",
    desc: "RFC 1071 ones'-complement checksums, IPv4/IPv6 + extension-header parsers, and ICMPv4/ICMPv6 packet and quoted-error codecs.",
    apis: ["internet_checksum", "parse_ipv4_header", "parse_ipv6_header", "encode_echo_v4", "decode_icmpv4", "decode_icmpv6"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/wire --name net.wire`,
  },
  {
    name: "net.icmp",
    path: "pkg/icmp",
    cat: "probing",
    badge: "ffi · allow_ffi",
    badgeClass: "badge-ffi",
    rfcs: "Linux IP_RECVERR/MSG_ERRQUEUE · Darwin DGRAM · Windows IP Helper",
    desc: "Unprivileged IPv4/IPv6 ICMP datagram sockets for ping and TTL hop sweeps, linear Socket handle, kernel timestamps, and mockable Icmp service.",
    apis: ["Socket", "Icmp.Live", "Icmp.Mock", "route_source", "compute_rtt_ns"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/icmp --name net.icmp --allow-ffi`,
  },
  {
    name: "net.dns",
    path: "pkg/dns",
    cat: "probing",
    badge: "caps: Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 1035 · 1995 · 4034 · 5155 · 5452 · 5936 · 6698 · 6891 · 7871 · 7873 · 8914 · 8945 (TSIG) · 9460 (SVCB/HTTPS)",
    desc: "Clean-room DNS library & pooled UDP/TCP clients: DNSSEC (DNSKEY/DS/RRSIG/NSEC/NSEC3), HTTPS/SVCB, NAPTR, TLSA, SSHFP, EDNS0 sub-options (ECS/Cookie/EDE), TSIG signing/verification, AXFR/IXFR, sans-I/O TcpStream, resolv.conf parser, and hardened UDP/TCP fallback.",
    apis: ["UdpClient", "TcpClient", "TcpStream", "sign_tsig_message", "verify_tsig_message", "encode_edns_options", "parse_resolv_conf", "Dns.Live", "Dns.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/dns --name net.dns --caps Net,Random`,
  },
  {
    name: "net.bfd",
    path: "pkg/bfd",
    cat: "probing",
    badge: "caps: Net",
    badgeClass: "badge-caps",
    rfcs: "RFC 5880 · RFC 5881 (GTSM/Echo) · RFC 5883 · RFC 7880 · RFC 7881 (S-BFD)",
    desc: "Clean-room BFD & Seamless BFD (S-BFD): Control & Echo codecs, MD5/SHA-1 signing & replay-window verification, GTSM TTL checks, async & S-BFD Initiator/Reflector FSMs, SipHash SessionTable demuxer, and reusable UdpEndpoint.",
    apis: ["Session", "SbfdInitiator", "SbfdReflector", "SessionTable", "sign_control", "verify_control_with_replay", "encode_echo", "UdpEndpoint", "Bfd.Live"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/bfd --name net.bfd --caps Net`,
  },
  {
    name: "net.cli",
    path: "pkg/cli",
    cat: "aaa-cli",
    badge: "pty · Clock, allow_ffi",
    badgeClass: "badge-ffi",
    rfcs: "OpenSSH PTY · 9 NOS Profiles",
    desc: "Netmiko/Scrapli-style interactive SSH CLI driver over pkg/pty + pkg/regex: IOS/NX-OS/IOS-XR/EOS/Junos/RouterOS/SR OS/VyOS/Linux, password/enable, ANSI strip, paging, config mode.",
    apis: ["Session.connect_ssh", "send_command", "send_config_set", "send_interactive", "Cli.Mock", "parse_whitespace_table"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/cli --name net.cli --caps Clock --allow-ffi`,
  },
  {
    name: "net.dhcp",
    path: "pkg/dhcp",
    cat: "aaa-cli",
    badge: "caps: Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 2131 · 3046 · 3118 · 3442 · 3925 · 4388 · 5007 · 5460 · 6926 · 8415",
    desc: "DHCPv4 (Option 82 Circuit/Remote/Link/VRF, Option 43 & 124/125 vendor TLVs, RFC 3118 Delayed Auth HMAC-MD5, Option 121 routes, Option 119 search, Leasequery & Bulk TCP stream, sans-I/O T1/T2 LeaseFsmV4, DORA) and DHCPv6 (DUIDs, IA_NA, IA_PD, Relay-Forw/Repl, Renew/Rebind/Release/Confirm/Decline/InfoReq/Leasequery & Bulk TCP stream, SARR) with hardened pooled UdpClient.",
    apis: ["encode_v4", "decode_v4", "encode_v6", "decode_v6", "LeaseFsmV4", "sign_v4_delayed_auth", "BulkLeasequeryV4Stream", "UdpClient", "Dhcp.Live", "Dhcp.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/dhcp --name net.dhcp --caps Net,Random`,
  },
  {
    name: "net.radius",
    path: "pkg/radius",
    cat: "aaa-cli",
    badge: "caps: Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 2865 · 2866 · 2868 · 2869 · 2548 · 2759 · 3079 · 3748 · 5080 · 5176 · 5216 · 5997 · 6613 · 6929",
    desc: "Clean-room RADIUS protocol library and UDP client: PAP/CHAP/MS-CHAPv2/MPPE, multi-TLV VSAs, tagged & salt-encrypted attrs, RFC 6929 extended/long-extended attrs, sans-I/O EAP & EAP-TLS framer, dictionary parser + IANA registry, TCP framer, RFC 5080 dedup cache, proxy re-encryption, Blast-RADIUS enforcement, and pooled UdpClient.",
    apis: ["encode_request", "decode_request_with", "Dictionary", "EapTlsFramer", "TcpStream", "DedupCache", "proxy_forward_request", "UdpClient", "Radius.Live", "Radius.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/radius --name net.radius --caps Net,Random`,
  },
  {
    name: "net.tacacs",
    path: "pkg/tacacs",
    cat: "aaa-cli",
    badge: "caps: Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 8907 (TACACS+) · RFC 2433 · RFC 2759 · RFC 9887",
    desc: "Clean-room TACACS+ library & persistent SINGLE_CONNECT TcpClient: ASCII/PAP/CHAP/MS-CHAPv1/MS-CHAPv2/Enable/ChangePass Authentication, Authorization + AV-pair merging, Accounting, sans-I/O TcpStream framer, server helpers, and secret zeroization.",
    apis: ["TcpClient", "TcpStream", "AvPair", "build_chap_data", "build_mschap2_data", "decode_client_message", "encode_server_reply", "Tacacs.Live", "Tacacs.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/tacacs --name net.tacacs --caps Net,Random`,
  },
  {
    name: "net.ldap",
    path: "pkg/ldap",
    cat: "aaa-cli",
    badge: "caps: Clock, Fs, Net, Random · pkg/tls",
    badgeClass: "badge-caps",
    rfcs: "RFC 4511 · 4512 · 4514 · 4515 · 4516 · 2696 · 3062 · 4532 · MS-ADTS",
    desc: "Clean-room LDAPv3 protocol library & linear Client: strict definite-length ASN.1 BER, all 21 protocol ops, RFC 4515 filter & RFC 4514 DN parsers/escapers, RFC 4516 URL/failover parser, sans-I/O Stream framer, pipelined multiplexing, RFC 2696 paged search, RFC 3062 password modify, RFC 4532 Who Am I, Active Directory & POSIX helpers, LDAPS & StartTLS over pkg/tls, and mockable Ldap service.",
    apis: ["Client", "Stream", "encode_message", "decode_message", "parse_filter", "escape_filter_value", "parse_dn", "parse_url_list", "encode_ad_unicode_pwd", "parse_ad_bind_subcode", "Ldap.Live", "Ldap.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/ldap --name net.ldap --caps Clock,Fs,Net,Random`,
  },
  {
    name: "net.bgp",
    path: "pkg/bgp",
    cat: "routing",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 4271 · 4360 · 4364 · 4724 · 4760 · 6793 · 6810 · 6811 · 7313 · 7432 · 7606 · 7854 · 7911 · 8092 · 8210 · 8277 · 8671 · 8955 · 9072",
    desc: "Clean-room BGP-4 (Extended/Large Communities, ADD-PATH, Labeled/VPN/EVPN/FlowSpec NLRIs, RFC 7606 treat-as-withdraw, AS4_PATH merge, sans-I/O FSM & best-path), RPKI-RTR + ROV, and BMP v3 typed stats/PeerDown + bounded TCP framers.",
    apis: ["encode_message", "decode_update_rfc7606", "decode_evpn_nlri", "decode_flowspec_nlri", "Fsm", "compare_best_path", "encode_rtr", "VrpTable", "decode_bmp_stat", "BmpStream"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/bgp --name net.bgp`,
  },
  {
    name: "net.netlink",
    path: "pkg/netlink",
    cat: "routing",
    badge: "ffi · allow_ffi",
    badgeClass: "badge-ffi",
    rfcs: "Linux NETLINK_ROUTE · Cross-Platform Stub",
    desc: "Policy-aware Linux FIB RTM_GETROUTE lookups (DSCP, OIF, IP proto, L4 port, fwmark) plus route, link (IFLA_STATS64, VRF master), address, and ARP/NDP neighbor dumps.",
    apis: ["route_for", "RouteQuery", "Netlink.Live", "Netlink.Mock", "MacAddr"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/netlink --name net.netlink --allow-ffi`,
  },
  {
    name: "net.syslog",
    path: "pkg/syslog",
    cat: "telemetry",
    badge: "caps: Net",
    badgeClass: "badge-caps",
    rfcs: "RFC 5424 · RFC 3164 · RFC 6587",
    desc: "RFC 5424 (strict validation, UTF-8 BOM, §7 timeQuality/origin/meta SD builders) & RFC 3164 BSD encoder/decoder, Facility/Severity parsers, pure Filter & Batcher, bounded RFC 6587 TCP Stream, persistent TcpClient & pooled UdpClient, and mockable Syslog service.",
    apis: ["encode_rfc5424_strict", "encode_rfc3164", "decode_auto", "Filter", "Batcher", "Stream", "TcpClient", "UdpClient", "Syslog.Live", "Syslog.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/syslog --name net.syslog --caps Net`,
  },
  {
    name: "net.ipfix",
    path: "pkg/ipfix",
    cat: "telemetry",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "RFC 7011 (IPFIX v10) · RFC 3954 (NetFlow v9) · NetFlow v5",
    desc: "Clean-room IPFIX v10, NetFlow v9 (encoder + decoder + Options Templates), and NetFlow v5 codecs: exporter-scoped SipHash TemplateCache with withdrawal & TTL expiry, 60+ IANA IEs (IPv4/IPv6/MAC/Text), PEN/varlen fields, and sans-I/O TcpStream framer.",
    apis: ["decode_packet_from", "encode_ipfix", "encode_netflow_v9", "TemplateCache", "TcpStream", "ie_name", "encode_netflow_v5"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/ipfix --name net.ipfix`,
  },
  {
    name: "net.sflow",
    path: "pkg/sflow",
    cat: "telemetry",
    badge: "pure · caps: []",
    badgeClass: "badge-pure",
    rfcs: "sFlow v5 · RFC 2863 · RFC 3635 · IEEE 802.3ad · VXLAN/GRE/MPLS",
    desc: "Clean-room sFlow v5 codec: compact/expanded Flow & Counter samples, Extended MPLS/NAT/URL/User/TCP-Info/Gateway/Router/Switch, Interface/Ethernet/VLAN/LAG/Processor/Host counters, and QinQ/MPLS/IPv6-ext/GRE/VXLAN header parser.",
    apis: ["decode_datagram", "encode_datagram", "parse_header_summary", "InterfaceCounters", "EthernetCounters", "LagPortStats", "HostCpuCounters"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/sflow --name net.sflow`,
  },
  {
    name: "net.snmp",
    path: "pkg/snmp",
    cat: "telemetry",
    badge: "caps: Net, Random",
    badgeClass: "badge-caps",
    rfcs: "RFC 1157 · 3412 · 3414 · 3416 · 3826 · 7860",
    desc: "Clean-room SNMPv1/v2c/v3 (USM) protocol library and pooled UDP clients: strict ASN.1 BER, SNMPv3 auth/priv (AES-128/192/256 CFB-128, HMAC-MD5/SHA-1/SHA-256/384/512, engine discovery & time-window replay checks), GET/GETNEXT/GETBULK/SET/Trap/Inform, MIB registry & table pivoting, and mockable Snmp service.",
    apis: ["Oid.parse", "encode_message", "encode_v3_message", "decode_v3_message", "UdpClient", "V3Client", "MibRegistry", "pivot_table", "Snmp.Live", "Snmp.Mock", "walk"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/snmp --name net.snmp --caps Net,Random`,
  },
  {
    name: "net.netconf",
    path: "pkg/netconf",
    cat: "mgmt",
    badge: "caps: Process · xml",
    badgeClass: "badge-caps",
    rfcs: "RFC 6241 · 6242 · 5277 (Notifications) · 6243 (with-defaults) · 8526 (NMDA)",
    desc: "NETCONF 1.0/1.1 bounded framing, pkg/xml hello/rpc-reply/rpc-error/notification codecs, copy/delete/kill/confirmed-commit/cancel-commit, with-defaults, NMDA get-data/edit-data, RFC 5277 create-subscription + interleaved notifications, ssh -s netconf transport, and mock layer.",
    apis: ["Session.connect_ssh", "get_data", "edit_data", "commit_with", "create_subscription", "read_notification", "parse_notification", "Netconf.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/netconf --name net.netconf --caps Process`,
  },
  {
    name: "net.restconf",
    path: "pkg/restconf",
    cat: "mgmt",
    badge: "pkg/http caps",
    badgeClass: "badge-caps",
    rfcs: "RFC 8040 (RESTCONF & SSE) · RFC 8072 (YANG Patch JSON/XML) · RFC 8527 (NMDA)",
    desc: "RESTCONF client over http.Client + pkg/xml: host-meta discovery, percent-encoded list keys, full §4.8 query params, HEAD/OPTIONS, ETag/304, Basic/Bearer auth, JSON & XML YANG Patch and error parsing, NMDA /ds/ datastore ops, and streaming SSE EventStream.",
    apis: ["discover_root", "get_data", "head_data", "options_data", "create_data_with", "get_datastore", "yang_patch", "subscribe_events", "SseStream", "invoke_rpc"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/restconf --name net.restconf --caps Clock,Fs,Net,Process,Random,Scheduler`,
  },
  {
    name: "net.gnmi",
    path: "pkg/gnmi",
    cat: "mgmt",
    badge: "pkg/grpc + pkg/proto",
    badgeClass: "badge-caps",
    rfcs: "OpenConfig gNMI v0.10.0",
    desc: "OpenConfig gNMI Protobuf wire codecs, path parser/formatter (origin & escaped keys), Capabilities/Get/Set + linear bidi Subscribe/Poll client over grpc.Channel, and mock service.",
    apis: ["parse_path", "Client.capabilities", "Client.get", "Client.set", "Client.subscribe", "Gnmi.Mock"],
    install: `blood pkg add github:z23/blood-net@${VERSION} --path pkg/gnmi --name net.gnmi --caps Clock,Fs,Net,Process,Random,Scheduler`,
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
  cli: {
    title: "Interactive SSH CLI session with net.cli",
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
}`,
  },
  dhcp: {
    title: "Relayed DHCPv4 DORA (Option 82) & DHCPv6 IA_PD (/56) via net.dhcp",
    code: `provide { std.sys.Net.Live, std.sys.Poll.Live, net.dhcp.Dhcp.Live } {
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
}`,
  },
  gnmi: {
    title: "OpenConfig gNMI Capabilities, Get, and Bidi Subscribe via net.gnmi",
    code: `let cfg = grpc.ChannelConfig.cleartext("127.0.0.1", 6030)?.with_private_ips()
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
net.gnmi.SubscribeStream.close(move sub, mut client)`,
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
