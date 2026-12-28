# blood-net

Networking and ISP/operator protocol libraries for the [Blood](https://github.com/anomalyco/blood) programming language.

Documentation & package catalog: [net.bloodpkgs.org](https://net.bloodpkgs.org) (GitHub Pages: `z23.github.io/blood-net`)

## Available packages

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.wire` | `pkg/wire` | pure (`caps: []`) | RFC 1071 checksums, IPv4/IPv6 + extension-header parsers, ICMPv4/ICMPv6 packet and quoted-error codecs |
| `net.icmp` | `pkg/icmp` | `ffi` (`caps: []`) | Unprivileged IPv4/IPv6 ICMP datagram sockets (Linux `IP_RECVERR`/`MSG_ERRQUEUE`, macOS Darwin sockets, Windows IP Helper), linear `Socket`, and mockable `net.icmp.Icmp` service |
| `net.radius` | `pkg/radius` | pure (`Net`, `Random`) | Clean-room RADIUS protocol library & client (RFC 2865/2866/2868/2869/2548/2759/3079/3748/5080/5176/5216/5997/6613/6929): PAP/CHAP/MS-CHAPv2/MPPE, multi-TLV VSAs, tagged & salt-encrypted attrs, RFC 6929 extended/long-extended attrs, sans-I/O EAP & EAP-TLS framer, dictionary parser + IANA registry, TCP stream framer, RFC 5080 dedup cache, proxy re-encryption, pooled `UdpClient`, Blast-RADIUS enforcement, mockable `Radius` service *(uses unaudited pre-alpha `std.crypto` MD5/SHA-1)* |
| `net.tacacs` | `pkg/tacacs` | pure (`Net`, `Random`) | Clean-room RFC 8907 TACACS+ client, server helpers, wire codec & sans-I/O `TcpStream` framer: persistent `SINGLE_CONNECT` `TcpClient`, ASCII/PAP/CHAP/MS-CHAPv1/MS-CHAPv2/`Enable`/`ChangePass` Authentication, Authorization + RFC 8907 §8 AV-pair (`=`/`*`) merging, Accounting, MD5 body obfuscation with secret zeroization, cumulative timeouts, mockable `Tacacs` service *(uses unaudited pre-alpha `std.crypto` MD5/SHA-1)* |
| `net.ldap` | `pkg/ldap` | pure (`Clock`, `Fs`, `Net`, `Random`) | Clean-room RFC 4511/4512/4514/4515/4516/2696/3062/4532 LDAPv3 protocol library & linear `Client`: strict definite-length ASN.1 BER, all 21 protocol ops, controls, RFC 4515 filter & RFC 4514 DN parsers/escapers, RFC 4516 URL/failover parser, sans-I/O `Stream` framer, pipelined multiplexing, RFC 2696 paged search, RFC 3062 password modify, RFC 4532 Who Am I, Active Directory & POSIX helpers (`unicodePwd`, FILETIME, GeneralizedTime, UAC, bind sub-codes), LDAPS & StartTLS over `pkg/tls`, mockable `Ldap` service *(uses unaudited pre-alpha `pkg/tls` TLS 1.3)* |
| `net.netconf` | `pkg/netconf` | pure (`Process`) | RFC 6241/6242/5277/6243/8526 NETCONF 1.0 (EOM) & 1.1 (chunked) bounded framing, `pkg/xml`-backed `<hello>`/`<rpc-reply>`/`<rpc-error>` (with `error-app-tag`) & RFC 5277 `<notification>` codecs, full operations (`copy-config`, `delete-config`, `kill-session`, confirmed/persist `commit`, `cancel-commit`, `with-defaults`, NMDA `get-data`/`edit-data`, `create-subscription` + interleaved notifications), zero-FFI `ssh -s netconf` subprocess transport, mockable `Netconf` service |
| `net.cli` | `pkg/cli` | `pty` (`Clock`, `allow_ffi`) | Interactive SSH/PTY network device CLI driver (Netmiko/Scrapli-style) over `pkg/pty` + `pkg/regex`: 9 vendor profiles (IOS/IOS-XE, NX-OS, IOS-XR, EOS, Junos, RouterOS, SR OS, VyOS, Linux), password & `enable` prompts, ANSI stripping, auto-paging, config mode, interactive multi-step prompts, table/KV parsers, mockable `Cli` service |
| `net.dhcp` | `pkg/dhcp` | pure (`Net`, `Random`) | Comprehensive DHCPv4 (RFC 2131/2132/3046/3118/3396/3397/3442/3925/4388/6607/6926: Option 82 Circuit/Remote/Link/Subscriber/VRF, Option 43 & 124/125 vendor TLVs, Option 90 Delayed Auth HMAC-MD5, Option 121 routes, Option 119 search, Leasequery & Bulk TCP framer, sans-I/O `LeaseFsmV4` T1/T2 Renew/Rebind/Release/Decline, DORA) & DHCPv6 (RFC 8415/3633/4649/5007/5460/6939: DUIDs, `IA_NA`, `IA_PD`, `Relay-Forw`/`Relay-Repl`, Renew/Rebind/Release/Confirm/Decline/InfoReq/Leasequery & Bulk TCP framer, SARR/RapidCommit), hardened pooled `UdpClient`, mockable `Dhcp` service *(uses unaudited pre-alpha `std.crypto.md5`)* |
| `net.dns` | `pkg/dns` | pure (`Net`, `Random`) | Clean-room DNS library (RFC 1035/1995/2782/3403/4034/4255/5155/5452/5936/6698/6891/7871/7873/8659/8914/8945/9460): DNSSEC (`DNSKEY`/`DS`/`RRSIG`/`NSEC`/`NSEC3` + key-tag), `HTTPS`/`SVCB`, `NAPTR`, `TLSA`, `SSHFP`, EDNS0 sub-options (ECS/Cookie/Keepalive/Padding/EDE), RFC 8945 TSIG HMAC signing/verification, AXFR/IXFR, sans-I/O `TcpStream`, `/etc/resolv.conf` parser, hardened pooled `UdpClient`/`TcpClient` (source/question/stray-flood checks + TCP fallback), mockable `Dns` service |
| `net.snmp` | `pkg/snmp` | pure (`Net`, `Random`) | Clean-room SNMPv1/v2c/v3 (USM) protocol library & pooled UDP clients (RFC 1157/3412/3414/3416/3826/7860): strict ASN.1 BER, SNMPv3 `noAuthNoPriv`/`authNoPriv`/`authPriv` (FIPS 197 AES-128/192/256 CFB-128, HMAC-MD5/SHA-1/SHA-256/SHA-384/SHA-512, engine discovery & ±150s timeliness window), `GET`/`GETNEXT`/`GETBULK`/`SET`/TrapV1/TrapV2/Inform, MIB registry & `pivot_table()`, mockable `Snmp` service *(uses unaudited pre-alpha `std.crypto` hashes)* |
| `net.bgp` | `pkg/bgp` | pure (`caps: []`) | Clean-room BGP-4 (RFC 4271/4360/4364/4724/4760/5065/6793/7313/7432/7606/7911/8092/8277/8955/9072/9494: Extended/Large Communities, ADD-PATH, Labeled/VPN/EVPN/FlowSpec NLRIs, RFC 7606 treat-as-withdraw, `AS4_PATH` merge, sans-I/O FSM & best-path), RPKI-to-Router (RFC 6810/6811/8210 + ROV), and BMP v3 (RFC 7854/8671/9069 typed stats/PeerDown/Termination) + bounded TCP stream framers |
| `net.netlink` | `pkg/netlink` | `ffi` (`caps: []`) | Linux `NETLINK_ROUTE` bindings: policy-aware `RTM_GETROUTE` lookups (DSCP, OIF, IP proto, L4 port, fwmark) and `RTM_GETROUTE`/`RTM_GETLINK` (`IFLA_STATS64`, VRF master)/`RTM_GETADDR`/`RTM_GETNEIGH` dumps, cross-platform stub + mockable `Netlink` service |
| `net.syslog` | `pkg/syslog` | pure (`Net`) | RFC 5424 (strict header & SD-NAME validation, UTF-8 BOM, §7 `timeQuality`/`origin`/`meta` SD builders, escaping) & RFC 3164 BSD encoder/decoder, `Facility`/`Severity` name & parser helpers, pure `Filter` & `Batcher`, bounded RFC 6587 octet-counted & newline TCP `Stream`, reusable `TcpClient`/`UdpClient`, `recv_tcp_message`, mockable `Syslog` service |
| `net.ipfix` | `pkg/ipfix` | pure (`caps: []`) | Clean-room RFC 7011 IPFIX (v10), RFC 3954 NetFlow v9 (encoder + decoder + Options Templates), and NetFlow v5 codecs: exporter-scoped SipHash `TemplateCache` with RFC 7011 §8.1 template withdrawal & TTL expiry, 60+ IANA IEs (`Ipv4`/`Ipv6`/`Mac`/`Text`/`Uint`/`Bytes`), enterprise PEN & variable-length fields, and bounded sans-I/O IPFIX-over-TCP `TcpStream` framer |
| `net.sflow` | `pkg/sflow` | pure (`caps: []`) | Clean-room sFlow v5 datagram codec: Flow/Counter samples (compact & expanded), Sampled Ethernet/IPv4/IPv6, Extended Switch/Router/Gateway/User/URL/MPLS/NAT/MPLS-Tunnel/MPLS-VC/NAT-Port/TCP-Info, RFC 2863 Interface / Ethernet / VLAN / LAG / Processor / Host CPU/Memory/Net counters, OOM-safe bounds, and QinQ/MPLS/IPv6-ext/GRE/VXLAN/ICMP header parser |
| `net.bfd` | `pkg/bfd` | pure (`Net`) | Clean-room RFC 5880/5881/5883/7880/7881 BFD & Seamless BFD (S-BFD): Control & Echo codecs, Simple/MD5/SHA-1 cryptographic signing & constant-time verification + RFC 5880 §6.7 modular sequence replay window, RFC 5881 GTSM TTL checks, asynchronous & S-BFD Initiator/Reflector FSMs, SipHash `SessionTable` demuxer, reusable `UdpEndpoint`, mockable `Bfd` service |
| `net.restconf` | `pkg/restconf` | pure (`http` caps) | RFC 8040 RESTCONF, RFC 8072 YANG Patch (JSON & XML), & RFC 8527 NMDA client over `pkg/http` (`http.Client`) + `pkg/xml`: host-meta discovery, percent-encoded list keys, full §4.8 query params, `HEAD`/`OPTIONS`, ETag/304, Basic/Bearer auth, JSON & XML `ietf-restconf:errors`, NMDA `/ds/` operations, and bounded sans-I/O + streaming `EventStream` SSE notifications *(uses unaudited pre-alpha `pkg/http` TLS 1.3)* |
| `net.gnmi` | `pkg/gnmi` | pure (`grpc` caps) | OpenConfig gNMI v0.10.0 Protobuf codecs (`pkg/proto`), path parser/formatter, `Capabilities`/`Get`/`Set` + linear bidirectional streaming `Subscribe`/`Poll` client over `pkg/grpc`, mockable `Gnmi` service *(uses unaudited pre-alpha `pkg/grpc` TLS 1.3)* |

## Examples

- `examples/ping` (`blood_net.ping`): unprivileged ICMP ping and TTL hop-sweep CLI built on `net.icmp`

## Using from another Blood project

```sh
# Pure packet / protocol codecs (zero FFI, zero host capabilities)
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/wire --name net.wire
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/bgp --name net.bgp
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/ipfix --name net.ipfix
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/sflow --name net.sflow

# Thin C11 FFI packages (zero std.Unsafe; allow_ffi only)
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/icmp --name net.icmp --allow-ffi
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/netlink --name net.netlink --allow-ffi

# Interactive SSH/PTY CLI driver (uses Blood's pkg/pty + pkg/regex)
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/cli --name net.cli --caps Clock --allow-ffi

# AAA, Management, DHCP, Probing & Telemetry
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/radius --name net.radius --caps Net,Random
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/tacacs --name net.tacacs --caps Net,Random
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/ldap --name net.ldap --caps Clock,Fs,Net,Random
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/netconf --name net.netconf --caps Process
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/dhcp --name net.dhcp --caps Net,Random
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/dns --name net.dns --caps Net,Random
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/snmp --name net.snmp --caps Net,Random
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/syslog --name net.syslog --caps Net
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/bfd --name net.bfd --caps Net

# Modern Management over Blood's pkg/http and pkg/grpc
# (blood pkg add prints the transitive `grants:` lines to add to package.blood / workspace.blood)
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/restconf --name net.restconf --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:z23/blood-net@v0.7.0 --path pkg/gnmi --name net.gnmi --caps Clock,Fs,Net,Process,Random,Scheduler
```

## Development

```sh
blood test
blood check
blood lint
blood run blood_net.ping.main -- 127.0.0.1
blood run blood_net.ping.main -- --trace 1.1.1.1 8
```
