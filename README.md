# blood-net

Networking and ISP/operator protocol libraries for the [Blood](https://github.com/anomalyco/blood) programming language.

## Available packages

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.wire` | `pkg/wire` | pure (`caps: []`) | RFC 1071 checksums, IPv4/IPv6 + extension-header parsers, ICMPv4/ICMPv6 packet and quoted-error codecs |
| `net.icmp` | `pkg/icmp` | `ffi` (`caps: []`) | Unprivileged IPv4/IPv6 ICMP datagram sockets (Linux `IP_RECVERR`/`MSG_ERRQUEUE`, macOS Darwin sockets, Windows IP Helper), linear `Socket`, and mockable `net.icmp.Icmp` service |
| `net.radius` | `pkg/radius` | pure (`Net`, `Random`) | RFC 2865/2866/2869/5176 RADIUS client and wire codec: PAP, Accounting, CoA/Disconnect, VSAs, Blast-RADIUS `Message-Authenticator`, mockable `Radius` service *(uses unaudited pre-alpha `std.crypto.md5`)* |
| `net.tacacs` | `pkg/tacacs` | pure (`Net`, `Random`) | RFC 8907 TACACS+ client and wire codec: multi-round ASCII & PAP Authentication, Authorization, Accounting, MD5 body obfuscation, mockable `Tacacs` service *(uses unaudited pre-alpha `std.crypto.md5`)* |
| `net.netconf` | `pkg/netconf` | pure (`Process`) | RFC 6241/6242 NETCONF 1.0 (EOM) & 1.1 (chunked) framing, `pkg/xml`-backed `<hello>`/`<rpc-reply>`/`<rpc-error>` codecs, zero-FFI `ssh -s netconf` subprocess transport, mockable `Netconf` service |
| `net.dns` | `pkg/dns` | pure (`Net`, `Random`) | RFC 1035/6891 DNS wire codec (safe compression loop guard, EDNS0), UDP client with automatic TCP fallback on `TC`, IPv4/IPv6 PTR helpers, mockable `Dns` service |
| `net.snmp` | `pkg/snmp` | pure (`Net`, `Random`) | RFC 1157/3416 SNMPv1/v2c strict ASN.1 BER codec (`Counter64`, `IpAddress`, `TimeTicks`, OID compare/prefix), `GET`/`GETNEXT`/`GETBULK` + `walk()`, mockable `Snmp` service |
| `net.bgp` | `pkg/bgp` | pure (`caps: []`) | RFC 4271/4760/6793/8092 BGP-4 (`OPEN`, `UPDATE`, `NOTIFICATION`, `KEEPALIVE`, `ROUTE_REFRESH`, 4-byte ASN, IPv4/IPv6 `MP_REACH`/`MP_UNREACH`, Standard & Large Communities) + RFC 7854 BMP v3 codec & TCP stream framers |
| `net.netlink` | `pkg/netlink` | `ffi` (`caps: []`) | Linux `NETLINK_ROUTE` bindings: policy-aware `RTM_GETROUTE` lookups (DSCP, OIF, IP proto, L4 port, fwmark) and `RTM_GETROUTE`/`RTM_GETLINK` (`IFLA_STATS64`, VRF master)/`RTM_GETADDR`/`RTM_GETNEIGH` dumps, cross-platform stub + mockable `Netlink` service |

## Roadmap

- **Wave 4 (Telemetry & Modern Mgmt):** `net.syslog` (RFC 5424), `net.ipfix` / `net.sflow`, `net.bfd`, `net.restconf`, `net.gnmi`

## Examples

- `examples/ping` (`blood_net.ping`): unprivileged ICMP ping and TTL hop-sweep CLI built on `net.icmp`

## Using from another Blood project

```sh
# Pure packet / protocol codecs (zero FFI, zero host capabilities)
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/wire --name net.wire
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/bgp --name net.bgp

# Live ICMP sockets + mockable service (automatically resolves sibling net.wire)
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/icmp --name net.icmp --allow-ffi

# Linux NETLINK_ROUTE (policy route lookups, links/stats64, addrs, ARP/NDP neighbors)
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/netlink --name net.netlink --allow-ffi

# AAA & Management protocols
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/radius --name net.radius --caps Net,Random
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/tacacs --name net.tacacs --caps Net,Random
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/netconf --name net.netconf --caps Process

# DNS & SNMP
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/dns --name net.dns --caps Net,Random
blood pkg add github:z23/blood-net@v0.3.0 --path pkg/snmp --name net.snmp --caps Net,Random
```

## Development

```sh
blood test
blood check
blood lint
blood run blood_net.ping.main -- 127.0.0.1
blood run blood_net.ping.main -- --trace 1.1.1.1 8
```
