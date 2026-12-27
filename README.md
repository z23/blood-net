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

## Roadmap

- **Wave 3 (Routing & Probing):** `net.dns`, `net.snmp`, `net.bgp` / `net.bmp`, `net.netlink` (`NETLINK_ROUTE` Linux FFI)
- **Wave 4 (Telemetry & Modern Mgmt):** `net.syslog` (RFC 5424), `net.ipfix` / `net.sflow`, `net.bfd`, `net.restconf`, `net.gnmi`

## Examples

- `examples/ping` (`blood_net.ping`): unprivileged ICMP ping and TTL hop-sweep CLI built on `net.icmp`

## Using from another Blood project

```sh
# Pure packet codecs (zero FFI, zero host capabilities)
blood pkg add github:z23/blood-net@v0.2.0 --path pkg/wire --name net.wire

# Live ICMP sockets + mockable service (automatically resolves sibling net.wire)
blood pkg add github:z23/blood-net@v0.2.0 --path pkg/icmp --name net.icmp --allow-ffi

# RADIUS (Access, Accounting, CoA/DM)
blood pkg add github:z23/blood-net@v0.2.0 --path pkg/radius --name net.radius --caps Net,Random

# TACACS+ (Authen, Author, Acct)
blood pkg add github:z23/blood-net@v0.2.0 --path pkg/tacacs --name net.tacacs --caps Net,Random

# NETCONF 1.0/1.1 + zero-FFI `ssh -s netconf` transport
blood pkg add github:z23/blood-net@v0.2.0 --path pkg/netconf --name net.netconf --caps Process
```

## Development

```sh
blood test
blood check
blood lint
blood run blood_net.ping.main -- 127.0.0.1
blood run blood_net.ping.main -- --trace 1.1.1.1 8
```
