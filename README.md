# blood-net

Networking and ISP/operator protocol libraries for the [Blood](https://github.com/anomalyco/blood) programming language.

## Available packages

| Package | Path | Authority | Description |
|---|---|---|---|
| `net.wire` | `pkg/wire` | pure (`caps: []`) | RFC 1071 checksums, IPv4/IPv6 + extension-header parsers, ICMPv4/ICMPv6 packet and quoted-error codecs |
| `net.icmp` | `pkg/icmp` | `ffi` (`caps: []`) | Unprivileged IPv4/IPv6 ICMP datagram sockets (Linux `IP_RECVERR`/`MSG_ERRQUEUE`, macOS Darwin sockets, Windows IP Helper), linear `Socket`, and mockable `net.icmp.Icmp` service |

## Roadmap

Planned packages in this workspace (pure Blood over `std.sys.Net` where possible, thin FFI only where OS/native bindings are required):

- **AAA & management:** `net.radius` (RFC 2865/2866/5176 CoA), `net.tacacs` (RFC 8907), `net.netconf` (RFC 6241/6242 over `pkg/xml` + SSH transport), `net.snmp` (ASN.1 BER / SNMPv2c/v3), `net.restconf`, `net.gnmi`
- **Routing, telemetry & probing:** `net.dns` (wire codec + prober), `net.bgp` / `net.bmp`, `net.netlink` (`NETLINK_ROUTE` Linux FFI), `net.syslog` (RFC 5424), `net.ipfix` / `net.sflow`, `net.bfd`

## Examples

- `examples/ping` (`blood_net.ping`): unprivileged ICMP ping and TTL hop-sweep CLI built on `net.icmp` (demonstrating consumer usage with `allow_ffi: true` and no `ffi:` block in the consumer manifest)

## Using from another Blood project

```sh
# Pure packet codecs (zero FFI, zero host capabilities)
blood pkg add github:z23/blood-net@v0.1.0 --path pkg/wire --name net.wire

# Live ICMP sockets + mockable service (automatically resolves sibling net.wire)
blood pkg add github:z23/blood-net@v0.1.0 --path pkg/icmp --name net.icmp --allow-ffi
```

## Development

```sh
blood test
blood check
blood lint
blood run blood_net.ping.main -- 127.0.0.1
blood run blood_net.ping.main -- --trace 1.1.1.1 8
```
