# `net.netlink`

Linux `NETLINK_ROUTE` bindings and a mockable `Netlink` service for Blood (`namespace net.netlink`).

## Capabilities

- **Policy-aware FIB lookup (`RTM_GETROUTE`)**: matches destination IPv4/IPv6, DSCP (`rtm_tos`), egress interface (`RTA_OIF`), IP protocol (`RTA_IP_PROTO`), L4 destination port (`RTA_DPORT`), and packet fwmark (`RTA_MARK`), returning egress `oif_index` / `oif_name`, `pref_src`, `gateway`, `table`, `priority`, `mtu`, `protocol`, `scope`, and route `kind`.
- **Full kernel table dumps**: `list_routes`, `list_links` (including `IFLA_STATS64` counters, `oper_state`, `mac`, and `master_index` for VRF/bridge membership), `list_addrs`, and `list_neighbors` (ARP/NDP `NUD_*` states and `NTF_ROUTER`).
- **Cross-platform builds**: ships `netlink_stub.c` on macOS/Windows returning `Error.Unsupported` for live calls while keeping `Netlink.Mock(Snapshot { ... })` usable for deterministic tests on every OS.
- **Zero `std.Unsafe`**: narrow C11 shim (`blood_nl_*`) behind `priv` ops on `net.netlink.Sys`.

## Usage

```blood
provide { net.netlink.Sys, net.netlink.Netlink.Live } {
    let route = net.netlink.Netlink.route_lookup(net.netlink.RouteQuery {
        dst: .V4(std.sys.Ipv4Addr.from_octets([1, 1, 1, 1])),
        ip_proto: net.netlink.IPPROTO_ICMP,
    })?
}
```
