# net.netlink

Linux `NETLINK_ROUTE` bindings, multicast event `Monitor`, and mockable `net.netlink.Netlink` service (`Netlink.Live`, `Netlink.Mock`, `Netlink.MockMutable`) for Blood.

## Features

- **Policy-aware FIB lookups (`RTM_GETROUTE`):** destination, source (`RTA_SRC`), DSCP, OIF/IIF, IP protocol, source/destination L4 ports, fwmark, and `RTM_F_FIB_MATCH`.
- **Full ISP/router table dumps (with `NLM_F_DUMP_INTR` retry and cached `if_nameindex` lookup):**
  - Routes (`RTM_GETROUTE`): ECMP `RTA_MULTIPATH` (`Vec<Nexthop>`), Linux 5.3+ `RTA_NH_ID`, RFC 5549 `RTA_VIA`, MPLS (`LWTUNNEL_ENCAP_MPLS`) & SRv6 (`LWTUNNEL_ENCAP_SEG6`) encapsulation, `rtm_flags`.
  - Policy routing rules (`RTM_GETRULE`) & Linux 5.3+ nexthop objects (`RTM_GETNEXTHOP`).
  - Interfaces (`RTM_GETLINK`): `IFLA_LINKINFO` (`kind`, VLAN ID, VRF table), `IFLA_CARRIER`, `IFLA_TXQLEN`, `IFLA_MASTER`, and 64-bit `IFLA_STATS64`.
  - Interface IP addresses (`RTM_GETADDR`) and ARP/NDP neighbors (`RTM_GETNEIGH`).
- **Kernel mutations (`NEW`/`DEL`/`SET`):** `add_route`/`delete_route` (including ECMP & RFC 5549 `via`), `add_addr`/`delete_addr`, `set_link_up`/`set_link_mtu`, `add_neighbor`/`delete_neighbor`, `add_rule`/`delete_rule`.
- **Multicast event monitor (`Monitor`):** non-blocking linear socket handle subscribed to `RTMGRP_*` link, address, route, neighbor, and rule notifications.
- **Cross-platform mocks:** `Netlink.Mock` (read-only snapshot with full RPDB rule matching) and `Netlink.MockMutable` (`MemoryStore` for offline mutation tests on Linux, macOS, and Windows).

## Trust boundary

`net.netlink` compiles a narrow C11 shim (`netlink_linux.c` on Linux; `netlink_stub.c` returning `Error.Unsupported` on macOS/Windows) exporting only `blood_nl_*` behind `priv` methods on `net.netlink.Sys`. There is zero `std.Unsafe` in Blood code.
