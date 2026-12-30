# `net.sockopt` (Temporary OS Socket-Option Shim)

> **Temporary shim — marked for removal.** Every operation in this package exists solely because Blood `0.0.24`'s `std.sys.Net` / `std.sys.Unix` does not yet expose that OS primitive without `.Ffi`. Pure-Blood protocol packages (`net.bfd`, `net.dhcp`, `net.syslog`, `net.bgp.io`) stay free of mandatory `allow_ffi`; callers that want OS-level GTSM, DSCP, `SO_BINDTODEVICE`, `TCP_MD5SIG`, `SO_REUSEPORT`, or `/dev/log` opt into `net.sockopt`.

## Upstream Removal Map

| Function(s) | Upstream Blood Reference |
|---|---|
| `set_ttl`, `set_min_ttl`, `set_recv_ttl`, `set_dscp`, `configure_gtsm` | `docs/UPSTREAM_BLOOD_GAPS.md#GAP-NET-01` |
| `set_bind_device` | `docs/UPSTREAM_BLOOD_GAPS.md#GAP-NET-02`, `anomalyco/blood#1589` |
| `set_reuse_addr`, `set_reuse_port` | `docs/UPSTREAM_BLOOD_GAPS.md#GAP-NET-03` |
| `set_tcp_md5sig` | `docs/UPSTREAM_BLOOD_GAPS.md#GAP-NET-04` |
| `UnixDgramSocket`, `unix_dgram_send` | `docs/UPSTREAM_BLOOD_GAPS.md#GAP-NET-05` |
| `set_timestampns`, `recv_from_meta` | `docs/UPSTREAM_BLOOD_GAPS.md#GAP-NET-01`, `#GAP-NET-08` |
| `peer_addr` | `docs/UPSTREAM_BLOOD_GAPS.md#GAP-NET-09`, `anomalyco/blood#3836` |
| `local_addr` | `anomalyco/blood#9062` |
| `set_recv_timeout_ms`, `set_send_timeout_ms` | `anomalyco/blood#9795` |
| `join_multicast_v6`, `leave_multicast_v6`, `set_multicast_*` | `anomalyco/blood#12183` |
