---
title: BGP
weight: 2
sidebar:
  open: true
---

`ggrtd` runs BGP when `ggrt.conf` has a `service bgp` block. It speaks BGP-4 for IPv4, IPv6, EVPN and BGP-LS.

- [Design](design.md): how BGP works inside.
- [Configuration](configuration.md): server settings, peers and originated routes.
- [Policy](policy.md): choose which routes to accept and advertise.
- [Peer Sessions](sessions.md): session states, collisions and errors.
- [Next Hop](next-hop.md): the next hop we send.
- [ADD-PATH](add-path.md): several paths for one prefix.
- [Graceful Restart](graceful-restart.md): keep routes while a router restarts, and LLGR.
- [RPKI](rpki.md): check who may originate a prefix.
- [BMP](bmp.md): stream sessions and routes to a collector.
- [BGP-LS](bgp-ls.md): carry an IGP's topology.
- [Tunnel Encapsulation](tunnel-encapsulation.md): tunnels on routes.
- [gRPC API](grpc.md): every BGP call.
- [Supported RFCs](rfcs.md): the standards we implement.
