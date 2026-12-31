---
title: Tunnel Encapsulation
weight: 11
sidebar:
  group: Features
---

A route can say how to reach its destination through a tunnel: "send
packets for 10.1.0.0/16 to 10.0.0.10 in an IP-in-IP tunnel". BGP carries
this in the Tunnel Encapsulation attribute (path attribute 23, RFC 9012)
and in the Encapsulation extended community. ggrt checks, shows and passes
on IP-in-IP, VXLAN, NVGRE, GRE, MPLS-in-GRE, L2TPv3 and MPLS-in-UDP
tunnels, and policy can match, add and remove them.

## What ggrt Supports

- The Tunnel Encapsulation attribute on IPv4 unicast, IPv6 unicast and EVPN
  routes, with these tunnel types:

  | Type | Name |
  |---|---|
  | 1 | `l2tpv3` |
  | 2 | `gre` |
  | 7 | `ip-in-ip` |
  | 8 | `vxlan` |
  | 9 | `nvgre` |
  | 11 | `mpls-in-gre` |
  | 13 | `mpls-in-udp` |

- The Encapsulation extended community (`encapsulation:<type>` in config,
  `encap:<name>(<type>)` or `encap:<type>` in ggsh): a tunnel of that type
  to the route's next hop, with no other parameters.
- The Router's MAC extended community (`router-mac:<mac>` in config,
  `mac:<mac>` in ggsh, RFC 9135 Section 8.1): the MAC address of the
  advertising router, used with VXLAN and NVGRE tunnels. A VXLAN or NVGRE
  tunnel can carry a MAC address too; where the two differ, the
  community's is the one that counts (RFC 9012 Section 4.2). We show both
  as received.
- The Color extended community (`color:<N>`) is shown and passed on, and
  policy can match and set it like any extended community.

Other tunnel types (Geneve, SR Policy, ...) are passed on unchanged, byte
for byte. ggrt shows them by type number, but doesn't check or decode them,
and policy can't name them.

Not supported:

- Labeled unicast and VPN routes. ggrt doesn't carry these families.
- The old Encapsulation SAFI (7, RFC 5512). RFC 9012 deprecates it.
- Forwarding into tunnels. ggrt doesn't create tunnel interfaces or
  install tunnel routes in the kernel, and the attribute doesn't affect
  route selection (RFC 9012 Section 7.1 needs forwarding).
- Checking that a tunnel endpoint belongs to the AS that originated the
  route (RFC 9012 Section 3.1.1, optional).

## Tunnel Parameters

Each tunnel in the attribute has a type and a few parameters (sub-TLVs).
ggrt reads these:

| Parameter | Tunnel types | Meaning |
|---|---|---|
| Endpoint | all | The address to send the tunnel to, IPv4 or IPv6. `next-hop` means the route's next hop. Every tunnel has exactly one. |
| Encapsulation | VXLAN, NVGRE | The virtual network ID (VNI or VSID) and inner destination MAC address, each optional. |
| | L2TPv3 | The session ID and an optional cookie of up to 8 bytes. |
| | GRE, MPLS-in-GRE | The GRE key. |
| Protocol | all | The payload types allowed in the tunnel. IP-in-IP carries only IPv4 and IPv6, MPLS-in-GRE and MPLS-in-UDP only MPLS. |
| Color | all | One or more colors. ggrt shows them and policy matches them. |
| DS | all | The DS (DSCP) byte for the outer IP header. |
| UDP port | VXLAN, MPLS-in-UDP | A UDP destination port other than the standard one. |
| Label handling | VXLAN, NVGRE | Where the MPLS label or VNI of an EVPN route goes: on top of the payload's label stack, or in the virtual network ID. See [VXLAN on EVPN Routes](#vxlan-on-evpn-routes). |
| Label stack | all | MPLS labels to push before the route's own. |
| Prefix-SID | all | A segment routing label index and the originator's SRGB (RFC 8669). |

Other parameters are kept and passed on.

## Receiving and Passing On

ggrt passes the attribute on as it received it, byte for byte, including
tunnel types and parameters it doesn't read. The exceptions come from
RFC 9012 Section 13:

- A tunnel of a type in the table above whose endpoint is missing, given
  twice, has the wrong length, or is an address that can't be a
  destination (for example 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4, the documentation ranges such as
  192.0.2.0/24, ::1, ff00::/8) is dropped from the attribute.
- If no tunnels are left, the attribute's lengths don't add up, or it
  isn't marked transitive, the route is treated as withdrawn (RFC 7606).
  The session stays up.
- A parameter that is malformed (a UDP port of 0, a GRE key of 3 bytes) or
  means nothing for its tunnel type (a UDP port on a GRE tunnel, a
  Protocol of MPLS on IP-in-IP) is ignored but passed on.
- If a parameter other than Protocol and Color appears more than once,
  only the first counts. The tunnel is kept and every copy is passed on
  (RFC 9012 Section 13).

`ggsh show bgp routes` and the gRPC API show parameters as received, including
ones that don't count.

## Filtering

The attribute tells routers where to send traffic, so it must not leak out
of the network it was meant for (RFC 9012 Section 11). By default we remove
all tunnel information on every session, iBGP and eBGP:

- the Tunnel Encapsulation attribute, whatever tunnels it carries,
- the Encapsulation extended community, and
- the Router's MAC extended community.

We remove it from received routes, before anything else looks at them, and
from sent routes.

This is more than RFC 9012 Section 11 requires. It asks for filtering by
default only on eBGP sessions, and only for the attribute and the
Encapsulation community. We chose to also filter:

- on iBGP, so that each setting has one default for every session, and
- Router's MAC, because it describes the tunnel like the other two.

To keep tunnel information, turn on both settings per peer:

```
peer partner {
  addr 192.0.2.2
  remote-as 65002
  tunnel-encap-accept true   # keep them on routes from this peer
  tunnel-encap-send true     # keep them on routes to this peer
}
```

Turn them on for the iBGP sessions that carry tunnels, and for eBGP peers
only inside the same administration, for example the ASes of one operator.
`ggsh show bgp peers <peer>` shows the settings. Route server clients
(`rs-client`) follow the same rule.

A route reflector or an eBGP spine in a VXLAN fabric needs both settings on
for each peer. Without them, the leaves lose the Encapsulation and Router's
MAC communities, which say that a route uses VXLAN and which MAC address to
send to. For example, a route reflector with two leaves:

```
service bgp {
  asn 65000
  router-id 10.0.0.1

  peer leaf1 {
    addr 10.0.0.11
    remote-as 65000
    rr-client true
    tunnel-encap-accept true
    tunnel-encap-send true
    family l2vpn evpn {}
  }

  peer leaf2 {
    addr 10.0.0.12
    remote-as 65000
    rr-client true
    tunnel-encap-accept true
    tunnel-encap-send true
    family l2vpn evpn {}
  }
}
```

Before this, ggrt treated attribute 23 as an unknown attribute and passed
it to every peer. Sessions that relied on that need both settings. The
same goes for the Router's MAC community, which we used to pass to every
peer.

## Adding Tunnels With Policy

Each `tunnel` block defines a tunnel. Policies and originated routes attach it
by its name:

```
tunnel edge {
  type ip-in-ip
  endpoint 10.0.0.10
  color 10
  ds 46
}

tunnel overlay {
  type vxlan
  endpoint 10.0.0.20
  vn-id 100
  udp-port 4790
}

tunnel plain {
  type ip-in-ip
}

policy to-edge {
  statement tunnel-edge-prefixes {
    match prefix-set edge-prefixes
    set tunnel-encap edge,overlay
    accept
  }
  default accept
}

originate 10.10.0.0/16 nexthop 192.0.2.1 tunnel-encap plain
```

Routes that match `edge-prefixes` offer two tunnels, `edge` and `overlay`.
To offer several, separate their names with commas, without spaces.

`set tunnel-encap` replaces the route's tunnels. A tunnel with only a `type`,
like `plain`, is sent as the Encapsulation extended community, as RFC 9012
Section 4.1 requires. `set tunnel-encap` leaves the Router's MAC
community alone: set it with `set ext-community add
router-mac:02:00:00:00:00:01`. See [Policy](policy.md) for the match and
set clauses.

A tunnel without an `endpoint` ends at the route's next hop as we send it: with
`next-hop-self`, that is this router. We don't rewrite an `endpoint`.

### VXLAN on EVPN Routes

Most VTEPs need no Tunnel Encapsulation attribute: the Encapsulation community
says that a route uses VXLAN, the next hop is the VTEP, and the route carries
the VNI. The attribute adds what these can't say, for example that the VTEPs
behind a route reflector use UDP port 8472 instead of 4789:

```
tunnel port-8472 {
  type vxlan
  udp-port 8472
}

tunnel plain-vxlan {
  type vxlan
}

policy to-leaf {
  statement macs {
    match evpn-route-type mac-ip
    set tunnel-encap port-8472,plain-vxlan
    accept
  }
  statement prefixes {
    match evpn-route-type ip-prefix
    set tunnel-encap port-8472,plain-vxlan
    accept
  }
  default accept
}

peer leaf1 {
  addr 10.0.0.11
  remote-as 65000
  rr-client true
  tunnel-encap-accept true
  tunnel-encap-send true
  family l2vpn evpn {
    export policy to-leaf
  }
}
```

Each peer needs `tunnel-encap-send true`. Without it, we remove the tunnels and
the Encapsulation community after the policy has run (see
[Filtering](#filtering)).

`plain-vxlan` is sent as the Encapsulation community, for VTEPs that don't read
the attribute. `set tunnel-encap` removes the one the route had, and
without it such a VTEP assumes MPLS, unless its own config says otherwise. The
community means the standard port, so leave `plain-vxlan` out if every VTEP reads
the attribute.

This policy sets the port only on type 2 (`mac-ip`) and type 5 (`ip-prefix`)
routes. Type 1 (`ethernet-ad`) and type 3 (`inclusive-multicast`) routes keep
only the Encapsulation community, which means port 4789. For the traffic sent by
those routes, such as flooded broadcasts (type 3), configure port 8472 on the
VTEPs. Don't attach the tunnel to type 3 routes: they describe their tunnel in
the PMSI Tunnel attribute, and RFC 9012 Section 10 doesn't define what the two
attributes mean together.

A tunnel can have a VNI too, its `vn-id`. The VTEP that sends the traffic uses
this one (RFC 9012 Section 9.2.2):

| `vn-id` | `label-handling` | VNI in the VXLAN header |
|---|---|---|
| set | not set or `vn-id` | The tunnel's. The route's own VNI is ignored. |
| not set | not set or `vn-id` | The route's own. |
| set | `payload` | The tunnel's. The route's label goes on top of the payload's MPLS labels. |
| not set | `payload` | One configured on the VTEP. Without one, the tunnel can't be used. The route's label goes on top of the payload's MPLS labels. |

A `vn-id` in a policy puts all routes it matches into the same VNI, so leave it
out unless you want that. We never change the route's own VNI, and
`match evpn-vni` compares only that one.

### Tunnel Settings

A `tunnel <name>` block takes:

| Line | Tunnel types | Description |
|---|---|---|
| `type <type>` | all | Required. `ip-in-ip`, `vxlan`, `nvgre`, `gre`, `mpls-in-gre`, `l2tpv3` or `mpls-in-udp`. |
| `endpoint <addr>` | all | IPv4 or IPv6 address where the tunnel ends. Default: the route's next hop. |
| `color <N>` | all | Color, may repeat. |
| `protocol <ipv4\|ipv6\|mpls>` | all | Allowed payload, may repeat. IP-in-IP takes only `ipv4` and `ipv6`, MPLS-in-GRE and MPLS-in-UDP only `mpls`. |
| `ds <N>` | all | DS byte of the outer IP header. |
| `vn-id <N>` | VXLAN, NVGRE | VNI or VSID, up to 24 bits. |
| `mac <aa:bb:cc:dd:ee:ff>` | VXLAN, NVGRE | Inner destination MAC address. |
| `label-handling <payload\|vn-id>` | VXLAN, NVGRE | Where the MPLS label or VNI of an EVPN route goes. |
| `session-id <N>` | L2TPv3 | Not 0. |
| `cookie <0x...>` | L2TPv3 | Up to 8 bytes. Needs `session-id`. |
| `key <N>` | GRE, MPLS-in-GRE | GRE key. |
| `udp-port <N>` | VXLAN, MPLS-in-UDP | UDP destination port. |
| `label <N>` | all | MPLS label to push, may repeat, topmost first. |
| `label-index <N>`, `srgb <first>-<last>` | all | Prefix-SID label index and SRGB ranges. `srgb` may repeat. |

A line the tunnel type doesn't use is a config error. An endpoint in a special-purpose block that can't be a destination (RFC 6890, such as loopback or documentation addresses) is a config error. Two tunnels can't have the same name. A name can't be `remove` or `remove-type`, or contain a comma.
