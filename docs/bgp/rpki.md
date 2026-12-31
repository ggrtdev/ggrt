---
title: RPKI
weight: 8
sidebar:
  group: Features
---

A router can announce a prefix that isn't its own, by mistake or on purpose. With
RPKI, the owner of a prefix signs which AS may originate it. RPKI caches collect
these records, called VRPs, and we get them from the caches over the RTR protocol
(RFC 8210):

```mermaid
flowchart TD
  c1["cache 10.0.0.2"] -->|RTR| s1["session task"]
  c2["cache 10.0.0.3"] -->|RTR over SSH| s2["session task"]
  s1 -->|"all VRPs of the cache"| mgr["RPKI manager task"]
  s2 -->|"all VRPs of the cache"| mgr
  mgr -->|"VRPs added and removed"| server["server task: VRP table"]
  server -->|"RPKI state of each route"| policy["import and export policy"]
```

## Configuration

```
rpki-cache 10.0.0.2:323 {
  preference 0
  transport tcp
  retry-interval 600
  refresh-interval 3600
  expire-interval 7200
}

rpki-cache 10.0.0.3:22 {
  preference 1
  transport ssh
  ssh-username rpki
  ssh-private-key-file /etc/ggrt/rpki.key
  ssh-known-hosts-file /etc/ggrt/known_hosts
}
```

The address of a cache is an IP address and port, not a host name.

## Route states

Each IPv4 and IPv6 route gets one of three states (RFC 6811). Say the only VRP is
"AS 65001 may originate 10.0.0.0/16, up to /24":

| Route | Origin AS | State | Why |
|---|---|---|---|
| `10.0.1.0/24` | 65001 | `valid` | A VRP covers it, with the right AS and length |
| `10.0.1.0/24` | 65002 | `invalid` | VRPs cover it, but none for this AS |
| `10.0.1.0/25` | 65001 | `invalid` | Longer than /24 |
| `192.168.0.0/24` | 65001 | `not-found` | No VRP covers it |

Routes we originate get a state too. If their AS_PATH is empty, the origin AS is
our own.

The state changes nothing by itself. Use it in a [policy](policy.md), for example
to drop invalid routes:

```
policy from-upstream {
  statement drop-invalid {
    match rpki invalid
    reject
  }
  default accept
}
```

When VRPs change, we run import policy again on the prefixes under them, including
routes it rejected before. The peer doesn't have to send them again. We also check
the routes we originate again. If the state of one changed, export policy decides
again which peers get it: with `match rpki invalid` and `reject`, a route that became
invalid is withdrawn.

With `send-rpki-community true` on a peer, we send it the state with each route
(RFC 8097).

## Several caches

Caches are organized into preference tiers, and a lower `preference` is better. We
use the best tier that has a cache with current data:

```mermaid
flowchart TD
  start["tier 0 runs"] --> q{"does a cache in tier 0 have data?"}
  q -->|yes| only["use tier 0, stop tier 1"]
  q -->|no| both["run tier 1 too"]
  both --> q
```

- A tier has no data if its caches are down, silent, have no data yet, or their
  data expired.
- If a cache doesn't answer a query, or an SSH login, within `retry-interval`
  seconds, we drop the connection and reconnect.

`ggsh show rpki caches`, `show rpki roa` and `show rpki validate` show the caches,
the VRPs, and the state a route would get.
