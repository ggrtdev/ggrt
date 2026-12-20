---
title: ADD-PATH
weight: 6
sidebar:
  group: Features
---

A peer normally gets only our best path for a prefix. If that path goes away, the
peer has to wait for us to send another. With ADD-PATH (RFC 7911), we can send it
several paths for one prefix, each with a path ID, and it can send several to us:

```mermaid
flowchart LR
  a["A"] -->|"10.0.0.0/24"| us["us: A's path is best"]
  b["B"] -->|"10.0.0.0/24"| us
  us -->|"path from A"| c["C, without ADD-PATH"]
  us -->|"ID 1: path from A, ID 2: path from B"| d["D, with ADD-PATH"]
```

## Configuration

```
peer route-server {
  addr 192.0.2.4
  remote-as 65004
  add-path-receive true

  family ipv4 unicast {
    add-path-send all
  }
}
```

| Setting | Where | Description |
|---|---|---|
| `add-path-receive` | peer | Accept several paths per prefix. Default `false`. |
| `add-path-send` | peer or `family` block | `all` sends every path. `disabled`, the default, sends only the best one. A family's own setting comes before the peer's. |

ADD-PATH is offered for IPv4 and IPv6 only. BGP-LS and EVPN routes are sent and
received without path IDs.

## Behavior

- Peers without ADD-PATH are sent only best-path changes. Peers with ADD-PATH
  are sent every path that changed.
- We give each path our own ID for sending. The peer's ID is kept so its
  withdrawals find the right path.
- A peer must list all its families in one ADD-PATH capability (RFC 7911
  Section 4). One that sends a capability per family still works: we merge them.
