---
title: Next Hop
weight: 5
sidebar:
  group: Features
---

The next hop we send with a route depends on the peer:

- eBGP peers, and peers with `next-hop-self`, get our own address.
- iBGP peers and route server clients get the route's next hop unchanged.

Our own address comes from the session. For the other family, we use the
first address of that family on the session's interface, skipping loopback,
link-local and multicast addresses:

| | IPv4 session | IPv6 session |
|---|---|---|
| IPv4 routes | session address | first IPv4 address on the interface |
| IPv6 routes | first IPv6 address on the interface | session address |

- On an IPv6 session with extended next hop (RFC 8950), IPv4 routes get
  the IPv6 address.
- If we have no address in a route's family, eBGP keeps the route's next
  hop, and a `next-hop-self` peer isn't sent the route.
- A dual-stack listener reports IPv4 sessions as `::ffff:a.b.c.d`. We store
  them as plain IPv4.

## Tunnels with the same IPv4 address

You can use one IPv4 address on several tunnels:

```mermaid
flowchart LR
  us["us: 172.20.0.1 on both tunnels"]
  us ---|"wg0, our IPv6 fd42:20::1"| alice["Alice: 172.20.0.20"]
  us ---|"wg1, our IPv6 fd42:30::1"| bob["Bob: 172.20.0.30"]
```

| Tunnel | Peer | Peer's IPv4 address | Our IPv4 address | Our IPv6 address |
|---|---|---|---|---|
| wg0 | Alice | 172.20.0.20 | 172.20.0.1 | fd42:20::1 |
| wg1 | Bob | 172.20.0.30 | 172.20.0.1 | fd42:30::1 |

When we send Bob an IPv6 route over his IPv4 session, the next hop must be
fd42:30::1. He can't reach fd42:20::1, which is on Alice's tunnel.

Our address 172.20.0.1 doesn't tell us which tunnel Bob is on, since both have
it. Bob's address does: the kernel's main table has a route to 172.20.0.30, and
it goes out of wg1:

```
$ ip route show 172.20.0.30
172.20.0.30 dev wg1 proto kernel scope link src 172.20.0.1
```

Without a route to Bob in the main table, we can't tell which tunnel he is on. We
don't guess, so we have no IPv6 address to send him. With `next-hop-self`, he isn't
sent our IPv6 routes. Otherwise he gets them with their original next hop. This
always happens on FreeBSD, where we don't read the kernel's routes yet.

If Bob moves from wg1 to wg0 while his session is up, we keep sending him
fd42:30::1, the address on wg1, until his session restarts. The routes we get from
him with a link-local next hop move to wg0 when a link or address changes, but not
when only the kernel's route to him does.
