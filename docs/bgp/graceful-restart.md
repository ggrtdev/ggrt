---
title: Graceful Restart
weight: 7
sidebar:
  group: Features
---

When a router's BGP restarts, its peers normally drop its routes at once, and
traffic stops even if the router's kernel still forwards packets. With graceful
restart (RFC 4724), the peers keep the routes until the router is back. Long-lived
graceful restart (LLGR, RFC 9494) lets them keep the routes much longer, as a last
resort.

There are two sides to it:

| Who restarts | What we do |
|---|---|
| [A peer](#when-a-peer-restarts) | Keep its routes until it has sent them again |
| [We do](#when-we-restart) | Keep our routes in the kernel, and wait for our peers' routes before we choose any |

## Configuration

```
service bgp {
  graceful-restart {
    selection-deferral-time 120
  }

  peer upstream1 {
    addr 192.168.1.1
    remote-as 65001

    graceful-restart {
      enabled true
      restart-time 120
    }

    llgr {
      stale-time 3600
      family ipv4 unicast
    }
  }
}
```

| Setting | Description |
|---|---|
| `graceful-restart` in `service bgp` | |
| `selection-deferral-time` | The longest we wait for our peers' routes after we restart, in seconds (default 120). It matters only with `service krib`, when our routes from before are still in the kernel. |
| `graceful-restart` in a peer | |
| `enabled` | Default `true`. |
| `restart-time` | How long the peer should keep our routes, in seconds (default 120, at most 4095). [Without krib](#without-krib), it keeps only those of `llgr` families. |
| `llgr` in a peer, or in `service bgp` for every peer without its own | |
| `enabled` | Default `true`. LLGR needs graceful restart. |
| `stale-time` | How long to keep stale routes, in seconds. |
| `family <afi> <safi>` | One line per address family. |

## When a peer restarts

Say A's session drops and A comes back:

```mermaid
sequenceDiagram
  participant a as A
  participant us
  a--xus: session drops
  Note over us: mark A's routes stale, keep using them, start the restart timer
  a->>us: OPEN
  a->>us: UPDATEs
  Note over us: each route A sends again is fresh
  a->>us: End-of-RIB
  Note over us: remove A's routes that are still stale
```

How long a stale route is kept, if the peer doesn't come back:

```mermaid
stateDiagram-v2
  Fresh --> Stale: session drops
  Stale --> Fresh: sent again
  Stale --> LongLived: restart timer expires, with LLGR
  Stale --> Removed: restart timer expires, no LLGR
  Stale --> Removed: End-of-RIB
  LongLived --> Fresh: sent again
  LongLived --> Removed: stale-time expires, or End-of-RIB
```

- A session that ends with a NOTIFICATION doesn't count as a restart: the peer's
  routes are removed at once.
- The restart timer runs for the `restart-time` in the peer's OPEN.
- If the session drops again before End-of-RIB, routes still stale from the last
  restart are removed.
- A reconnect that fails before Established leaves the stale routes and their
  timers alone.
- When the peer is back, we remove the stale routes of each family for which it
  says it didn't keep forwarding (the F bit is 0), or that it no longer lists.
- When LLGR starts, routes tagged NO_LLGR after import policy are dropped and the
  rest are tagged LLGR_STALE. Any other path is preferred over an LLGR_STALE one.
  If import policy removes a NO_LLGR that the peer sent, we keep the route: RFC
  9494 Section 4.2 says to drop it, but we let the operator decide.

### Route refresh

Enhanced route refresh (RFC 7313) uses the same steps without a restart. The peer
sends a BoRR marker, then all its routes, then an EoRR marker. We mark its routes
stale on BoRR and remove those still stale on EoRR, or when
`enhanced-rr-stale-ttl` (default 360 seconds) expires.

A peer can send these markers as often as it likes, so they must be cheap: we look
only at that peer's routes, not at the whole table.

## When we restart

When we stop or crash, our routes stay in the kernel, and our peers can keep
sending us traffic while we restart:

```mermaid
sequenceDiagram
  participant kernel
  participant us
  participant peers
  us--xpeers: we stop, without a NOTIFICATION
  Note over kernel: keeps forwarding with the old routes
  Note over peers: keep our routes for up to our restart-time
  us->>kernel: we start: are our routes still there?
  us->>peers: OPEN with the R and F bits
  peers->>us: UPDATEs, End-of-RIB
  Note over us: choose the best routes
  us->>kernel: install them, delete the ones no peer sent again
  us->>peers: UPDATEs, End-of-RIB
```

**When we stop**, we close the sessions with graceful restart without a
NOTIFICATION. After a NOTIFICATION the peer would drop our routes at once. This
way it keeps them for up to our `restart-time`. With `retain-fib false`, or
without `service krib`, every peer gets a Cease.

**When we start again** and find our routes in the kernel, we are the Restarting
Speaker, and defer route selection until our peers have sent their routes
(RFC 4724 Section 4.1):

1. In our OPEN for the first session with each peer, we set the Restart State
   (R) bit, and the Forwarding State (F) bit for IPv4 and IPv6 unicast if the
   kernel still has at least one of our routes of that family, even if others
   are gone. The peer then keeps the routes it has from us. If the session drops
   while we wait, we set R again when it comes back. We collect the peers'
   routes.
2. While we wait, we install and advertise nothing, and don't send End-of-RIB.
   The kernel forwards with the old routes.
3. Once every peer has sent End-of-RIB in its current session, we install the
   best routes, advertise them and send End-of-RIB. The peer drops the routes we
   didn't send again.

- Each address family waits on its own.
- We don't wait for peers that are shut down, don't have graceful restart, or
  set the R bit (RFC 4724 Section 4.1). A route that only such a peer sends can
  be deleted from the kernel, and is installed again when the peer sends it.
- The same goes for peers with `graceful-restart { enabled false }` in our
  config, once their session is up. We don't offer them graceful restart, so we
  don't count on End-of-RIB from them.
- We also wait until krib has told us which next hops can be reached.
- `selection-deferral-time` limits the wait, for example if a peer is down.
- If none of our routes are in the kernel when we start, for example after a
  reboot, we skip all of this: we set neither bit, and install and advertise
  routes as they come in.

### Without krib

Without `service krib` there is nothing in the kernel to preserve, so we only
help peers that restart. Our OPEN lists no address family for graceful restart
(RFC 4724 Section 4), and peers drop our routes as soon as the session goes down.

The same goes for families that krib doesn't install, like link-state. Families
in the `llgr` block are the exception: peers keep those for `restart-time`, then
for `stale-time`.

### When only a session drops

With `service krib`, when the session comes back and we aren't waiting after a
restart, we set F but not R: we didn't restart, and our routes are still in the
kernel (RFC 4724 Section 4.2). F tells the peer to keep using our routes when it
reconnects. With F at 0 it would drop them until we send them again.
