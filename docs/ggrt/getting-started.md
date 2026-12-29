---
title: Getting Started
weight: 1
sidebar:
  top: true
---

ggrt turns a Linux machine into a router. Run one program, `ggrtd`, and that's it.

- `ggrtd` is the router. It reads its settings from a file, `ggrt.conf`.
- `ggsh` is its shell. Use it to see what the router is doing and to change its settings.

## Run It

```bash
curl -L https://github.com/ggrtdev/ggrt/releases/latest/download/ggrt-x86_64-linux.tar.gz | tar xz --strip-components=1
cat > ggrt.conf <<'EOF'
service bgp {
  asn 65000
  router-id 1.1.1.1
  listen-addr 0.0.0.0:17900
}
EOF
./ggrtd --config ggrt.conf &
sleep 1
./ggsh show bgp summary
```

This starts a BGP router with AS number 65000 and no peers yet, and asks it for its peers. It doesn't change the kernel's routes.

Next, [install ggrt](installation.md), [add a peer](../bgp/configuration.md#peer-block) and [install routes in the kernel](../krib/configuration.md).

## Other ways to run it

- **Only BGP**: run `ggbgpd` instead of `ggrtd`. It's in the same download, and uses the same `ggrt.conf` and ggsh. It can also install routes in the kernel, and you choose whether it does:
  - On, for a router that forwards traffic: add a [`service krib`](../krib/configuration.md) block to `ggrt.conf`.
  - Off, for a route server that only passes routes between its peers: leave the block out.
- **Inside your own program**: ggrt is also a [Rust library](library.md).
