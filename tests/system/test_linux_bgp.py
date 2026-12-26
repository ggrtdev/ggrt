"""BGP between network namespaces. Needs root on Linux."""

import pytest

from topo import BGP_PORT, Topo, bgp_conf, block, peer_conf, poll_until, poll_while

PREFIX = "10.99.0.0/24"
LISTEN_V6 = f"[::]:{BGP_PORT}"


def test_link_local_peering(topo: Topo) -> None:
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.link(r1, r2)
    for router, iface in [(r1, "to-r2"), (r2, "to-r1")]:
        poll_until(lambda: router.link_local(iface), f"no link-local address on {iface}")
    r1_addr, r2_addr = r1.link_local("to-r2"), r2.link_local("to-r1")

    r1.start("ggbgpd", bgp_conf("1.1.1.1", listen=LISTEN_V6))
    r2.start("ggbgpd", bgp_conf("2.2.2.2", listen=LISTEN_V6))
    for router, name, addr in [
        (r1, "r2", f"{r2_addr}%to-r2"),
        (r2, "r1", f"{r1_addr}%to-r1"),
    ]:
        lines = [f"addr {addr}", "remote-as 65001", f"port {BGP_PORT}"]
        router.configure("bgp", *(f"peer {name} {line}" for line in lines))
    poll_until(r1.is_established, "session did not establish")

    r1.configure("bgp", f"originate {PREFIX} nexthop 192.168.1.1")
    poll_until(lambda: r2.has_bgp_route(PREFIX), "route not received")


def test_link_local_other_link(topo: Topo) -> None:
    """r1 peers with fe80::2 on its link to r2. r3, on another link, has the
    same address and dials r1 first. r1 refuses it, then establishes with r2."""
    r1, r2, r3 = topo.router("r1"), topo.router("r2"), topo.router("r3")
    topo.link(r1, r2, [], ["fe80::2/64"])
    topo.link(r1, r3, [], ["fe80::2/64"])
    for iface in ["to-r2", "to-r3"]:
        poll_until(lambda: r1.link_local(iface), f"no link-local address on {iface}")

    def neighbor_conf(router_id: str, prefix: str, r1_iface: str) -> str:
        return bgp_conf(
            router_id,
            f"originate {prefix} nexthop 192.168.1.1",
            peer_conf("r1", f"{r1.link_local(r1_iface)}%to-r1"),
            listen=LISTEN_V6,
        )

    r1.start(
        "ggbgpd", bgp_conf("1.1.1.1", peer_conf("r2", "fe80::2%to-r2"), listen=LISTEN_V6)
    )
    r3.start("ggbgpd", neighbor_conf("3.3.3.3", "10.99.3.0/24", "to-r3"))
    poll_while(lambda: not r1.is_established(), "r1 accepted r3 as fe80::2", 10)

    r2.start("ggbgpd", neighbor_conf("2.2.2.2", "10.99.2.0/24", "to-r2"))
    poll_until(lambda: r1.has_bgp_route("10.99.2.0/24"), "r2's route not received")
    assert not r1.has_bgp_route("10.99.3.0/24"), "r1 has a route from r3"


@pytest.mark.parametrize(
    "listen, r1_addr, r2_addr, family, prefix, originate_nh, nh",
    [
        pytest.param(
            f"0.0.0.0:{BGP_PORT}", "10.200.0.1", "10.200.0.2",
            "ipv6", "2001:db8:99::/48", "2001:db8:ffff::1", "2001:db8:200::1",
            id="ipv6-route-over-ipv4",
        ),
        pytest.param(
            LISTEN_V6, "2001:db8:200::1", "2001:db8:200::2",
            "ipv4", PREFIX, "192.168.1.1", "10.200.0.1",
            id="ipv4-route-over-ipv6",
        ),
        pytest.param(
            LISTEN_V6, "::ffff:10.200.0.1", "::ffff:10.200.0.2",
            "ipv4", PREFIX, "192.168.1.1", "10.200.0.1",
            id="ipv4-peers-on-dual-stack",
        ),
    ],
)
def test_local_next_hop(
    topo: Topo,
    listen: str,
    r1_addr: str,
    r2_addr: str,
    family: str,
    prefix: str,
    originate_nh: str,
    nh: str,
) -> None:
    """With next-hop-self, r1 sends its own address in the route's family."""
    r1, r2 = topo.router("r1"), topo.router("r2")
    topo.link(
        r1, r2,
        ["10.200.0.1/24", "2001:db8:200::1/64"],
        ["10.200.0.2/24", "2001:db8:200::2/64"],
    )
    family_conf = block(f"family {family} unicast")
    r1.start("ggbgpd", bgp_conf(
        "1.1.1.1",
        f"originate {prefix} nexthop {originate_nh}",
        peer_conf("r2", r2_addr, "next-hop-self true", family_conf),
        listen=listen,
    ))
    r2.start("ggbgpd", bgp_conf("2.2.2.2", peer_conf("r1", r1_addr, family_conf), listen=listen))
    poll_until(r1.is_established, "session did not establish")

    def received() -> bool:
        lines = r2.ggsh("show bgp routes").splitlines()
        return any(
            prefix in line and f"via {nh} " in " ".join(lines[idx : idx + 2]) + " "
            for idx, line in enumerate(lines)
        )

    poll_until(received, f"{prefix} not received via {nh}")


@pytest.mark.parametrize("multihop", [None, "true"])
def test_multihop(topo: Topo, multihop: str | None) -> None:
    """eBGP through a router in between. Unset, `multihop` is false: we send
    with TTL 1, so the session stays down."""
    r1, r2, mid = topo.router("r1"), topo.router("r2"), topo.router("mid")
    topo.link(r1, mid, ["10.201.1.1/24"], ["10.201.1.254/24"])
    topo.link(mid, r2, ["10.201.2.254/24"], ["10.201.2.2/24"])
    mid.run("sysctl", "-qw", "net.ipv4.ip_forward=1")
    r1.ip("route add 10.201.2.0/24 via 10.201.1.254")
    r2.ip("route add 10.201.1.0/24 via 10.201.2.254")

    lines = [f"multihop {multihop}"] if multihop else []
    r1.start("ggbgpd", bgp_conf(
        "1.1.1.1", peer_conf("r2", "10.201.2.2", *lines, remote_as=65002),
    ))
    r2.start("ggbgpd", bgp_conf(
        "2.2.2.2", peer_conf("r1", "10.201.1.1", *lines), asn=65002,
    ))
    if multihop:
        poll_until(r1.is_established, "session did not establish")
    else:
        poll_while(lambda: not r1.is_established(), "session established", 10)
