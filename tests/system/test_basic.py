"""Two real daemons on loopback, configured with ggsh. No root needed."""

from pathlib import Path

from topo import Router, poll_until

PREFIX = "10.99.0.0/24"


def add_peers(peer1: Router, peer2: Router, port: int, *settings: str) -> None:
    for router, name, addr, local_addr in [
        (peer1, "peer2", "127.0.0.2", "127.0.0.1"),
        (peer2, "peer1", "127.0.0.1", "127.0.0.2"),
    ]:
        lines = [f"addr {addr}", f"local-addr {local_addr}", "remote-as 65001", f"port {port}"]
        router.configure("bgp", *(f"peer {name} {line}" for line in [*lines, *settings]))
    poll_until(peer1.is_established, "session did not establish")


def test_peering(loopback_pair: tuple[Router, Router, int]) -> None:
    peer1, peer2, port = loopback_pair
    add_peers(peer1, peer2, port)

    peer1.configure("bgp", f"originate {PREFIX} nexthop 192.168.1.1")
    poll_until(lambda: peer2.has_bgp_route(PREFIX), "route not received")

    peer1.configure("bgp", f"unset originate {PREFIX}")
    poll_until(lambda: not peer2.has_bgp_route(PREFIX), "route not withdrawn")


def test_tcp_md5(loopback_pair: tuple[Router, Router, int], tmp_path: Path) -> None:
    key_path = tmp_path / "md5.key"
    key_path.touch(mode=0o600)
    key_path.write_text("bgp-md5-smoke-key")
    add_peers(*loopback_pair, f"md5-key-file {key_path}")


def test_ggsh(loopback_pair: tuple[Router, Router, int]) -> None:
    """ggsh against a daemon with an established peer and a received route."""
    peer1, peer2, port = loopback_pair
    add_peers(peer1, peer2, port)
    peer2.configure("bgp", f"originate {PREFIX} nexthop 192.168.1.1")
    poll_until(lambda: peer1.has_bgp_route(PREFIX), "route not received")

    # (arguments, stdin, expected in the output)
    cases = [
        ("show bgp summary", "", ["Established", "peer2"]),
        ("show bgp routes", "", [PREFIX]),
        ("show bgp peers", "", ["127.0.0.2", "Established"]),
        ("show bgp peers peer2", "", ["127.0.0.2", "65001"]),
        ("show version", "", ["ggsh"]),
        ("", "show bgp summary\n", ["Established"]),
        ("", "show bgp summary\nshow bgp routes\nexit\n", ["Established", PREFIX]),
        # An error doesn't end the session.
        ("", "show bogus\nshow bgp summary\nexit\n", ["Established"]),
    ]
    for cmd, stdin, expected in cases:
        out = peer1.ggsh(cmd, stdin)
        for text in expected:
            assert text in out, f"{cmd!r} with stdin {stdin!r}"

    # An incomplete command lists what can follow.
    result = peer1.run_ggsh("show bgp")
    for text in ["summary", "peers", "routes"]:
        assert text in result.stdout + result.stderr

    for cmd in [
        "show bogus",
        f"show bgp routes {PREFIX} random string",
        "show version extra",
        "show bgp routes ipv4 unicast extra",
    ]:
        assert peer1.run_ggsh(cmd).returncode != 0, f"{cmd!r} succeeded"
