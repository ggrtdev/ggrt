import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from topo import Router, Topo, bgp_conf, close_routers, free_port


@pytest.fixture
def topo(tmp_path: Path) -> Iterator[Topo]:
    """An empty topology of network namespaces."""
    if sys.platform != "linux" or os.geteuid() != 0:
        pytest.fail("needs root on Linux: run make systest-linux")
    topo = Topo(tmp_path)
    yield topo
    topo.close()


@pytest.fixture
def loopback_pair(tmp_path: Path) -> Iterator[tuple[Router, Router, int]]:
    """Two ggbgpds, peer1 on 127.0.0.1 and peer2 on 127.0.0.2, not peered yet,
    and the port they listen on."""
    port = free_port("127.0.0.1", "127.0.0.2")
    peer1, peer2 = Router("peer1", tmp_path), Router("peer2", tmp_path)
    try:
        for router, addr, router_id in [
            (peer1, "127.0.0.1", "1.1.1.1"),
            (peer2, "127.0.0.2", "2.2.2.2"),
        ]:
            # The loser of a connection collision retries after this.
            conf = bgp_conf(router_id, "connect-retry 1", listen=f"{addr}:{port}")
            router.start("ggbgpd", conf)
        yield peer1, peer2, port
    finally:
        close_routers([peer1, peer2])
