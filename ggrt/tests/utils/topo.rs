// Copyright 2025 bgpgg Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Groups of peered test servers.

use super::common::{
    apply_permit_all_routes, bgp_config, poll_until, start_test_server, verify_peers, TestServer,
};
use ggrt::bgp::grpc::proto::{
    AddPathSendMode, AfiSafiConfig, BgpState, GracefulRestartConfig, LlgrConfig as ProtoLlgrConfig,
    SessionConfig,
};
use std::net::Ipv4Addr;

/// Configuration for peer setup helpers
#[derive(Default, Clone)]
pub struct PeerConfig {
    pub hold_timer_secs: Option<u16>,
    pub graceful_restart: Option<GracefulRestartConfig>,
    pub llgr: Option<ProtoLlgrConfig>,
    pub idle_hold_time_secs: Option<u64>,
    pub min_route_advertisement_interval_secs: Option<u64>,
    pub add_path_send: Option<bool>,
    pub add_path_receive: Option<bool>,
    pub send_rpki_community: Option<bool>,
    /// Route server clients get next hops unchanged, so IPv6 routes can be sent
    /// over an IPv4 session on loopback.
    pub rs_client: Option<bool>,
    pub afi_safis: Vec<AfiSafiConfig>,
}

/// Sets up two BGP servers with peering established
///
/// Server1 (AS65001) <-----> Server2 (AS65001)
///
/// # Arguments
/// * `config` - Peer configuration (hold timer, GR, etc). Defaults to hold_timer=90s if not specified.
///
/// Bidirectional peering of two servers with default config, waits for Established.
pub async fn peer_servers(server1: &TestServer, server2: &TestServer) {
    peer_servers_with_config(server1, server2, SessionConfig::default()).await;
}

/// Bidirectional peering of two servers with custom config, waits for Established.
pub async fn peer_servers_with_config(
    server1: &TestServer,
    server2: &TestServer,
    config: SessionConfig,
) {
    server1.add_peer_with_config(server2, config.clone()).await;
    server2.add_peer_with_config(server1, config).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    if server1.asn != server2.asn {
        apply_permit_all_routes(server1, server2).await;
    }

    let peer_addr = server2.addr.to_string();
    poll_until(
        || async {
            server1.client.get_peers().await.is_ok_and(|peers| {
                peers.iter().any(|peer| {
                    peer.addr == peer_addr && peer.state == BgpState::Established as i32
                })
            })
        },
        &format!(
            "Timeout waiting for AS{} <-> AS{} to establish",
            server1.asn, server2.asn
        ),
    )
    .await;
}

/// Returns (server1, server2) TestServer instances for each server.
/// Both servers will be in Established state when this function returns.
pub async fn setup_two_peered_servers(config: PeerConfig) -> (TestServer, TestServer) {
    let hold = config.hold_timer_secs.unwrap_or(90);
    let [server1, server2] = chain_servers(
        [
            start_test_server(bgp_config(
                65001,
                "127.0.0.1:0",
                Ipv4Addr::new(1, 1, 1, 1),
                hold,
            ))
            .await,
            start_test_server(bgp_config(
                65002,
                "127.0.0.2:0",
                Ipv4Addr::new(2, 2, 2, 2),
                hold,
            ))
            .await,
        ],
        config,
    )
    .await;

    (server1, server2)
}

/// Sets up three BGP servers in a full mesh topology
///
///     Server1 (AS65001)
///       /  \
///      /    \
/// Server2 -- Server3
/// (AS65002)  (AS65003)
///
/// # Arguments
/// * `hold_timer_secs` - BGP hold timer in seconds (defaults to 3 seconds if None)
///
/// Returns (server1, server2, server3) TestServer instances for each server.
/// All servers will have 2 peers each in Established state when this function returns.
pub async fn setup_three_meshed_servers(
    config: PeerConfig,
) -> (TestServer, TestServer, TestServer) {
    let hold = config.hold_timer_secs.unwrap_or(90);
    let [server1, server2, server3] = mesh_servers(
        [
            start_test_server(bgp_config(
                65001,
                "127.0.0.1:0",
                Ipv4Addr::new(1, 1, 1, 1),
                hold,
            ))
            .await,
            start_test_server(bgp_config(
                65002,
                "127.0.0.2:0",
                Ipv4Addr::new(2, 2, 2, 2),
                hold,
            ))
            .await,
            start_test_server(bgp_config(
                65003,
                "127.0.0.3:0",
                Ipv4Addr::new(3, 3, 3, 3),
                hold,
            ))
            .await,
        ],
        config,
    )
    .await;

    (server1, server2, server3)
}

/// Sets up four BGP servers in a full mesh topology
///
/// (AS65001) (AS65002)
///     S1----S2
///      |\   /|
///      | \ / |
///      | / \ |
///      |/   \|
///     S3----S4
/// (AS65003) (AS65004)
///
/// # Arguments
/// * `hold_timer_secs` - BGP hold timer in seconds (defaults to 3 seconds if None)
///
/// Returns (server1, server2, server3, server4) TestServer instances for each server.
/// All servers will have 3 peers each in Established state when this function returns.
pub async fn setup_four_meshed_servers(
    config: PeerConfig,
) -> (TestServer, TestServer, TestServer, TestServer) {
    let hold = config.hold_timer_secs.unwrap_or(90);
    let [server1, server2, server3, server4] = mesh_servers(
        [
            start_test_server(bgp_config(
                65001,
                "127.0.0.1:0",
                Ipv4Addr::new(1, 1, 1, 1),
                hold,
            ))
            .await,
            start_test_server(bgp_config(
                65002,
                "127.0.0.2:0",
                Ipv4Addr::new(2, 2, 2, 2),
                hold,
            ))
            .await,
            start_test_server(bgp_config(
                65003,
                "127.0.0.3:0",
                Ipv4Addr::new(3, 3, 3, 3),
                hold,
            ))
            .await,
            start_test_server(bgp_config(
                65004,
                "127.0.0.4:0",
                Ipv4Addr::new(4, 4, 4, 4),
                hold,
            ))
            .await,
        ],
        config,
    )
    .await;

    (server1, server2, server3, server4)
}

/// Sets up a hub-and-spoke BGP topology.
///
/// The hub connects to each spoke; spokes are not connected to each other.
/// All sessions use the same `config`. Returns when all sessions are Established.
///
/// Hub ASN and spoke ASNs are auto-assigned IPs (127.0.0.1 for hub, 127.0.0.2+ for spokes).
///
/// # Example
/// ```
/// // S1 (AS65001) connected to S2 (AS65002), S3 (AS65003), S4 (AS65001 iBGP)
/// let (s1, [s2, s3, s4]) = setup_hub_spoke_servers(65001, [65002, 65003, 65001], PeerConfig::default()).await;
/// ```
pub async fn setup_hub_spoke_servers<const N: usize>(
    hub_asn: u32,
    spoke_asns: [u32; N],
    config: PeerConfig,
) -> (TestServer, [TestServer; N]) {
    let hold = config.hold_timer_secs.unwrap_or(90);
    let hub = start_test_server(bgp_config(
        hub_asn,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        hold,
    ))
    .await;
    let mut spokes = Vec::new();
    for (i, &asn) in spoke_asns.iter().enumerate() {
        let octet = (i + 2) as u8;
        spokes.push(
            start_test_server(bgp_config(
                asn,
                &format!("127.0.0.{}:0", octet),
                Ipv4Addr::new(octet, octet, octet, octet),
                hold,
            ))
            .await,
        );
    }
    let spokes_array: [TestServer; N] = match spokes.try_into() {
        Ok(arr) => arr,
        Err(_) => panic!("Failed to convert Vec to array"),
    };
    hub_spoke_servers(hub, spokes_array, config).await
}

/// Chains BGP servers together in a linear topology (active-active peering)
/// Both sides of each peering call add_peer() on each other.
///
/// # Arguments
/// * `servers` - Array of servers to chain together
///
/// # Returns
/// The same array of servers after chaining is complete
///
/// # Example
/// ```
/// let [s1, s2, s3] = chain_servers([
///     start_test_server(65001, ...).await,
///     start_test_server(65002, ...).await,
///     start_test_server(65002, ...).await,
/// ]).await;
/// ```
pub async fn chain_servers<const N: usize>(
    servers: [TestServer; N],
    config: PeerConfig,
) -> [TestServer; N] {
    let session_config = SessionConfig {
        graceful_restart: config.graceful_restart,
        llgr: config.llgr,
        idle_hold_time_secs: config.idle_hold_time_secs,
        min_route_advertisement_interval_secs: config.min_route_advertisement_interval_secs,
        add_path_send: config.add_path_send.map(|v| {
            if v {
                AddPathSendMode::AddPathSendAll
            } else {
                AddPathSendMode::AddPathSendDisabled
            }
            .into()
        }),
        add_path_receive: config.add_path_receive,
        send_rpki_community: config.send_rpki_community,
        rs_client: config.rs_client,
        afi_safis: config.afi_safis.clone(),
        ..Default::default()
    };

    // Active-active: both sides call add_peer() on each other
    // Chain: s0 <-> s1 <-> s2 <-> ...
    for i in 0..servers.len() - 1 {
        servers[i]
            .add_peer_with_config(&servers[i + 1], session_config.clone())
            .await;
        servers[i + 1]
            .add_peer_with_config(&servers[i], session_config.clone())
            .await;

        // RFC 8212: eBGP peers need explicit accept-all policies
        if servers[i].asn != servers[i + 1].asn {
            apply_permit_all_routes(&servers[i], &servers[i + 1]).await;
        }
    }

    // Wait for all peers to reach Established
    poll_until(
        || async {
            for (i, server) in servers.iter().enumerate() {
                let mut expected_peers = Vec::new();

                if i > 0 {
                    expected_peers.push(servers[i - 1].to_peer(BgpState::Established));
                }

                if i < servers.len() - 1 {
                    expected_peers.push(servers[i + 1].to_peer(BgpState::Established));
                }

                if !verify_peers(server, expected_peers).await {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for chain topology to establish",
    )
    .await;

    servers
}

/// Create chain of servers with given ASNs, auto-generating IPs and router IDs
///
/// This helper reduces boilerplate for tests that need servers with specific ASNs.
/// IPs are auto-assigned as 127.0.0.N where N is the server index (1-based).
/// Router IDs are auto-assigned as N.N.N.N.
///
/// # Arguments
/// * `asns` - Array of AS numbers for the servers
/// * `hold_timer` - Optional hold timer in seconds (defaults to 90 if None)
///
/// # Example
/// ```
/// let [s1, s2] = create_asn_chain([4200000001, 4200000002], None).await;
/// let [s1, s2, s3] = create_asn_chain([65001, 65002, 65003], Some(300)).await;
/// ```
pub async fn create_asn_chain<const N: usize>(
    asns: [u32; N],
    hold_timer: Option<u16>,
) -> [TestServer; N] {
    let hold = hold_timer.unwrap_or(90);
    let mut servers = Vec::new();
    for (i, asn) in asns.iter().enumerate() {
        let octet = (i + 1) as u8;
        servers.push(
            start_test_server(bgp_config(
                *asn,
                &format!("127.0.0.{}:0", octet),
                Ipv4Addr::new(octet, octet, octet, octet),
                hold,
            ))
            .await,
        );
    }
    let servers_array: [TestServer; N] = match servers.try_into() {
        Ok(arr) => arr,
        Err(_) => panic!("Failed to convert Vec to array"),
    };
    chain_servers(servers_array, PeerConfig::default()).await
}

/// Meshes BGP servers together in a full mesh topology (active-active peering)
///
/// Both sides of each peering call add_peer() on each other, representing real-world
/// active-active BGP configurations.
///
/// # Arguments
/// * `servers` - Array of servers to mesh together
///
/// # Returns
/// The same array of servers after meshing is complete
///
/// # Example
/// ```
/// let [s1, s2, s3] = mesh_servers([
///     start_test_server(65001, ...).await,
///     start_test_server(65002, ...).await,
///     start_test_server(65003, ...).await,
/// ]).await;
/// // All three servers are now connected to each other
/// ```
pub async fn mesh_servers<const N: usize>(
    servers: [TestServer; N],
    config: PeerConfig,
) -> [TestServer; N] {
    let session_config = SessionConfig {
        graceful_restart: config.graceful_restart,
        llgr: config.llgr,
        idle_hold_time_secs: config.idle_hold_time_secs,
        min_route_advertisement_interval_secs: config.min_route_advertisement_interval_secs,
        add_path_send: config.add_path_send.map(|v| {
            if v {
                AddPathSendMode::AddPathSendAll
            } else {
                AddPathSendMode::AddPathSendDisabled
            }
            .into()
        }),
        add_path_receive: config.add_path_receive,
        send_rpki_community: config.send_rpki_community,
        ..Default::default()
    };

    // Active-active: both sides call add_peer() on each other
    for i in 0..servers.len() {
        for j in (i + 1)..servers.len() {
            servers[i]
                .add_peer_with_config(&servers[j], session_config.clone())
                .await;
            servers[j]
                .add_peer_with_config(&servers[i], session_config.clone())
                .await;

            // RFC 8212: eBGP peers need explicit accept-all policies
            if servers[i].asn != servers[j].asn {
                apply_permit_all_routes(&servers[i], &servers[j]).await;
            }
        }
    }

    // Wait for all peers to reach Established
    poll_until(
        || async {
            for (i, server) in servers.iter().enumerate() {
                let mut expected_peers = Vec::new();

                for (j, other_server) in servers.iter().enumerate() {
                    if i != j {
                        // Expect peer in Established state
                        expected_peers.push(other_server.to_peer(BgpState::Established));
                    }
                }

                if !verify_peers(server, expected_peers).await {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for mesh topology to establish",
    )
    .await;

    servers
}

/// Connect a hub server to N spoke servers (spokes not connected to each other).
/// Waits for all N hub-spoke sessions to reach Established.
pub async fn hub_spoke_servers<const N: usize>(
    hub: TestServer,
    spokes: [TestServer; N],
    config: PeerConfig,
) -> (TestServer, [TestServer; N]) {
    let session_config = SessionConfig {
        graceful_restart: config.graceful_restart,
        llgr: config.llgr,
        idle_hold_time_secs: config.idle_hold_time_secs,
        min_route_advertisement_interval_secs: config.min_route_advertisement_interval_secs,
        add_path_send: config.add_path_send.map(|v| {
            if v {
                AddPathSendMode::AddPathSendAll
            } else {
                AddPathSendMode::AddPathSendDisabled
            }
            .into()
        }),
        add_path_receive: config.add_path_receive,
        send_rpki_community: config.send_rpki_community,
        ..Default::default()
    };

    for spoke in &spokes {
        hub.add_peer_with_config(spoke, session_config.clone())
            .await;
        spoke
            .add_peer_with_config(&hub, session_config.clone())
            .await;
    }

    poll_until(
        || async {
            for spoke in &spokes {
                if !verify_peers(spoke, vec![hub.to_peer(BgpState::Established)]).await {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for hub-spoke topology to establish",
    )
    .await;

    (hub, spokes)
}

/// Sets up route reflector topology with bidirectional peering and waits for Established.
///
/// - `clients_per_rr[i]` are added to `rrs[i]` with `rr_client=true`
/// - `non_clients` connect to every RR as regular peers
/// - RRs peer with each other as non-clients
///
/// # Examples
/// ```
/// // Single RR with 2 clients
/// setup_rr(vec![&rr], vec![vec![&client1, &client2]], vec![]).await;
///
/// // Mixed: 1 client, 2 non-clients
/// setup_rr(vec![&rr], vec![vec![&c1]], vec![&nc1, &nc2]).await;
///
/// // Dual RR chain: RRs auto-peer as non-clients
/// setup_rr(vec![&rr1, &rr2], vec![vec![&client1], vec![&client2]], vec![]).await;
/// ```
pub async fn setup_rr(
    rrs: Vec<&TestServer>,
    clients_per_rr: Vec<Vec<&TestServer>>,
    non_clients: Vec<&TestServer>,
    client_config: SessionConfig,
) {
    assert_eq!(
        rrs.len(),
        clients_per_rr.len(),
        "each RR must have a clients list"
    );

    let rr_client_cfg = SessionConfig {
        rr_client: Some(true),
        ..client_config.clone()
    };

    for (rr, rr_clients) in rrs.iter().zip(clients_per_rr.iter()) {
        for client in rr_clients {
            rr.add_peer_with_config(client, rr_client_cfg.clone()).await;
            client.add_peer_with_config(rr, client_config.clone()).await;
            if rr.asn != client.asn {
                apply_permit_all_routes(rr, client).await;
            }
        }

        for nc in &non_clients {
            rr.add_peer_with_config(nc, client_config.clone()).await;
            nc.add_peer_with_config(rr, client_config.clone()).await;
            if rr.asn != nc.asn {
                apply_permit_all_routes(rr, nc).await;
            }
        }
    }

    // RRs peer with each other as non-clients
    for i in 0..rrs.len() {
        for j in (i + 1)..rrs.len() {
            rrs[i].add_peer(rrs[j]).await;
            rrs[j].add_peer(rrs[i]).await;
            if rrs[i].asn != rrs[j].asn {
                apply_permit_all_routes(rrs[i], rrs[j]).await;
            }
        }
    }

    // Wait for Established on all RRs
    for (rr, rr_clients) in rrs.iter().zip(clients_per_rr.iter()) {
        let mut expected: Vec<_> = rr_clients
            .iter()
            .map(|c| c.to_peer(BgpState::Established))
            .collect();
        expected.extend(
            non_clients
                .iter()
                .map(|nc| nc.to_peer(BgpState::Established)),
        );
        for other_rr in &rrs {
            if !std::ptr::eq(*rr, *other_rr) {
                expected.push(other_rr.to_peer(BgpState::Established));
            }
        }
        poll_until(
            || async { verify_peers(rr, expected.clone()).await },
            "Timeout waiting for RR peers to reach Established",
        )
        .await;
    }
}
