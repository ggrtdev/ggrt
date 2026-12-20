// Copyright 2026 ggrt Authors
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

//! EVPN integration tests (RFC 7432, RFC 9136)

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{AfiSafiConfig, SessionConfig};
use ggrt::bgp::wire::comm_ext::{from_encapsulation, from_two_octet_as, SUBTYPE_ROUTE_TARGET};
use ggrt::bgp::wire::evpn_nlri::{
    write_evpn_nlri_list, Esi, EvpnNlri, EvpnRoute, LabelField, MacAddr,
};
use ggrt::bgp::wire::msg_update::{attr_flags, attr_type_code, NextHopAddr};
use ggrt::bgp::wire::rd::RouteDistinguisher;
use ggrt::net::IpNetwork;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

const AFI_L2VPN: [u8; 2] = [0, 25];
const SAFI_EVPN: u8 = 70;
const TUNNEL_TYPE_VXLAN: u16 = 8;
/// A VXLAN tunnel with no sub-TLVs (RFC 9012 Section 2).
const VXLAN_NO_ENDPOINT: [u8; 4] = [0, 8, 0, 0];
/// Next hop of the routes from client A.
const VTEP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn evpn_session_config() -> SessionConfig {
    SessionConfig {
        passive_mode: Some(true),
        rr_client: Some(true),
        tunnel_encap_accept: Some(true),
        tunnel_encap_send: Some(true),
        afi_safis: vec![AfiSafiConfig {
            afi: 25,
            safi: 70,
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// A route reflector at 127.0.0.1 with EVPN clients 127.0.0.2 and
/// 127.0.0.3, both connected.
async fn setup_reflector() -> (TestServer, FakePeer, FakePeer) {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        300,
    ))
    .await;
    let mut clients = Vec::new();
    for last_octet in [2u8, 3] {
        let addr = format!("127.0.0.{last_octet}");
        server
            .client
            .add_peer(addr.clone(), Some(evpn_session_config()))
            .await
            .unwrap();
        let mp_evpn = vec![1, 4, AFI_L2VPN[0], AFI_L2VPN[1], 0, SAFI_EVPN];
        let client = FakePeer::connect_and_handshake(
            Some(&addr),
            &server,
            65001,
            Ipv4Addr::new(last_octet, last_octet, last_octet, last_octet),
            Some(vec![mp_evpn, build_capability_4byte_asn(65001)]),
        )
        .await;
        clients.push(client);
    }
    let client_b = clients.pop().unwrap();
    let client_a = clients.pop().unwrap();
    (server, client_a, client_b)
}

fn rd(value: u16) -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
    bytes[6..8].copy_from_slice(&value.to_be_bytes());
    RouteDistinguisher(bytes)
}

fn mac_ip_route(vni: u32) -> EvpnNlri {
    EvpnNlri {
        rd: rd(100),
        route: EvpnRoute::MacIp {
            esi: Esi::default(),
            ethernet_tag: 0,
            mac: MacAddr([0x02, 0, 0, 0, 0, 0x01]),
            ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            label1: LabelField(vni),
            label2: None,
        },
    }
}

fn evpn_routes() -> Vec<EvpnNlri> {
    vec![
        mac_ip_route(100),
        EvpnNlri {
            rd: rd(100),
            route: EvpnRoute::InclusiveMulticast {
                ethernet_tag: 0,
                originator: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            },
        },
        EvpnNlri {
            rd: rd(200),
            route: EvpnRoute::IpPrefix {
                esi: Esi::default(),
                ethernet_tag: 0,
                prefix: "10.1.0.0/16".parse::<IpNetwork>().unwrap(),
                gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                label: LabelField(5000),
            },
        },
    ]
}

fn attr_mp_reach_evpn(nh: Ipv4Addr, routes: &[EvpnNlri]) -> Vec<u8> {
    let mut value = vec![AFI_L2VPN[0], AFI_L2VPN[1], SAFI_EVPN, 4];
    value.extend_from_slice(&nh.octets());
    value.push(0); // Reserved
    value.extend_from_slice(&write_evpn_nlri_list(routes));
    build_attr_bytes(0x80, 14, value.len() as u8, &value)
}

fn attr_mp_unreach_evpn(routes: &[EvpnNlri]) -> Vec<u8> {
    let mut value = vec![AFI_L2VPN[0], AFI_L2VPN[1], SAFI_EVPN];
    value.extend_from_slice(&write_evpn_nlri_list(routes));
    build_attr_bytes(0x80, 15, value.len() as u8, &value)
}

/// A Route Target, and VXLAN as the encapsulation.
fn ext_comms() -> Vec<u64> {
    vec![
        from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100),
        from_encapsulation(TUNNEL_TYPE_VXLAN),
    ]
}

fn attr_ext_comms() -> Vec<u8> {
    let value: Vec<u8> = ext_comms().iter().flat_map(|c| c.to_be_bytes()).collect();
    build_attr_bytes(
        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        attr_type_code::EXTENDED_COMMUNITIES,
        value.len() as u8,
        &value,
    )
}

fn attr_tunnel_encap(tunnels: &[u8]) -> Vec<u8> {
    build_attr_bytes(
        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        attr_type_code::TUNNEL_ENCAPSULATION,
        tunnels.len() as u8,
        tunnels,
    )
}

fn announce(routes: &[EvpnNlri]) -> Vec<u8> {
    announce_with(routes, &[])
}

/// Announce `routes` with `extra_attrs` added.
fn announce_with(routes: &[EvpnNlri], extra_attrs: &[u8]) -> Vec<u8> {
    build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_ext_comms(),
            &attr_mp_reach_evpn(VTEP_A, routes),
            extra_attrs,
        ],
        &[],
        None,
    )
}

fn route_key(route: EvpnNlri) -> EvpnNlri {
    route.split().0
}

/// Read UPDATEs until `count` EVPN routes have arrived.
async fn read_evpn_routes(client: &mut FakePeer, count: usize) -> HashSet<EvpnNlri> {
    let mut routes = HashSet::new();
    while routes.len() < count {
        let update = client.read_update().await;
        assert_eq!(update.nh(), Some(NextHopAddr::Ipv4(VTEP_A)));
        assert_eq!(update.ext_comms(), Some(ext_comms()));
        routes.extend(update.evpn_nlri_list());
    }
    routes
}

/// EVPN routes are reflected unchanged with their next hop and extended
/// communities (RFC 7432 Section 7, RFC 4456). A route is replaced and
/// withdrawn by its key: the label and ESI of a MAC/IP route aren't part of it
/// (RFC 7432 Section 7.2).
#[tokio::test]
async fn test_evpn_reflect_replace_withdraw() {
    let (_server, mut client_a, mut client_b) = setup_reflector().await;

    let routes = evpn_routes();
    client_a.send_raw(&announce(&routes)).await;
    assert_eq!(
        read_evpn_routes(&mut client_b, routes.len()).await,
        routes.iter().cloned().collect::<HashSet<_>>()
    );

    // A new VNI replaces the route.
    client_a.send_raw(&announce(&[mac_ip_route(200)])).await;
    assert_eq!(
        read_evpn_routes(&mut client_b, 1).await,
        HashSet::from([mac_ip_route(200)])
    );

    // A withdrawal with the label cleared still matches it.
    let withdraw = build_raw_update(&[], &[&attr_mp_unreach_evpn(&[mac_ip_route(0)])], &[], None);
    client_a.send_raw(&withdraw).await;
    let update = client_b.read_update().await;
    assert_eq!(update.evpn_withdrawn_list(), vec![mac_ip_route(0)]);
}

/// EVPN routes with a malformed or missing attribute are withdrawn, and the
/// session stays up (RFC 7606 Section 3, RFC 9012 Section 13).
#[tokio::test]
async fn test_evpn_treat_as_withdraw() {
    let (_server, mut client_a, mut client_b) = setup_reflector().await;
    let routes = evpn_routes();
    let mp_reach = attr_mp_reach_evpn(VTEP_A, &routes);

    let cases = [
        (
            "MED of 3 octets",
            announce_with(
                &routes,
                &build_attr_bytes(
                    attr_flags::OPTIONAL,
                    attr_type_code::MULTI_EXIT_DISC,
                    3,
                    &[0, 0, 1],
                ),
            ),
        ),
        (
            "next hop 0.0.0.0",
            build_raw_update(
                &[],
                &[
                    &attr_origin_igp(),
                    &attr_as_path_empty(),
                    &attr_mp_reach_evpn(Ipv4Addr::UNSPECIFIED, &routes),
                ],
                &[],
                None,
            ),
        ),
        (
            "no ORIGIN",
            build_raw_update(&[], &[&attr_as_path_empty(), &mp_reach], &[], None),
        ),
        (
            "tunnel without an endpoint",
            announce_with(&routes, &attr_tunnel_encap(&VXLAN_NO_ENDPOINT)),
        ),
    ];
    client_a.send_raw(&announce(&routes)).await;
    read_evpn_routes(&mut client_b, routes.len()).await;
    for (name, malformed) in cases {
        client_a.send_raw(&malformed).await;
        let mut withdrawn = HashSet::new();
        while withdrawn.len() < routes.len() {
            let update = client_b.read_update().await;
            assert!(update.evpn_nlri_list().is_empty(), "{name}");
            withdrawn.extend(update.evpn_withdrawn_list().into_iter().map(route_key));
        }
        let want: HashSet<_> = routes.iter().cloned().map(route_key).collect();
        assert_eq!(withdrawn, want, "{name}");

        // The session is still up.
        client_a.send_raw(&announce(&routes)).await;
        read_evpn_routes(&mut client_b, routes.len()).await;
    }
}

/// A tunnel without an endpoint is removed from an EVPN route that has a valid
/// one too (RFC 9012 Section 13).
#[tokio::test]
async fn test_evpn_invalid_tunnel_removed() {
    let (_server, mut client_a, mut client_b) = setup_reflector().await;

    // VXLAN to 10.0.0.2
    let valid = [0, 8, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 2];
    let tunnels = [&VXLAN_NO_ENDPOINT[..], &valid].concat();
    client_a
        .send_raw(&announce_with(
            &[mac_ip_route(100)],
            &attr_tunnel_encap(&tunnels),
        ))
        .await;

    let update = client_b.read_update().await;
    assert_eq!(update.evpn_nlri_list(), vec![mac_ip_route(100)]);
    assert_eq!(update.tunnel_encap().unwrap().to_bytes(), valid);
}
