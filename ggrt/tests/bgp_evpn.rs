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

use ggrt::bgp::grpc::proto::{
    evpn_nlri as proto_nlri, extended_community, route, ActionsConfig, AfiSafiConfig,
    ConditionsConfig, EvpnAttributes, EvpnNlri as ProtoEvpnNlri, ExtendedCommunity,
    ListRoutesRequest, Route, SessionConfig, StatementConfig,
};
use ggrt::bgp::wire::comm_ext::{from_encapsulation, from_two_octet_as, SUBTYPE_ROUTE_TARGET};
use ggrt::bgp::wire::evpn_nlri::{
    write_evpn_nlri_list, Esi, EvpnNlri, EvpnRoute, LabelField, MacAddr,
};
use ggrt::bgp::wire::msg_update::{attr_flags, attr_type_code, NextHopAddr};
use ggrt::bgp::wire::rd::RouteDistinguisher;
use ggrt::bgp::wire::tunnel::{Encapsulation, TunnelEncap, TunnelEndpoint, TunnelTlv, TunnelType};
use ggrt::conf::bgp::BgpConfig;
use ggrt::net::IpNetwork;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::slice;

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
        clients.push(connect_client(&server, &addr).await);
    }
    let client_b = clients.pop().unwrap();
    let client_a = clients.pop().unwrap();
    (server, client_a, client_b)
}

/// Connect to `server` from `addr` as an EVPN client.
async fn connect_client(server: &TestServer, addr: &str) -> FakePeer {
    let mp_evpn = vec![1, 4, AFI_L2VPN[0], AFI_L2VPN[1], 0, SAFI_EVPN];
    FakePeer::connect_and_handshake(
        Some(addr),
        server,
        65001,
        addr.parse().unwrap(),
        Some(vec![mp_evpn, build_capability_4byte_asn(65001)]),
    )
    .await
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

/// One route of each type, and a type 2 route with an L3 VNI.
fn evpn_routes() -> Vec<EvpnNlri> {
    let esi = Esi([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    vec![
        mac_ip_route(100),
        EvpnNlri {
            rd: rd(100),
            route: EvpnRoute::MacIp {
                esi,
                ethernet_tag: 0,
                mac: MacAddr([0x02, 0, 0, 0, 0, 0x02]),
                ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))),
                label1: LabelField(100),
                label2: Some(LabelField(5000)),
            },
        },
        EvpnNlri {
            rd: rd(300),
            route: EvpnRoute::EthernetAd {
                esi,
                ethernet_tag: 10,
                label: LabelField(300),
            },
        },
        EvpnNlri {
            rd: rd(300),
            route: EvpnRoute::EthernetSegment {
                esi,
                originator: IpAddr::V4(VTEP_A),
            },
        },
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

/// VXLAN tunnels on type 2 and type 5 routes (RFC 9012 Section 9.2.2): received
/// ones are reflected with the route's own VNI unchanged, and an export policy
/// attaches them by route type.
#[tokio::test]
async fn test_evpn_vxlan_tunnels() {
    let config = BgpConfig::from_conf_str(
        "service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:0
  tunnel vxlan-port {
    type vxlan
    udp-port 8472
  }
  tunnel plain-vxlan {
    type vxlan
  }
  tunnel gateway {
    type vxlan
    endpoint 10.0.0.9
    vn-id 6000
    mac 02:00:00:00:00:09
  }
  policy attach {
    statement received {
      match tunnel-color 10
      accept
    }
    statement macs {
      match evpn-route-type mac-ip
      set tunnel-encap vxlan-port,plain-vxlan
      accept
    }
    statement prefixes {
      match evpn-route-type ip-prefix
      set tunnel-encap gateway
      accept
    }
    default accept
  }
  peer client-a {
    addr 127.0.0.2
    remote-as 65001
    passive true
    rr-client true
    tunnel-encap-accept true
    family l2vpn evpn {}
  }
  peer client-b {
    addr 127.0.0.3
    remote-as 65001
    passive true
    rr-client true
    tunnel-encap-send true
    family l2vpn evpn {
      export policy attach
    }
  }
}
",
    )
    .unwrap();
    let server = start_test_server(config).await;
    let mut client_a = connect_client(&server, "127.0.0.2").await;
    let mut client_b = connect_client(&server, "127.0.0.3").await;

    let vxlan = |endpoint| TunnelTlv::new(TunnelType::Vxlan, endpoint);
    let endpoint = TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    let received = vxlan(endpoint.clone())
        .with_encapsulation(&Encapsulation::VirtualNetwork {
            vn_id: Some(7000),
            mac: None,
        })
        .with_color(10);
    let vxlan_port = vxlan(TunnelEndpoint::NextHop).with_udp_port(8472);
    let gateway = vxlan(endpoint).with_encapsulation(&Encapsulation::VirtualNetwork {
        vn_id: Some(6000),
        mac: Some([0x02, 0, 0, 0, 0, 0x09]),
    });
    let [mac_ip, _, _, _, multicast, ip_prefix] = evpn_routes().try_into().unwrap();
    let with_encap = ext_comms();
    let without_encap = with_encap[..1].to_vec();
    // (route, tunnel received, tunnel sent, ext communities sent)
    let cases = [
        (&mac_ip, Some(&received), Some(&received), &with_encap),
        (&ip_prefix, Some(&received), Some(&received), &with_encap),
        (&mac_ip, None, Some(&vxlan_port), &with_encap),
        (&ip_prefix, None, Some(&gateway), &without_encap),
        (&multicast, None, None, &with_encap),
    ];
    for (route, received, sent, sent_comms) in cases {
        let attr = received.map_or(vec![], |tunnel| {
            let tunnels = vec![tunnel.clone()];
            attr_tunnel_encap(&TunnelEncap { tunnels }.to_bytes())
        });
        client_a
            .send_raw(&announce_with(slice::from_ref(route), &attr))
            .await;
        let update = client_b.read_update().await;
        assert_eq!(update.evpn_nlri_list(), slice::from_ref(route));
        assert_eq!(
            update.tunnel_encap().map(|encap| encap.tunnels),
            sent.map(|tunnel| vec![tunnel.clone()]),
            "{route:?}, received {received:?}"
        );
        assert_eq!(
            update.ext_comms().as_ref(),
            Some(sent_comms),
            "{route:?}, received {received:?}"
        );
    }
}

/// gRPC lists each route by its type's key, and the fields outside the key with
/// the path (RFC 7432 Section 7, RFC 9136 Section 3.1).
#[tokio::test]
async fn test_evpn_list_routes() {
    let (server, mut client_a, mut client_b) = setup_reflector().await;
    let routes = evpn_routes();
    client_a.send_raw(&announce(&routes)).await;
    read_evpn_routes(&mut client_b, routes.len()).await;

    let esi: Vec<u8> = (0..10).collect();
    let mac = |last: u8| vec![0x02, 0, 0, 0, 0, last];
    let want = [
        (
            "65001:100",
            proto_nlri::Route::MacIp(proto_nlri::MacIp {
                ethernet_tag: 0,
                mac_address: mac(1),
                ip_address: Some("192.168.1.1".to_string()),
            }),
            EvpnAttributes {
                label: Some(100),
                esi: Some(vec![0; 10]),
                ..Default::default()
            },
        ),
        (
            "65001:100",
            proto_nlri::Route::MacIp(proto_nlri::MacIp {
                ethernet_tag: 0,
                mac_address: mac(2),
                ip_address: Some("192.168.1.2".to_string()),
            }),
            EvpnAttributes {
                label: Some(100),
                label2: Some(5000),
                esi: Some(esi.clone()),
                gateway: None,
            },
        ),
        (
            "65001:300",
            proto_nlri::Route::EthernetAd(proto_nlri::EthernetAd {
                esi: esi.clone(),
                ethernet_tag: 10,
            }),
            EvpnAttributes {
                label: Some(300),
                ..Default::default()
            },
        ),
        (
            "65001:300",
            proto_nlri::Route::EthernetSegment(proto_nlri::EthernetSegment {
                esi,
                originator: "10.0.0.2".to_string(),
            }),
            EvpnAttributes::default(),
        ),
        (
            "65001:100",
            proto_nlri::Route::InclusiveMulticast(proto_nlri::InclusiveMulticast {
                ethernet_tag: 0,
                originator: "10.0.0.2".to_string(),
            }),
            EvpnAttributes::default(),
        ),
        (
            "65001:200",
            proto_nlri::Route::IpPrefix(proto_nlri::IpPrefix {
                ethernet_tag: 0,
                prefix: "10.1.0.0/16".to_string(),
            }),
            EvpnAttributes {
                label: Some(5000),
                esi: Some(vec![0; 10]),
                gateway: Some("0.0.0.0".to_string()),
                ..Default::default()
            },
        ),
    ];
    let ext_comm = |community| ExtendedCommunity {
        community: Some(community),
    };
    let ext_comms = vec![
        ext_comm(extended_community::Community::TwoOctetAs(
            extended_community::TwoOctetAsSpecific {
                is_transitive: true,
                sub_type: SUBTYPE_ROUTE_TARGET.into(),
                asn: 65001,
                local_admin: 100,
            },
        )),
        ext_comm(extended_community::Community::Encapsulation(
            extended_community::Encapsulation {
                is_transitive: true,
                tunnel_type: TUNNEL_TYPE_VXLAN.into(),
            },
        )),
    ];
    let want: Vec<Route> = want
        .into_iter()
        .map(|(rd, route, evpn_attributes)| Route {
            key: Some(route::Key::EvpnNlri(Box::new(ProtoEvpnNlri {
                route_distinguisher: rd.to_string(),
                route: Some(route),
            }))),
            paths: vec![build_path(PathParams {
                next_hop: VTEP_A.to_string(),
                peer_addr: "127.0.0.2".to_string(),
                local_pref: Some(100),
                extended_communities: ext_comms.clone(),
                evpn_attributes: Some(evpn_attributes),
                ..Default::default()
            })],
        })
        .collect();
    poll_rib(&[(&server, want)]).await;
}

/// Import policies match EVPN routes by family, type, RD and VNI.
#[tokio::test]
async fn test_evpn_policy_match() {
    let (server, mut client_a, mut client_b) = setup_reflector().await;
    let routes = evpn_routes();
    client_a.send_raw(&announce(&routes)).await;
    read_evpn_routes(&mut client_b, routes.len()).await;

    let route_type = |name: &str| ConditionsConfig {
        evpn_route_type: Some(name.to_string()),
        ..Default::default()
    };
    let vni = |vni| ConditionsConfig {
        evpn_vni: Some(vni),
        ..Default::default()
    };
    // (conditions, types of the routes that match)
    let cases = [
        (route_type("ethernet-ad"), vec![1]),
        (route_type("mac-ip"), vec![2, 2]),
        (route_type("inclusive-multicast"), vec![3]),
        (route_type("ethernet-segment"), vec![4]),
        (route_type("ip-prefix"), vec![5]),
        (
            ConditionsConfig {
                route_distinguisher: Some("65001:100".to_string()),
                ..Default::default()
            },
            vec![2, 2, 3],
        ),
        (vni(100), vec![2, 2]),
        // The second label of a type 2 route counts too.
        (vni(5000), vec![2, 5]),
        (
            ConditionsConfig {
                evpn_vni: Some(5000),
                ..route_type("mac-ip")
            },
            vec![2],
        ),
        (
            ConditionsConfig {
                afi_safi: Some("l2vpn-evpn".to_string()),
                ..Default::default()
            },
            vec![1, 2, 2, 3, 4, 5],
        ),
    ];
    for (conditions, want) in cases {
        let decide = |accept: bool| {
            Some(ActionsConfig {
                accept: Some(accept),
                reject: Some(!accept),
                ..Default::default()
            })
        };
        let statements = vec![
            StatementConfig {
                conditions: Some(conditions.clone()),
                actions: decide(true),
            },
            StatementConfig {
                conditions: None,
                actions: decide(false),
            },
        ];
        server
            .client
            .add_policy("matching".to_string(), statements, None)
            .await
            .unwrap();
        server
            .client
            .set_policy_assignment(
                "127.0.0.2".to_string(),
                25,
                SAFI_EVPN.into(),
                "import".to_string(),
                vec!["matching".to_string()],
            )
            .await
            .unwrap();
        poll_until(
            || async { evpn_route_types(&server).await == want },
            &format!("Timeout waiting for the routes that match {conditions:?}"),
        )
        .await;
    }
}

/// Types of the server's EVPN routes, sorted.
async fn evpn_route_types(server: &TestServer) -> Vec<u8> {
    let request = ListRoutesRequest {
        afi: Some(25),
        safi: Some(SAFI_EVPN.into()),
        ..Default::default()
    };
    let routes = server.client.list_routes(request).await.unwrap();
    let mut types: Vec<u8> = routes
        .into_iter()
        .map(|listed| match listed.key {
            Some(route::Key::EvpnNlri(nlri)) => match nlri.route.unwrap() {
                proto_nlri::Route::EthernetAd(_) => 1,
                proto_nlri::Route::MacIp(_) => 2,
                proto_nlri::Route::InclusiveMulticast(_) => 3,
                proto_nlri::Route::EthernetSegment(_) => 4,
                proto_nlri::Route::IpPrefix(_) => 5,
            },
            key => panic!("expected an EVPN route, got {key:?}"),
        })
        .collect();
    types.sort();
    types
}
