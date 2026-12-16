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

//! Tests for connection collision detection per RFC 4271 Section 6.8.

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::BgpState;
use ggrt::bgp::metrics;
use ggrt::bgp::wire::msg::{read_bgp_message, BgpMessage, Message, PRE_OPEN_FORMAT};
#[cfg(target_os = "linux")]
use ggrt::bgp::wire::msg_notification::MessageHeaderError;
use ggrt::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use ggrt::conf::bgp::Asn;
use ggrt::conf::bgp::PeerConfig as BgpPeerConfig;
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;

/// Wait until the server emitted a collision metric for the fake peer.
/// The collision FSM has no externally visible state transitions while a
/// candidate is held, so tests synchronize on these events.
async fn poll_collision_event(server: &TestServer, name: &str) {
    assert_metric(server, name, &[("Peer", "127.0.0.3")], &[]).await;
}

/// Assert the server closed the connection that lost a collision with Cease 6/7
/// (RFC 4271 Section 6.8, RFC 4486 Section 4).
async fn assert_closed_by_collision(loser: &mut FakePeer) {
    let notif = loser.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution)
    );
    assert_conn_closed(loser.stream.as_mut().unwrap()).await;
}

/// Read the server's OPEN, which must arrive before any timer runs out.
#[cfg(target_os = "linux")]
async fn read_open_soon(peer: &mut FakePeer) {
    timeout(Duration::from_secs(30), peer.read_open())
        .await
        .expect("no OPEN on the connection");
}

/// Start a server that dials the FakePeer and bring the dialed connection to
/// OpenConfirm, then open an inbound connection from the same peer. Returns
/// (fake, server, candidate) once the server holds the inbound connection as
/// a collision candidate.
async fn setup_openconfirm_collision(
    server_bgp_id: Ipv4Addr,
    delay_open_time_secs: Option<u64>,
) -> (FakePeer, TestServer, FakePeer) {
    let mut peer = FakePeer::new("127.0.0.3:0", 65002).await;

    let mut config = bgp_config(65001, "127.0.0.1:0", server_bgp_id, 300);
    config
        .insert_peer(BgpPeerConfig {
            addr: Some("127.0.0.3".parse().unwrap()),
            port: peer.port(),
            delay_open_time_secs,
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    peer.accept().await;
    peer.send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300).await;
    peer.read_open().await;
    peer.read_keepalive().await;
    poll_peer_state(&server, BgpState::OpenConfirm).await;

    let candidate = peer.connect_again(&server).await;
    poll_collision_event(&server, metrics::COLLISION_DETECTED_COUNT).await;

    (peer, server, candidate)
}

/// RFC 4271 Section 6.8: an OPEN on a new connection is checked against the
/// connection in OpenConfirm. The higher BGP ID's connection survives, and
/// the loser is closed with Cease 6/7.
#[tokio::test]
async fn test_collision_in_openconfirm() {
    for server_wins in [true, false] {
        // The fake peer's BGP ID is 3.3.3.3.
        let server_bgp_id = if server_wins {
            Ipv4Addr::new(9, 9, 9, 9)
        } else {
            Ipv4Addr::new(1, 1, 1, 1)
        };
        let (mut peer, server, mut candidate) =
            setup_openconfirm_collision(server_bgp_id, None).await;
        candidate
            .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
            .await;

        if server_wins {
            // The dialed connection keeps the session.
            assert_closed_by_collision(&mut candidate).await;
            peer.send_keepalive().await;
            poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
        } else {
            // The peer's connection wins: the dialed one gets Cease 6/7 and
            // the handshake runs again on the candidate.
            assert_closed_by_collision(&mut peer).await;
            candidate.read_open().await;
            candidate.read_keepalive().await;
            candidate.send_keepalive().await;
            poll_peers(&server, vec![candidate.to_peer(BgpState::Established)]).await;
        }
    }
}

/// The peer's BGP ID is higher: in OpenConfirm, it closes the dialed connection
/// with Cease 6/7 and sends its OPEN on its own connection right away. The
/// server continues there, also with DelayOpen.
#[tokio::test]
async fn test_openconfirm_collision_peer_closes_dialed() {
    for delay_open_time_secs in [None, Some(60)] {
        let (mut peer, server, mut candidate) =
            setup_openconfirm_collision(Ipv4Addr::new(1, 1, 1, 1), delay_open_time_secs).await;

        let notif = NotificationMessage::new(
            BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution),
            vec![],
        );
        peer.send_raw(&notif.serialize()).await;
        candidate
            .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
            .await;

        candidate.read_open().await;
        candidate.read_keepalive().await;
        candidate.send_keepalive().await;
        poll_peers(&server, vec![candidate.to_peer(BgpState::Established)]).await;
    }
}

/// RFC 4271 Section 6.8: when the dialed connection reaches Established before the
/// candidate's OPEN arrives, the candidate collides with an Established
/// session and is closed with Cease 6/7.
#[tokio::test]
async fn test_openconfirm_candidate_closed_on_established() {
    let (mut peer, server, mut candidate) =
        setup_openconfirm_collision(Ipv4Addr::new(1, 1, 1, 1), None).await;

    peer.send_keepalive().await;
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
    assert_closed_by_collision(&mut candidate).await;
}

/// The peer's connection is stuck in OpenSent or OpenConfirm and the peer
/// connects again: the stuck one gets a Cease and the session moves to the
/// new one (RFC 4271 Section 8.2.2). Routes kept for a graceful restart stay.
#[tokio::test]
async fn test_new_connection_replaces_stuck_one() {
    // (state the connection is stuck in, silent connections before the live
    // one)
    let cases = [
        (BgpState::OpenSent, 0),
        (BgpState::OpenConfirm, 0),
        (BgpState::OpenSent, 1),
    ];
    for (stuck_in, silent_count) in cases {
        let server = setup_server_with_passive_peer().await;

        // A GR session with one route, then the peer drops it.
        let mut peer = FakePeer::connect(None, &server).await;
        peer.asn = 65002;
        gr_handshake(&mut peer, &server).await;
        peer.send_raw(&build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_2byte(vec![65002]),
                &attr_nh(Ipv4Addr::new(192, 168, 1, 1)),
            ],
            &[24, 10, 1, 0],
            None,
        ))
        .await;
        poll_until(|| has_route(&server, "10.1.0.0/24"), "route learned").await;
        drop(peer.stream.take());
        poll_peer_not_established(&server, "127.0.0.1").await;

        // The peer's next connection stops answering.
        let mut stuck = peer.connect_again(&server).await;
        stuck.read_open().await;
        if stuck_in == BgpState::OpenConfirm {
            stuck
                .send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 300, 120, true)
                .await;
        }
        poll_peer_state(&server, stuck_in).await;

        // More connections that never send anything.
        let mut silent = Vec::new();
        for _ in 0..silent_count {
            silent.push(peer.connect_again(&server).await);
        }

        // The last connection completes the handshake.
        let mut live = peer.connect_again(&server).await;
        live.send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 300, 120, true)
            .await;
        live.send_keepalive().await;
        live.read_open().await;
        live.read_keepalive().await;
        poll_peer_state(&server, BgpState::Established).await;

        let notif = stuck.read_notification().await;
        assert_eq!(
            notif.error(),
            &BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution),
            "{stuck_in:?}"
        );
        for mut conn in silent {
            assert_conn_closed(conn.stream.as_mut().unwrap()).await;
        }
        assert!(
            has_route(&server, "10.1.0.0/24").await,
            "{stuck_in:?}: route kept"
        );
    }
}

/// The peer connects again, but its first connection reaches Established:
/// the new connection is closed.
#[tokio::test]
async fn test_new_connection_closed_after_established() {
    let server = setup_server_with_passive_peer().await;
    let mut earlier = FakePeer::connect(None, &server).await;
    earlier.asn = 65002;
    earlier.read_open().await;
    poll_peer_state(&server, BgpState::OpenSent).await;

    // A new connection, held while the first is still in OpenSent.
    let mut reconnect = earlier.connect_again(&server).await;
    poll_while(
        || async {
            server
                .client
                .get_peers()
                .await
                .is_ok_and(|peers| peers[0].state == BgpState::OpenSent as i32)
        },
        Duration::from_millis(500),
        "peer left OpenSent",
    )
    .await;
    // The first connection completes the handshake.
    earlier
        .send_open(65002, Ipv4Addr::new(2, 2, 2, 2), 300)
        .await;
    earlier.send_keepalive().await;
    earlier.read_keepalive().await;
    poll_peer_state(&server, BgpState::Established).await;

    // An OPEN on the new connection now gets it closed.
    reconnect
        .send_open(65002, Ipv4Addr::new(2, 2, 2, 2), 300)
        .await;
    assert_conn_closed(reconnect.stream.as_mut().unwrap()).await;
    poll_peer_state(&server, BgpState::Established).await;
}

/// The peer connects again while a collision is held: the newer connection
/// replaces the held one, and the collision resolves between it and our dial.
#[tokio::test]
async fn test_newer_connection_replaces_held_collision() {
    // (server BGP ID, our dial goes silent and the newer connection wins)
    let cases = [
        (Ipv4Addr::new(1, 1, 1, 1), true),
        (Ipv4Addr::new(9, 9, 9, 9), false),
    ];
    for (server_bgp_id, newer_wins) in cases {
        let (dialed, server, mut silent) = setup_collision(server_bgp_id, None).await;

        let newer = dialed.connect_again(&server).await;
        assert_conn_closed(silent.stream.as_mut().unwrap()).await;

        let (mut winner, mut loser) = if newer_wins {
            (newer, dialed)
        } else {
            (dialed, newer)
        };
        winner
            .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
            .await;
        if newer_wins {
            let notif = loser.read_notification().await;
            assert_eq!(
                notif.error(),
                &BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution)
            );
            winner.read_open().await;
        } else {
            assert_closed_by_collision(&mut loser).await;
        }
        winner.read_keepalive().await;
        winner.send_keepalive().await;
        poll_peers(&server, vec![winner.to_peer(BgpState::Established)]).await;
    }
}

/// RFC 4271 6.8: Collision in Connect state - incoming wins scenario
/// Without the fix, incoming connection would be dropped and session would fail.
#[tokio::test]
async fn test_collision_connect_state() {
    // Peer listens, server connects with DelayOpen configured
    let mut peer = FakePeer::new("127.0.0.3:0", 65002).await;

    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    config
        .insert_peer(BgpPeerConfig {
            addr: Some("127.0.0.3".parse().unwrap()),
            port: peer.port(),
            delay_open_time_secs: Some(2),
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    // Accept outgoing connection - server is now in Connect waiting for DelayOpen timer
    peer.accept().await;

    // Verify peer is in Connect state (DelayOpen timer running, hasn't sent OPEN yet)
    poll_until_with_timeout(
        || async {
            let peers = server.client.get_peers().await.unwrap();
            peers.len() == 1 && peers[0].state == BgpState::Connect as i32
        },
        "Timeout waiting for Connect state",
        Duration::from_secs(1),
    )
    .await;

    // Collision: peer initiates incoming while server is in Connect with DelayOpen
    let mut incoming_peer = peer.connect_again(&server).await;

    // DelayOpen timer expires, server sends OPEN on outgoing connection
    peer.read_open().await;
    peer.send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300).await;

    // Server resolves collision: local(1.1.1.1) < remote(3.3.3.3) -> switch to incoming, drop outgoing
    // Outgoing connection gets closed (may or may not receive NOTIFICATION before close)

    // Complete handshake on incoming connection (the winner)
    incoming_peer.read_open().await;
    incoming_peer
        .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
        .await;
    incoming_peer.read_keepalive().await;
    incoming_peer.send_keepalive().await;

    // Verify session established on incoming connection
    // Without fix: incoming was dropped, this will timeout
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
}

/// The listener that a server's dial hangs on: its accept queue is full, so it
/// drops our SYNs.
#[cfg(target_os = "linux")]
struct StalledDial {
    listener: TcpListener,
    filler: TcpStream,
}

#[cfg(target_os = "linux")]
impl StalledDial {
    /// Free the accept queue, so that the dial completes on a SYN retransmit.
    async fn complete(self) -> TcpStream {
        let (queued, _) = self.listener.accept().await.unwrap();
        assert_eq!(
            queued.peer_addr().unwrap(),
            self.filler.local_addr().unwrap()
        );
        let (dialed, _) = timeout(Duration::from_secs(60), self.listener.accept())
            .await
            .expect("dial was cancelled")
            .unwrap();
        dialed
    }
}

/// Start a server in Connect (1.1.1.1) whose dial to the FakePeer's address is
/// stalled. It doesn't dial again during a test.
#[cfg(target_os = "linux")]
async fn setup_stalled_dial(peer_config: BgpPeerConfig) -> (FakePeer, TestServer, StalledDial) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.3:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let filler = TcpStream::connect(listen_addr).await.unwrap();

    let peer = FakePeer::new("127.0.0.3:0", 65002).await;
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    config.connect_retry_secs = 300;
    config
        .insert_peer(BgpPeerConfig {
            addr: Some("127.0.0.3".parse().unwrap()),
            port: listen_addr.port(),
            idle_hold_time_secs: Some(300),
            ..peer_config
        })
        .unwrap();
    let server = start_test_server(config).await;
    poll_peer_state(&server, BgpState::Connect).await;
    (peer, server, StalledDial { listener, filler })
}

/// RFC 4271 Sections 8.2.2 and 6.8: a connection from the peer while our dial
/// is stalled gets our OPEN at once. When the dial completes, the peer's OPEN
/// resolves the collision.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_collision_while_dialing() {
    // (remote BGP ID, our dial wins)
    let cases = [
        (Ipv4Addr::new(3, 3, 3, 3), false),
        (Ipv4Addr::new(0, 0, 0, 1), true),
    ];
    for (remote_id, dialed_wins) in cases {
        let (mut dialed, server, stalled) = setup_stalled_dial(BgpPeerConfig::default()).await;
        let mut accepted = dialed.connect_again(&server).await;
        read_open_soon(&mut accepted).await;

        dialed.stream = Some(stalled.complete().await);
        poll_collision_event(&server, metrics::COLLISION_DETECTED_COUNT).await;

        let (mut winner, mut loser) = if dialed_wins {
            (dialed, accepted)
        } else {
            (accepted, dialed)
        };
        winner.send_open(65002, remote_id, 300).await;
        assert_closed_by_collision(&mut loser).await;
        if dialed_wins {
            winner.read_open().await;
        }
        winner.read_keepalive().await;
        winner.send_keepalive().await;
        poll_peers(&server, vec![winner.to_peer(BgpState::Established)]).await;
    }
}

/// RFC 4271 Section 8.2.2: the session comes up on the peer's connection while
/// our dial stays stalled, also on the peer's second try and with DelayOpen.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_accept_while_dial_stalled() {
    // (DelayOpen, connections the peer closes first)
    for (delay_open_time_secs, closed_num) in [(None, 0), (None, 1), (Some(300), 0)] {
        let (peer, server, _stalled) = setup_stalled_dial(BgpPeerConfig {
            delay_open_time_secs,
            ..Default::default()
        })
        .await;
        for _ in 0..closed_num {
            drop(peer.connect_again(&server).await);
        }
        let mut accepted = peer.connect_again(&server).await;
        accepted
            .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
            .await;
        read_open_soon(&mut accepted).await;
        accepted.read_keepalive().await;
        accepted.send_keepalive().await;
        poll_peers(&server, vec![accepted.to_peer(BgpState::Established)]).await;
    }
}

/// The peer connects again while our late dial is held: the newer connection
/// replaces the dialed one.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_newer_connection_replaces_held_dial() {
    let (peer, server, stalled) = setup_stalled_dial(BgpPeerConfig::default()).await;
    let mut accepted = peer.connect_again(&server).await;
    read_open_soon(&mut accepted).await;
    let mut dialed = stalled.complete().await;
    poll_collision_event(&server, metrics::COLLISION_DETECTED_COUNT).await;

    let _newer = peer.connect_again(&server).await;
    assert_conn_closed(&mut dialed).await;
    poll_collision_event(&server, metrics::COLLISION_CANDIDATE_DROPPED_COUNT).await;
}

/// Our dial goes on when the peer's connection is lost, and the session comes up
/// on it. A bad message header is answered with a NOTIFICATION first, but before
/// our OPEN only with send-notification-without-open (RFC 4271 Section 8.2.2).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_accepted_lost_while_dialing() {
    let cease = build_raw_notification(6, 7, &[], None);
    let bad_header = build_raw_message([0; 16], None, 4, &[]);
    // (DelayOpen, send-notification-without-open, sent before the close, we
    // answer with a NOTIFICATION)
    let cases: [(Option<u64>, bool, &[u8], bool); 7] = [
        (None, false, &[], false),
        (None, false, &cease, false),
        (None, false, &bad_header, true),
        (Some(2), false, &[], false),
        (Some(2), false, &cease, false),
        (Some(2), false, &bad_header, false),
        (Some(2), true, &bad_header, true),
    ];
    for (delay_open_time_secs, send_notification_without_open, last_msg, notified) in cases {
        let (mut peer, server, stalled) = setup_stalled_dial(BgpPeerConfig {
            delay_open_time_secs,
            send_notification_without_open,
            ..Default::default()
        })
        .await;
        // The second connection may arrive before the first one is lost.
        let mut first = peer.connect_again(&server).await;
        let second = peer.connect_again(&server).await;
        first.send_raw(last_msg).await;
        if notified {
            if delay_open_time_secs.is_none() {
                read_open_soon(&mut first).await;
            }
            assert_eq!(
                first.read_notification().await.error(),
                &BgpError::MessageHeaderError(MessageHeaderError::ConnectionNotSynchronized)
            );
        } else if last_msg == bad_header {
            assert_closed_without_notification(first.stream.as_mut().unwrap()).await;
        }
        drop(first);
        drop(second);

        peer.stream = Some(stalled.complete().await);
        read_open_soon(&mut peer).await;
        peer.send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300).await;
        peer.read_keepalive().await;
        peer.send_keepalive().await;
        poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
    }
}

/// RFC 4271 6.8: the peer's first OPEN resolves the collision; higher BGP ID
/// wins. The OPEN is sent on the candidate connection: on the dialed one it
/// could arrive before the candidate is held, leaving no collision to resolve.
#[tokio::test]
async fn test_collision_resolution() {
    let test_cases = vec![
        // (server_bgp_id, peer_bgp_id, outgoing_wins)
        (Ipv4Addr::new(2, 2, 2, 2), Ipv4Addr::new(1, 1, 1, 1), true), // outgoing wins
        (Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(3, 3, 3, 3), false), // incoming wins
    ];

    for (server_bgp_id, peer_bgp_id, outgoing_wins) in test_cases {
        // Peer listens at 127.0.0.3, server will connect to it
        let mut peer = FakePeer::new("127.0.0.3:0", 65002).await;

        let mut config = bgp_config(65001, "127.0.0.1:0", server_bgp_id, 300);
        config
            .insert_peer(BgpPeerConfig {
                addr: Some("127.0.0.3".parse().unwrap()),
                port: peer.port(),
                ..Default::default()
            })
            .unwrap();
        let server = start_test_server(config).await;

        // Accept server's outbound connection and read its OPEN
        peer.accept().await;
        poll_peer_state(&server, BgpState::OpenSent).await;
        peer.read_open().await;

        // Candidate connection sends the OPEN that resolves the collision
        let mut incoming_peer = peer.connect_again(&server).await;
        incoming_peer.send_open(65002, peer_bgp_id, 300).await;

        if outgoing_wins {
            // Candidate loses and is closed with Cease 6/7; handshake
            // completes on the dialed connection
            assert_closed_by_collision(&mut incoming_peer).await;
            peer.send_open(65002, peer_bgp_id, 300).await;
            peer.send_keepalive().await;
            peer.read_keepalive().await;
        } else {
            // Candidate wins - dialed connection gets Cease, server promotes
            // the candidate and sends OPEN on it
            let notif = peer.read_notification().await;
            assert_eq!(
                notif.error(),
                &BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution)
            );
            incoming_peer.read_open().await;
            incoming_peer.read_keepalive().await;
            incoming_peer.send_keepalive().await;
        }

        poll_peer_state(&server, BgpState::Established).await;
    }
}

/// The collision candidate is promoted when the dialed connection dies before
/// resolution: the task adopts the accepted connection and sends OPEN on it.
#[tokio::test]
async fn test_collision_candidate_promotion_on_primary_disconnect() {
    // FakePeer listens, server will connect outgoing
    let mut peer = FakePeer::new("127.0.0.3:0", 65002).await;

    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    config
        .insert_peer(BgpPeerConfig {
            addr: Some("127.0.0.3".parse().unwrap()),
            port: peer.port(),
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    // Accept server's outgoing connection
    peer.accept().await;
    poll_peer_state(&server, BgpState::OpenSent).await;

    // FakePeer initiates incoming connection - becomes collision candidate
    let mut incoming_peer = peer.connect_again(&server).await;

    // Kill the dialed connection - the candidate takes over
    drop(peer);

    // Server sends OPEN on the promoted connection
    incoming_peer.read_open().await;
    incoming_peer
        .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
        .await;
    incoming_peer.read_keepalive().await;
    incoming_peer.send_keepalive().await;

    // Verify session established via promoted candidate
    poll_peers(&server, vec![incoming_peer.to_peer(BgpState::Established)]).await;
}

/// After the accepted connection wins a collision and later drops, the peer
/// task returns to Idle and re-dials, re-establishing the session.
#[tokio::test]
async fn test_reconnect_after_winner_drops() {
    let mut peer = FakePeer::new("127.0.0.3:0", 65002).await;

    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    config
        .insert_peer(BgpPeerConfig {
            addr: Some("127.0.0.3".parse().unwrap()),
            port: peer.port(),
            idle_hold_time_secs: Some(0),
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    // Collision: server dials (OpenSent), incoming candidate's OPEN wins.
    peer.accept().await;
    peer.read_open().await;
    let mut winner = peer.connect_again(&server).await;
    winner
        .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
        .await;
    // Drain the Cease on the losing dialed connection.
    let _ = peer.read_notification().await;
    winner.read_open().await;
    winner.read_keepalive().await;
    winner.send_keepalive().await;
    poll_peers(&server, vec![winner.to_peer(BgpState::Established)]).await;

    // The winner drops: the task goes Idle and re-dials immediately
    // (idle_hold_time 0).
    drop(winner);
    peer.accept().await;
    peer.read_open().await;
    peer.send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300).await;
    peer.read_keepalive().await;
    peer.send_keepalive().await;
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
}

/// One owner per peer: once a session is Established, the task never dials, so
/// active-active peering converges and stays stable with no further Ceases.
/// ConnectRetry is 1s so a regression that re-dials while Established (the
/// original churn bug) fires well inside the 3s stability window.
#[tokio::test]
async fn test_active_active_stable_after_convergence() {
    let mut config1 = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 90);
    config1.connect_retry_secs = 1;
    let mut config2 = bgp_config(65002, "127.0.0.2:0", Ipv4Addr::new(2, 2, 2, 2), 90);
    config2.connect_retry_secs = 1;
    let [server1, server2] = chain_servers(
        [
            start_test_server(config1).await,
            start_test_server(config2).await,
        ],
        PeerConfig::default(),
    )
    .await;

    let stats_before = server1
        .client
        .get_peer(server2.addr.to_string())
        .await
        .unwrap()
        .1
        .unwrap();

    poll_while(
        || async {
            verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await
                && verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await
        },
        Duration::from_secs(3),
        "active-active session flapped after convergence",
    )
    .await;

    // No NOTIFICATION exchanged after convergence
    let stats_after = server1
        .client
        .get_peer(server2.addr.to_string())
        .await
        .unwrap()
        .1
        .unwrap();
    assert_eq!(
        stats_before.notification_sent, stats_after.notification_sent,
        "NOTIFICATION sent after convergence"
    );
    assert_eq!(
        stats_before.notification_received, stats_after.notification_received,
        "NOTIFICATION received after convergence"
    );
}

/// RFC 4271 8.2.2: a peer we hold in Idle (admin down) has its inbound
/// connections refused with Cease/Connection Rejected (RFC 4486 Section 4).
#[tokio::test]
async fn test_idle_peer_refuses_inbound() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    config
        .insert_peer(BgpPeerConfig {
            addr: Some("127.0.0.1".parse().unwrap()),
            admin_down: true,
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    let mut fake_peer = FakePeer::connect(None, &server).await;
    let notif = fake_peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::Cease(CeaseSubcode::ConnectionRejected)
    );
    let mut stream = fake_peer.stream.unwrap();
    assert_conn_closed(&mut stream).await;

    // Peer stays Idle
    let peers = server.client.get_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].state, BgpState::Idle as i32);
}

/// Start a server that dials the FakePeer, accept the dial, and hold an
/// inbound collision candidate. Returns (fake, server, candidate) with the
/// server in OpenSent and its OPEN already read off the dialed connection.
async fn setup_collision(
    server_bgp_id: Ipv4Addr,
    expected_asn: Option<u32>,
) -> (FakePeer, TestServer, FakePeer) {
    let mut peer = FakePeer::new("127.0.0.3:0", 65002).await;

    let mut config = bgp_config(65001, "127.0.0.1:0", server_bgp_id, 300);
    config
        .insert_peer(BgpPeerConfig {
            addr: Some("127.0.0.3".parse().unwrap()),
            port: peer.port(),
            asn: expected_asn.and_then(Asn::new),
            idle_hold_time_secs: Some(0),
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    peer.accept().await;
    poll_peer_state(&server, BgpState::OpenSent).await;
    peer.read_open().await;

    let candidate = peer.connect_again(&server).await;
    poll_collision_event(&server, metrics::COLLISION_DETECTED_COUNT).await;

    (peer, server, candidate)
}

/// A real peer sends OPEN on every connection it considers primary, so during
/// a collision the server can see OPENs on both connections in any order.
/// Either order must resolve to one session with the right winner.
#[tokio::test]
async fn test_collision_open_on_both_connections() {
    let cases = vec![
        // (name, server_bgp_id, dialed_open_first, server_wins)
        (
            "server wins, dialed first",
            Ipv4Addr::new(9, 9, 9, 9),
            true,
            true,
        ),
        (
            "server wins, candidate first",
            Ipv4Addr::new(9, 9, 9, 9),
            false,
            true,
        ),
        (
            "server loses, dialed first",
            Ipv4Addr::new(1, 1, 1, 1),
            true,
            false,
        ),
        (
            "server loses, candidate first",
            Ipv4Addr::new(1, 1, 1, 1),
            false,
            false,
        ),
    ];

    for (name, server_bgp_id, dialed_first, server_wins) in cases {
        let (mut peer, server, mut candidate) = setup_collision(server_bgp_id, None).await;
        let fake_id = Ipv4Addr::new(3, 3, 3, 3);

        if dialed_first {
            peer.send_open(65002, fake_id, 300).await;
            candidate.send_open(65002, fake_id, 300).await;
        } else {
            candidate.send_open(65002, fake_id, 300).await;
            peer.send_open(65002, fake_id, 300).await;
        }

        if server_wins {
            // Candidate is closed with Cease 6/7; session completes on the
            // dialed connection.
            assert_closed_by_collision(&mut candidate).await;
            peer.read_keepalive().await;
            peer.send_keepalive().await;
            poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
        } else {
            // Dialed connection gets Cease; session completes on the
            // promoted candidate.
            let notif = peer.read_notification().await;
            assert_eq!(
                notif.error(),
                &BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution),
                "{}",
                name
            );
            candidate.read_open().await;
            candidate.read_keepalive().await;
            candidate.send_keepalive().await;
            poll_peers(&server, vec![candidate.to_peer(BgpState::Established)]).await;
        }
    }
}

/// A NOTIFICATION on the dialed connection during a collision promotes the
/// candidate instead of killing the whole peer.
#[tokio::test]
async fn test_collision_notification_on_dialed_promotes_candidate() {
    let (mut peer, server, mut candidate) = setup_collision(Ipv4Addr::new(1, 1, 1, 1), None).await;

    let notif = NotificationMessage::new(
        BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution),
        vec![],
    );
    peer.send_raw(&notif.serialize()).await;

    candidate.read_open().await;
    candidate
        .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
        .await;
    candidate.read_keepalive().await;
    candidate.send_keepalive().await;
    poll_peers(&server, vec![candidate.to_peer(BgpState::Established)]).await;
}

/// Junk on the candidate connection (non-OPEN message, malformed bytes, or
/// abrupt close) drops only the candidate; the dialed session completes.
#[tokio::test]
async fn test_collision_candidate_junk_dropped() {
    #[derive(Clone, Copy)]
    enum Junk {
        Keepalive,
        BadBytes,
        Close,
    }

    for junk in [Junk::Keepalive, Junk::BadBytes, Junk::Close] {
        let (mut peer, server, mut candidate) =
            setup_collision(Ipv4Addr::new(1, 1, 1, 1), None).await;

        match junk {
            Junk::Keepalive => {
                candidate.send_keepalive().await;
                assert_conn_closed(candidate.stream.as_mut().unwrap()).await;
            }
            Junk::BadBytes => {
                candidate.send_raw(&[0xAB; 19]).await;
                assert_conn_closed(candidate.stream.as_mut().unwrap()).await;
            }
            Junk::Close => {
                // No socket left to observe the close on (the other cases use
                // assert_conn_closed as their barrier), so wait until the server
                // has reaped the candidate before driving the dialed handshake.
                drop(candidate);
                poll_collision_event(&server, metrics::COLLISION_CANDIDATE_DROPPED_COUNT).await;
            }
        }

        peer.send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300).await;
        peer.read_keepalive().await;
        peer.send_keepalive().await;
        poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
    }
}

/// A candidate that wins the collision but fails OPEN validation (ASN
/// mismatch) gets a NOTIFICATION; the peer task recovers and re-dials.
#[tokio::test]
async fn test_collision_winner_fails_asn_validation() {
    let (mut peer, server, mut candidate) =
        setup_collision(Ipv4Addr::new(1, 1, 1, 1), Some(65002)).await;

    // Wrong ASN, but higher BGP ID: wins the collision, then fails validation.
    candidate
        .send_open(65003, Ipv4Addr::new(9, 9, 9, 9), 300)
        .await;

    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution)
    );

    candidate.read_open().await;
    let notif = candidate.read_notification().await;
    assert!(
        matches!(notif.error(), BgpError::OpenMessageError(_)),
        "expected OPEN message error, got {:?}",
        notif.error()
    );
    assert_conn_closed(candidate.stream.as_mut().unwrap()).await;

    // Peer task goes Idle and re-dials (idle_hold_time 0). Clean handshake
    // succeeds this time.
    peer.accept().await;
    peer.read_open().await;
    peer.send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300).await;
    peer.send_keepalive().await;
    peer.read_keepalive().await;
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
}

/// Collision while DelayOpen runs on the dialed connection: the candidate's
/// OPEN resolves it (dialed wins -> candidate closed with Cease), and a dialed
/// connection dying promotes the candidate under DelayOpen rules.
#[tokio::test]
async fn test_collision_delay_open() {
    for dialed_wins in [true, false] {
        let mut peer = FakePeer::new("127.0.0.3:0", 65002).await;

        let server_bgp_id = if dialed_wins {
            Ipv4Addr::new(9, 9, 9, 9)
        } else {
            Ipv4Addr::new(1, 1, 1, 1)
        };
        let mut config = bgp_config(65001, "127.0.0.1:0", server_bgp_id, 300);
        config
            .insert_peer(BgpPeerConfig {
                addr: Some("127.0.0.3".parse().unwrap()),
                port: peer.port(),
                delay_open_time_secs: Some(2),
                ..Default::default()
            })
            .unwrap();
        let server = start_test_server(config).await;

        // Server dials and sits in Connect with DelayOpen running. accept()
        // only proves the TCP handshake finished; wait until the peer task
        // registered the dialed connection, or the candidate would be
        // adopted as primary instead of held.
        peer.accept().await;
        assert_metric(
            &server,
            metrics::TCP_CONNECTION_COUNT,
            &[("Peer", "127.0.0.3"), ("Direction", "Dialed")],
            &[],
        )
        .await;
        let mut candidate = peer.connect_again(&server).await;
        poll_collision_event(&server, metrics::COLLISION_DETECTED_COUNT).await;

        if dialed_wins {
            // Candidate's OPEN loses; closed with Cease 6/7. DelayOpen
            // expires and the handshake completes on the dialed connection.
            candidate
                .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
                .await;
            assert_closed_by_collision(&mut candidate).await;
            peer.read_open().await;
            peer.send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300).await;
            peer.send_keepalive().await;
            peer.read_keepalive().await;
            poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
        } else {
            // Dialed connection dies during DelayOpen; candidate is promoted
            // with DelayOpen restarted. Its OPEN gets OPEN + KEEPALIVE back.
            drop(peer.stream.take());
            // Promotion runs connection_ready on the candidate, emitting the
            // accepted-connection metric: the only way one appears here.
            assert_metric(
                &server,
                metrics::TCP_CONNECTION_COUNT,
                &[("Peer", "127.0.0.3"), ("Direction", "Accepted")],
                &[],
            )
            .await;
            candidate
                .send_open(65002, Ipv4Addr::new(3, 3, 3, 3), 300)
                .await;
            candidate.read_open().await;
            candidate.read_keepalive().await;
            candidate.send_keepalive().await;
            poll_peers(&server, vec![candidate.to_peer(BgpState::Established)]).await;
        }
    }
}

/// Drain leftover session messages (KEEPALIVE, EOR) until EOF, asserting the
/// connection closes without a NOTIFICATION (GR route preservation).
async fn assert_closed_without_notification(stream: &mut tokio::net::TcpStream) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let msg =
            tokio::time::timeout_at(deadline, read_bgp_message(&mut *stream, PRE_OPEN_FORMAT))
                .await;
        match msg {
            Ok(Ok(BgpMessage::Notification(notif))) => {
                panic!("expected close without NOTIFICATION, got {:?}", notif)
            }
            Ok(Ok(_)) => continue,
            Ok(Err(_)) => return, // EOF or reset
            Err(_) => panic!("connection was not closed"),
        }
    }
}

/// Complete a GR handshake on the fake peer's current connection and wait
/// for Established.
async fn gr_handshake(fake: &mut FakePeer, server: &TestServer) {
    fake.read_open().await;
    fake.send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 300, 120, false)
        .await;
    fake.send_keepalive().await;
    fake.read_keepalive().await;
    poll_peer_state(server, BgpState::Established).await;
}

/// A new connection while Established with GR is adopted only after the peer
/// completes OPEN + KEEPALIVE on it. One that closes first, e.g. the losing
/// connection of a simultaneous dial arriving late, leaves the session alone.
#[tokio::test]
async fn test_gr_reconnect_candidate() {
    let server = setup_server_with_passive_peer().await;

    let mut fake = FakePeer::connect(None, &server).await;
    fake.asn = 65002;
    gr_handshake(&mut fake, &server).await;

    let cease = NotificationMessage::new(
        BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution),
        vec![],
    );
    // (name, send OPEN and then this NOTIFICATION; None closes before OPEN)
    let cases = [
        ("closed before OPEN", None),
        ("OPEN then collision Cease", Some(cease)),
    ];
    for (name, notif) in cases {
        let mut candidate = fake.connect_again(&server).await;
        candidate.read_open().await;
        if let Some(notif) = notif {
            candidate
                .send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 300, 120, false)
                .await;
            candidate.send_raw(&notif.serialize()).await;
            assert_conn_closed(candidate.stream.as_mut().unwrap()).await;
        }
        drop(candidate);
        poll_while(
            || async {
                server
                    .client
                    .get_peers()
                    .await
                    .is_ok_and(|peers| peers[0].state == BgpState::Established as i32)
            },
            Duration::from_secs(1),
            &format!("{name}: session left Established"),
        )
        .await;
    }

    // A real restart: the old session closes without NOTIFICATION.
    let mut restarted = fake.connect_again(&server).await;
    restarted.read_open().await;
    restarted
        .send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 300, 120, true)
        .await;
    restarted.send_keepalive().await;
    restarted.read_keepalive().await;
    let mut old = fake.stream.take().unwrap();
    assert_closed_without_notification(&mut old).await;
    poll_peer_state(&server, BgpState::Established).await;
}

/// A connection to another of our addresses belongs to another peering (RFC
/// 4271 Section 8.2.1). It is refused and the GR session stays. A peer with a
/// local-addr can't start a session there either.
#[tokio::test]
async fn test_connection_to_other_local_addr_refused() {
    // (listen-addr, local-addr)
    let cases = [
        ("0.0.0.0:0", Some("127.0.0.1")),
        ("[::]:0", Some("127.0.0.1")),
        ("0.0.0.0:0", None),
        ("[::]:0", None),
    ];
    for (listen_addr, local_addr) in cases {
        let name = format!("listen-addr {listen_addr}, local-addr {local_addr:?}");
        let mut config = bgp_config(65001, listen_addr, Ipv4Addr::new(1, 1, 1, 1), 300);
        config
            .insert_peer(BgpPeerConfig {
                addr: Some("127.0.0.1".parse().unwrap()),
                passive_mode: true,
                local_addr: local_addr.map(|addr| addr.parse().unwrap()),
                ..Default::default()
            })
            .unwrap();
        let mut server = start_test_server(config).await;

        if local_addr.is_some() {
            server.addr = "127.0.0.2".parse().unwrap();
            let mut other = FakePeer::connect(Some("127.0.0.1"), &server).await;
            assert_connection_rejected(&mut other, &name).await;
        }

        server.addr = "127.0.0.1".parse().unwrap();
        let mut fake = FakePeer::connect(Some("127.0.0.1"), &server).await;
        fake.asn = 65002;
        gr_handshake(&mut fake, &server).await;

        server.addr = "127.0.0.2".parse().unwrap();
        let mut other = fake.connect_again(&server).await;
        assert_connection_rejected(&mut other, &name).await;
        poll_peer_state(&server, BgpState::Established).await;

        // The peer restarts and connects to the session's address.
        server.addr = "127.0.0.1".parse().unwrap();
        let mut restarted = fake.connect_again(&server).await;
        gr_handshake(&mut restarted, &server).await;
        assert_closed_without_notification(fake.stream.as_mut().unwrap()).await;
    }
}

async fn assert_connection_rejected(peer: &mut FakePeer, name: &str) {
    let stream = peer.stream.as_mut().unwrap();
    let message = timeout(
        Duration::from_secs(5),
        read_bgp_message(stream, PRE_OPEN_FORMAT),
    )
    .await
    .unwrap_or_else(|_| panic!("{name}: no answer"));
    match message {
        Ok(BgpMessage::Notification(notif)) => assert_eq!(
            notif.error(),
            &BgpError::Cease(CeaseSubcode::ConnectionRejected),
            "{name}"
        ),
        other => panic!("{name}: expected a Cease, got {other:?}"),
    }
}
