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

//! Load tests for RPKI updates.

use crate::generate_test_routes;
use crate::sender::SenderConnection;
use crate::utils::{
    announce, create_load_test_policies, establish_upstream_peers, BgpClient, BgpdProcess,
};
use ggrt::bgp::grpc::proto::{
    ActionsConfig, AddPolicyRequest, AddRpkiCacheRequest, ConditionsConfig, GetServerInfoRequest,
    RpkiValidation, SetPolicyAssignmentRequest, StatementConfig,
};
use ggrt::bgp::rpki::rtr::{
    CacheResponse, EndOfData, Ipv4Prefix, Message, ParseError, Serial, SerialNotify,
};
use ggrt::bgp::rpki::vrp::Vrp;
use ggrt::net::{IpNetwork, Ipv4Net};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

const BAD_ASN: u32 = 64999;

/// An RTR cache.
struct Cache {
    stream: TcpStream,
    serial: u32,
}

impl Cache {
    async fn read_message(&mut self) -> Message {
        let mut buf = vec![0u8; 4096];
        let mut filled = 0;
        loop {
            let read = self.stream.read(&mut buf[filled..]).await.unwrap();
            assert!(read > 0, "cache connection closed");
            filled += read;
            match Message::from_bytes(&buf[..filled]) {
                Ok((msg, _)) => return msg,
                Err(ParseError::TooShort { .. }) => continue,
                Err(err) => panic!("parse error: {err:?}"),
            }
        }
    }

    /// Send `vrps` in one response, announced or withdrawn.
    async fn send(&mut self, vrps: &[Vrp], announce: bool) {
        self.serial += 1;
        let mut messages = vec![Message::CacheResponse(CacheResponse { session_id: 1 })];
        messages.extend(vrps.iter().map(|vrp| {
            let IpNetwork::V4(prefix) = vrp.prefix else {
                panic!("v4 only")
            };
            Message::Ipv4Prefix(Ipv4Prefix {
                flags: announce as u8,
                prefix_length: prefix.prefix_length,
                max_length: vrp.max_length,
                prefix: prefix.addr,
                asn: vrp.origin_as,
            })
        }));
        messages.push(Message::EndOfData(EndOfData {
            session_id: 1,
            serial: Serial(self.serial),
            refresh_interval: 3600,
            retry_interval: 600,
            expire_interval: 7200,
        }));
        let bytes: Vec<u8> = messages.iter().flat_map(Message::serialize).collect();
        self.stream.write_all(&bytes).await.unwrap();
    }

    /// Notify, wait for the Serial Query, then send `vrps`.
    async fn update(&mut self, vrps: &[Vrp], announce: bool) {
        let notify = Message::SerialNotify(SerialNotify {
            session_id: 1,
            serial: Serial(self.serial + 1),
        });
        self.stream.write_all(&notify.serialize()).await.unwrap();
        let msg = self.read_message().await;
        assert!(matches!(msg, Message::SerialQuery(_)), "got {msg:?}");
        self.send(vrps, announce).await;
    }
}

/// Wait until bgpd has `count` paths. Returns how long that took.
async fn wait_paths(client: &mut BgpClient, count: u64) -> Duration {
    let start = Instant::now();
    loop {
        let info = client
            .get_server_info(GetServerInfoRequest {})
            .await
            .unwrap();
        if info.into_inner().num_paths == count {
            return start.elapsed();
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "waited for {count} paths"
        );
        sleep(Duration::from_millis(1)).await;
    }
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

/// A bgpd that rejects RPKI-invalid routes, with a cache and `peer_count`
/// upstream peers.
struct RpkiSetup {
    bgpd: BgpdProcess,
    client: BgpClient,
    cache: Cache,
    peers: Vec<SenderConnection>,
}

async fn setup_rpki(peer_count: usize) -> RpkiSetup {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let mut bgpd = BgpdProcess::spawn(65000, Ipv4Addr::new(1, 1, 1, 1))
        .await
        .unwrap();
    let mut client = bgpd.connect_grpc().await.unwrap();
    create_load_test_policies(&mut client).await;
    let reject_invalid = StatementConfig {
        conditions: Some(ConditionsConfig {
            rpki_validation: Some(RpkiValidation::RpkiInvalid.into()),
            ..Default::default()
        }),
        actions: Some(ActionsConfig {
            reject: Some(true),
            ..Default::default()
        }),
    };
    let accept = StatementConfig {
        conditions: None,
        actions: Some(ActionsConfig {
            accept: Some(true),
            ..Default::default()
        }),
    };
    client
        .add_policy(AddPolicyRequest {
            name: "rpki-filter".to_string(),
            statements: vec![reject_invalid, accept],
            default_action: None,
        })
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    client
        .add_rpki_cache(AddRpkiCacheRequest {
            addr: listener.local_addr().unwrap().to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    stream.set_nodelay(true).unwrap();
    let mut cache = Cache { stream, serial: 0 };
    let msg = cache.read_message().await;
    assert!(matches!(msg, Message::ResetQuery(_)), "got {msg:?}");
    let unused = Vrp {
        prefix: IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            prefix_length: 24,
        }),
        max_length: 24,
        origin_as: BAD_ASN,
    };
    cache.send(&[unused], true).await;

    let target = format!("127.0.0.1:{}", bgpd.bgp_port);
    let peers = establish_upstream_peers(&target, &mut client, peer_count).await;
    for peer in 0..peer_count {
        client
            .set_policy_assignment(SetPolicyAssignmentRequest {
                peer_addr: format!("127.0.0.{}", 1 + peer),
                afi: 1,
                safi: 1,
                direction: "import".to_string(),
                policy_names: vec!["rpki-filter".to_string()],
            })
            .await
            .unwrap();
    }

    RpkiSetup {
        bgpd,
        client,
        cache,
        peers,
    }
}

/// Each round announces its VRPs, which reject `invalid_count` of the
/// `path_count` paths, then withdraws them. Returns the median time of each step.
async fn time_updates(
    setup: &mut RpkiSetup,
    rounds: &[Vec<Vrp>],
    path_count: u64,
    invalid_count: u64,
) -> (Duration, Duration) {
    let mut invalidate = Vec::new();
    let mut revalidate = Vec::new();
    for vrps in rounds {
        let start = Instant::now();
        setup.cache.update(vrps, true).await;
        wait_paths(&mut setup.client, path_count - invalid_count).await;
        invalidate.push(start.elapsed());

        let start = Instant::now();
        setup.cache.update(vrps, false).await;
        wait_paths(&mut setup.client, path_count).await;
        revalidate.push(start.elapsed());
    }
    (median(invalidate), median(revalidate))
}

/// Times how long one VRP change takes to reject, then restore, a prefix's
/// routes when 4 peers each send 1M routes.
#[tokio::test]
async fn test_rpki_update_load() {
    const PEERS: usize = 4;
    const ROUTES: usize = 1_000_000;
    const UPDATES: usize = 20;

    let mut setup = setup_rpki(PEERS).await;
    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), ROUTES, 24);
    let path_count = (ROUTES * PEERS) as u64;
    let start = Instant::now();
    for peer in &mut setup.peers {
        announce(peer, &table).await;
    }
    wait_paths(&mut setup.client, path_count).await;
    let ingest = start.elapsed();

    let rounds: Vec<Vec<Vrp>> = table
        .iter()
        .step_by(ROUTES / UPDATES)
        .map(|&prefix| {
            vec![Vrp {
                prefix,
                max_length: prefix.prefix_len(),
                origin_as: BAD_ASN,
            }]
        })
        .collect();
    let (invalidate, revalidate) =
        time_updates(&mut setup, &rounds, path_count, PEERS as u64).await;

    println!(
        "RESULT peers={PEERS} routes={ROUTES} ingest={ingest:?} invalidate={invalidate:?} revalidate={revalidate:?}",
    );
    setup.bgpd.kill();
}

/// Times how long 20,000 VRPs on one prefix take to reject, then restore, the
/// 5,000 routes under it.
#[tokio::test]
async fn test_rpki_many_vrps_on_one_prefix_load() {
    const ROUTES: usize = 5_000;
    const VRPS: u32 = 20_000;
    const UPDATES: usize = 3;

    let mut setup = setup_rpki(1).await;
    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), ROUTES, 24);
    announce(&mut setup.peers[0], &table).await;
    let path_count = ROUTES as u64;
    wait_paths(&mut setup.client, path_count).await;

    let vrps: Vec<Vrp> = (0..VRPS)
        .map(|idx| Vrp {
            prefix: IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix_length: 8,
            }),
            max_length: 24,
            origin_as: 100_000 + idx,
        })
        .collect();
    let rounds = vec![vrps; UPDATES];
    let (invalidate, revalidate) = time_updates(&mut setup, &rounds, path_count, path_count).await;

    println!(
        "RESULT vrps={VRPS} routes={ROUTES} invalidate={invalidate:?} revalidate={revalidate:?}",
    );
    setup.bgpd.kill();
}
