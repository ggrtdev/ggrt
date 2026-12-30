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

//! Prometheus scrape endpoint. The listener task requests a
//! `MetricsSnapshot` from the server loop, fans out per-peer statistics
//! requests to the peer tasks, and renders text exposition format.
//! Identity (`instance`/`job`) is the scraper's job; no router_id label.

use super::metrics::{collect_peer_statistics, MetricsSnapshot, PeerMetricsSnapshot};
use super::{BgpServer, ServerOp};
use crate::bgp::metrics::{self, prometheus_name, snake_case};
use crate::bgp::peer::PeerStatistics;
use crate::bgp::wire::mp::AfiSafi;
use crate::conf::bgp::{BgpConfig, PrometheusConfig};
use crate::krib::KribStats;
use crate::telemetry::prometheus::{
    serve, ConnectionLimits, MetricFamily, MetricType, Sample, SampleValue,
};
use crate::telemetry::Histogram;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, info};

impl BgpServer {
    /// Spawn the scrape listener if `telemetry { prometheus { ... } }` is
    /// configured.
    pub(crate) fn init_configured_prometheus(&mut self) {
        self.start_prometheus(prometheus_config(&self.config));
    }

    /// Restart the listener if its config changed or it died. A bind
    /// failure is logged, and the next commit retries.
    pub(crate) fn reconfigure_prometheus(&mut self, new: &BgpConfig) {
        let new_config = prometheus_config(new);
        let old_config = self.prometheus_listener.as_ref().map(|(config, _)| config);
        let listener_dead = self
            .prometheus_listener
            .as_ref()
            .is_some_and(|(_, task)| task.is_finished());
        if old_config == new_config.as_ref() && !listener_dead {
            return;
        }
        if let Some((config, task)) = self.prometheus_listener.take() {
            task.abort();
            info!(addr = %config.listen, "prometheus endpoint stopped");
        }
        self.start_prometheus(new_config);
    }

    /// Spawn the scrape listener. An invalid listen address logs an error
    /// and skips.
    fn start_prometheus(&mut self, config: Option<PrometheusConfig>) {
        let Some(config) = config else {
            return;
        };
        let Ok(addr) = config.listen.parse::<SocketAddr>() else {
            error!(addr = %config.listen, "invalid prometheus listen address in config");
            return;
        };
        let limits = ConnectionLimits {
            max_connections: config.max_connections,
            header_timeout: Duration::from_secs(config.idle_timeout),
            max_age: Duration::from_secs(config.max_connection_age),
        };
        let task = tokio::spawn(run_listener(addr, limits, self.server_ops.tx.clone()));
        self.prometheus_listener = Some((config, task));
        info!(%addr, "prometheus endpoint configured");
    }
}

fn prometheus_config(config: &BgpConfig) -> Option<PrometheusConfig> {
    config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.prometheus.clone())
}

/// Listener task body: bind and serve scrapes until aborted.
async fn run_listener(
    addr: SocketAddr,
    limits: ConnectionLimits,
    server_op_tx: mpsc::UnboundedSender<ServerOp>,
) {
    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(e) => {
            error!(%addr, error = %e, "failed to bind prometheus listener");
            return;
        }
    };
    serve(
        listener,
        move || {
            let server_op_tx = server_op_tx.clone();
            async move { scrape(&server_op_tx).await }
        },
        limits,
    )
    .await;
}

/// One scrape: snapshot from the server loop, then per-peer statistics
/// fan-out. None (-> 503) when the server is gone.
async fn scrape(server_op_tx: &mpsc::UnboundedSender<ServerOp>) -> Option<Vec<MetricFamily>> {
    let (tx, rx) = oneshot::channel();
    server_op_tx
        .send(ServerOp::GetMetricsSnapshot { response: tx })
        .ok()?;
    let snapshot = rx.await.ok()?;
    let stats = collect_peer_statistics(&snapshot.peers).await;
    let krib = snapshot.krib.stats().await;
    Some(build_families(&snapshot, &stats, krib.as_ref()))
}

fn peer_label(peer_ip: &IpAddr) -> (String, String) {
    ("peer".to_string(), peer_ip.to_string())
}

fn gauge(name: String, samples: Vec<Sample>) -> MetricFamily {
    MetricFamily {
        name,
        metric_type: MetricType::Gauge,
        samples,
    }
}

/// Map the snapshot and per-peer statistics to exposition families.
fn build_families(
    snapshot: &MetricsSnapshot,
    stats: &[(IpAddr, PeerStatistics)],
    krib: Option<&KribStats>,
) -> Vec<MetricFamily> {
    let mut families = vec![gauge(
        prometheus_name(metrics::PEER_COUNT),
        vec![Sample {
            labels: vec![],
            value: SampleValue::Number(snapshot.peer_total as f64),
        }],
    )];

    families.push(gauge(
        prometheus_name(metrics::SESSION_STATE),
        snapshot
            .peers
            .iter()
            .map(|peer| Sample {
                labels: vec![peer_label(&peer.peer_ip)],
                value: SampleValue::Number(peer.state.code() as f64),
            })
            .collect(),
    ));

    families.push(gauge(
        prometheus_name(metrics::SESSION_UPTIME_SECONDS),
        snapshot
            .peers
            .iter()
            .filter_map(|peer| {
                peer.uptime_secs.map(|uptime| Sample {
                    labels: vec![peer_label(&peer.peer_ip)],
                    value: SampleValue::Number(uptime as f64),
                })
            })
            .collect(),
    ));

    families.push(gauge(
        prometheus_name(metrics::LOC_RIB_ROUTE_COUNT),
        snapshot
            .loc_rib_families
            .iter()
            .map(|(afi_safi, count)| Sample {
                labels: vec![("afi_safi".to_string(), afi_safi.to_string())],
                value: SampleValue::Number(*count as f64),
            })
            .collect(),
    ));

    let per_peer_total = |select: fn(&PeerMetricsSnapshot) -> usize| {
        snapshot
            .peers
            .iter()
            .map(|peer| Sample {
                labels: vec![peer_label(&peer.peer_ip)],
                value: SampleValue::Number(select(peer) as f64),
            })
            .collect::<Vec<_>>()
    };
    let per_peer_family = |select: fn(&PeerMetricsSnapshot) -> &Vec<(AfiSafi, usize)>| {
        snapshot
            .peers
            .iter()
            .flat_map(|peer| {
                select(peer).iter().map(|(afi_safi, count)| Sample {
                    labels: vec![
                        peer_label(&peer.peer_ip),
                        ("afi_safi".to_string(), afi_safi.to_string()),
                    ],
                    value: SampleValue::Number(*count as f64),
                })
            })
            .collect::<Vec<_>>()
    };

    families.push(gauge(
        prometheus_name(metrics::ADJ_RIB_IN_ROUTE_COUNT),
        per_peer_total(|peer| peer.adj_rib_in_total),
    ));
    families.push(gauge(
        prometheus_name(metrics::ADJ_RIB_IN_AFI_SAFI_ROUTE_COUNT),
        per_peer_family(|peer| &peer.adj_rib_in_families),
    ));
    let router_total = |select: fn(&PeerMetricsSnapshot) -> usize| {
        vec![Sample {
            labels: vec![],
            value: SampleValue::Number(snapshot.peers.iter().map(select).sum::<usize>() as f64),
        }]
    };
    families.push(gauge(
        prometheus_name(metrics::ADJ_RIB_IN_ROUTE_TOTAL_COUNT),
        router_total(|peer| peer.adj_rib_in_total),
    ));
    families.push(gauge(
        prometheus_name(metrics::ADJ_RIB_OUT_ROUTE_COUNT),
        per_peer_total(|peer| peer.adj_rib_out_total),
    ));
    families.push(gauge(
        prometheus_name(metrics::ADJ_RIB_OUT_AFI_SAFI_ROUTE_COUNT),
        per_peer_family(|peer| &peer.adj_rib_out_families),
    ));
    families.push(gauge(
        prometheus_name(metrics::ADJ_RIB_OUT_ROUTE_TOTAL_COUNT),
        router_total(|peer| peer.adj_rib_out_total),
    ));

    families.push(gauge(
        prometheus_name(metrics::PROCESS_MEMORY_BYTES),
        snapshot
            .rss_bytes
            .map(|rss| Sample {
                labels: vec![],
                value: SampleValue::Number(rss as f64),
            })
            .into_iter()
            .collect(),
    ));

    let message_samples = |select: fn(&PeerStatistics) -> [(&'static str, u64); 5]| {
        stats
            .iter()
            .flat_map(|(peer_ip, peer_stats)| {
                select(peer_stats).map(|(msg_type, count)| Sample {
                    labels: vec![
                        peer_label(peer_ip),
                        ("message_type".to_string(), msg_type.to_string()),
                    ],
                    value: SampleValue::Number(count as f64),
                })
            })
            .collect::<Vec<_>>()
    };
    families.push(MetricFamily {
        name: prometheus_name(metrics::MESSAGES_RECEIVED_TOTAL),
        metric_type: MetricType::Counter,
        samples: message_samples(|peer_stats| {
            [
                ("open", peer_stats.open_received),
                ("keepalive", peer_stats.keepalive_received),
                ("update", peer_stats.update_received),
                ("notification", peer_stats.notification_received),
                ("route_refresh", peer_stats.route_refresh_received),
            ]
        }),
    });
    families.push(MetricFamily {
        name: prometheus_name(metrics::MESSAGES_SENT_TOTAL),
        metric_type: MetricType::Counter,
        samples: message_samples(|peer_stats| {
            [
                ("open", peer_stats.open_sent),
                ("keepalive", peer_stats.keepalive_sent),
                ("update", peer_stats.update_sent),
                ("notification", peer_stats.notification_sent),
                ("route_refresh", peer_stats.route_refresh_sent),
            ]
        }),
    });

    if let Some(krib) = krib {
        families.extend(krib_families(krib));
    }

    families
}

fn krib_families(krib: &KribStats) -> Vec<MetricFamily> {
    let label = |key: &str, value: &str| (key.to_string(), snake_case(value));
    let number = |labels, value: f64| Sample {
        labels,
        value: SampleValue::Number(value),
    };
    let histogram = |labels, histogram: &Histogram| Sample {
        labels,
        value: SampleValue::Histogram(histogram.clone()),
    };
    let family = |name, metric_type, samples| MetricFamily {
        name: prometheus_name(name),
        metric_type,
        samples,
    };
    let KribStats {
        routes,
        nhs,
        counters,
    } = krib;

    let routes = routes.iter().map(|((family, state), count)| {
        let labels = vec![label("state", state), label("family", family.name())];
        number(labels, *count as f64)
    });
    let nhs = nhs
        .iter()
        .map(|(state, count)| number(vec![label("state", state)], *count as f64));
    let write_failures = counters.write_failures.iter().map(|((op, reason), count)| {
        let labels = vec![label("op", op.name()), label("reason", reason)];
        number(labels, *count as f64)
    });
    let route_writes = counters
        .route_writes
        .iter()
        .map(|(op, count)| number(vec![label("op", op.name())], *count as f64));
    let kernel_writes = counters
        .kernel_writes
        .iter()
        .map(|(op, times)| histogram(vec![label("op", op.name())], times));
    let kernel_reads = counters
        .kernel_reads
        .iter()
        .map(|(read_type, times)| histogram(vec![label("type", read_type.name())], times));
    vec![
        family(
            metrics::KRIB_ROUTE_COUNT,
            MetricType::Gauge,
            routes.collect(),
        ),
        family(
            metrics::KRIB_NEXT_HOP_COUNT,
            MetricType::Gauge,
            nhs.collect(),
        ),
        family(
            metrics::KRIB_WRITE_FAILURES_TOTAL,
            MetricType::Counter,
            write_failures.collect(),
        ),
        family(
            metrics::KRIB_ROUTE_WRITES_TOTAL,
            MetricType::Counter,
            route_writes.collect(),
        ),
        family(
            metrics::KRIB_CONVERGENCE_MILLISECONDS,
            MetricType::Histogram,
            vec![histogram(vec![], &counters.convergence)],
        ),
        family(
            metrics::KRIB_OP_WAIT_MILLISECONDS,
            MetricType::Histogram,
            vec![histogram(vec![], &counters.op_wait)],
        ),
        family(
            metrics::KRIB_KERNEL_WRITE_MILLISECONDS,
            MetricType::Histogram,
            kernel_writes.collect(),
        ),
        family(
            metrics::KRIB_KERNEL_READ_MILLISECONDS,
            MetricType::Histogram,
            kernel_reads.collect(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::BgpState;
    use crate::bgp::wire::mp::{Afi, Safi};
    use std::collections::BTreeMap;

    use crate::krib::{KribClient, KribCounters, ReadType, RouteFamily, WriteOp};
    use crate::telemetry::prometheus::render;

    #[test]
    fn test_build_families() {
        let v4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let peer_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let snapshot = MetricsSnapshot {
            peer_total: 1,
            peers: vec![PeerMetricsSnapshot {
                peer_ip,
                state: BgpState::Established,
                uptime_secs: Some(30),
                adj_rib_in_total: 5,
                adj_rib_out_total: 2,
                adj_rib_in_families: vec![(v4, 5)],
                adj_rib_out_families: vec![(v4, 2)],
                peer_op_tx: None,
            }],
            loc_rib_families: vec![(v4, 5)],
            rss_bytes: Some(4096),
            krib: KribClient::disconnected(),
        };
        let stats = [(
            peer_ip,
            PeerStatistics {
                open_received: 1,
                keepalive_received: 3,
                update_received: 5,
                open_sent: 1,
                keepalive_sent: 4,
                ..Default::default()
            },
        )];

        assert_eq!(
            render(&build_families(&snapshot, &stats, None)),
            "\
# TYPE bgpgg_peer_count gauge
bgpgg_peer_count 1
# TYPE bgpgg_session_state gauge
bgpgg_session_state{peer=\"10.0.0.1\"} 6
# TYPE bgpgg_session_uptime_seconds gauge
bgpgg_session_uptime_seconds{peer=\"10.0.0.1\"} 30
# TYPE bgpgg_loc_rib_route_count gauge
bgpgg_loc_rib_route_count{afi_safi=\"IPv4/Unicast\"} 5
# TYPE bgpgg_adj_rib_in_route_count gauge
bgpgg_adj_rib_in_route_count{peer=\"10.0.0.1\"} 5
# TYPE bgpgg_adj_rib_in_afi_safi_route_count gauge
bgpgg_adj_rib_in_afi_safi_route_count{peer=\"10.0.0.1\",afi_safi=\"IPv4/Unicast\"} 5
# TYPE bgpgg_adj_rib_in_route_total_count gauge
bgpgg_adj_rib_in_route_total_count 5
# TYPE bgpgg_adj_rib_out_route_count gauge
bgpgg_adj_rib_out_route_count{peer=\"10.0.0.1\"} 2
# TYPE bgpgg_adj_rib_out_afi_safi_route_count gauge
bgpgg_adj_rib_out_afi_safi_route_count{peer=\"10.0.0.1\",afi_safi=\"IPv4/Unicast\"} 2
# TYPE bgpgg_adj_rib_out_route_total_count gauge
bgpgg_adj_rib_out_route_total_count 2
# TYPE bgpgg_process_memory_bytes gauge
bgpgg_process_memory_bytes 4096
# TYPE bgpgg_messages_received_total counter
bgpgg_messages_received_total{peer=\"10.0.0.1\",message_type=\"open\"} 1
bgpgg_messages_received_total{peer=\"10.0.0.1\",message_type=\"keepalive\"} 3
bgpgg_messages_received_total{peer=\"10.0.0.1\",message_type=\"update\"} 5
bgpgg_messages_received_total{peer=\"10.0.0.1\",message_type=\"notification\"} 0
bgpgg_messages_received_total{peer=\"10.0.0.1\",message_type=\"route_refresh\"} 0
# TYPE bgpgg_messages_sent_total counter
bgpgg_messages_sent_total{peer=\"10.0.0.1\",message_type=\"open\"} 1
bgpgg_messages_sent_total{peer=\"10.0.0.1\",message_type=\"keepalive\"} 4
bgpgg_messages_sent_total{peer=\"10.0.0.1\",message_type=\"update\"} 0
bgpgg_messages_sent_total{peer=\"10.0.0.1\",message_type=\"notification\"} 0
bgpgg_messages_sent_total{peer=\"10.0.0.1\",message_type=\"route_refresh\"} 0
"
        );
    }

    #[test]
    fn test_krib_families() {
        let millis = |millis: u64| {
            let mut histogram = Histogram::default();
            histogram.observe(Duration::from_millis(millis));
            histogram
        };
        let krib = KribStats {
            routes: BTreeMap::from([
                ((RouteFamily::Ipv4, "Installed"), 3),
                ((RouteFamily::Ipv6, "Failed"), 0),
            ]),
            nhs: BTreeMap::from([("Reachable", 2)]),
            counters: KribCounters {
                write_failures: BTreeMap::from([((WriteOp::DeleteRoute, "NotFound"), 1)]),
                route_writes: BTreeMap::from([(WriteOp::AddRoute, 4)]),
                convergence: millis(5),
                op_wait: millis(6),
                kernel_writes: BTreeMap::from([(WriteOp::WriteNextHopGroup, millis(7))]),
                kernel_reads: BTreeMap::from([(ReadType::Routes, millis(8))]),
            },
        };
        let rendered = render(&krib_families(&krib));
        // Buckets are tested with the renderer.
        let lines: Vec<&str> = rendered
            .lines()
            .filter(|line| !line.contains("_bucket"))
            .collect();
        assert_eq!(
            lines,
            [
                "# TYPE bgpgg_krib_route_count gauge",
                "bgpgg_krib_route_count{state=\"installed\",family=\"ipv4\"} 3",
                "bgpgg_krib_route_count{state=\"failed\",family=\"ipv6\"} 0",
                "# TYPE bgpgg_krib_next_hop_count gauge",
                "bgpgg_krib_next_hop_count{state=\"reachable\"} 2",
                "# TYPE bgpgg_krib_write_failures_total counter",
                "bgpgg_krib_write_failures_total{op=\"delete_route\",reason=\"not_found\"} 1",
                "# TYPE bgpgg_krib_route_writes_total counter",
                "bgpgg_krib_route_writes_total{op=\"add_route\"} 4",
                "# TYPE bgpgg_krib_convergence_milliseconds histogram",
                "bgpgg_krib_convergence_milliseconds_sum 5",
                "bgpgg_krib_convergence_milliseconds_count 1",
                "# TYPE bgpgg_krib_op_wait_milliseconds histogram",
                "bgpgg_krib_op_wait_milliseconds_sum 6",
                "bgpgg_krib_op_wait_milliseconds_count 1",
                "# TYPE bgpgg_krib_kernel_write_milliseconds histogram",
                "bgpgg_krib_kernel_write_milliseconds_sum{op=\"write_next_hop_group\"} 7",
                "bgpgg_krib_kernel_write_milliseconds_count{op=\"write_next_hop_group\"} 1",
                "# TYPE bgpgg_krib_kernel_read_milliseconds histogram",
                "bgpgg_krib_kernel_read_milliseconds_sum{type=\"routes\"} 8",
                "bgpgg_krib_kernel_read_milliseconds_count{type=\"routes\"} 1",
            ]
        );
    }

    #[test]
    fn test_build_families_empty_server() {
        let snapshot = MetricsSnapshot {
            peer_total: 0,
            peers: vec![],
            loc_rib_families: vec![],
            rss_bytes: None,
            krib: KribClient::disconnected(),
        };
        let rendered = render(&build_families(&snapshot, &[], None));
        assert_eq!(
            rendered,
            "\
# TYPE bgpgg_peer_count gauge
bgpgg_peer_count 0
# TYPE bgpgg_adj_rib_in_route_total_count gauge
bgpgg_adj_rib_in_route_total_count 0
# TYPE bgpgg_adj_rib_out_route_total_count gauge
bgpgg_adj_rib_out_route_total_count 0
"
        );
    }
}
