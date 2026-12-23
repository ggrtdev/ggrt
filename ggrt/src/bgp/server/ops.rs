// Copyright 2026 bgpgg Authors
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

use super::config::apply_config;
use super::metrics::MetricsSnapshot;
use super::{BgpServer, BmpPeerStats, Error};
use crate::bgp::policy::PolicyContext;
use crate::bgp::table::RouteKey;
use crate::conf::bgp::BgpConfig;
use crate::telemetry::MetricRecord;
use std::net::IpAddr;
use tokio::sync::oneshot;

/// Ops from our own tasks.
pub(crate) enum ServerOp {
    /// Query BMP statistics for all established peers
    GetBmpStatistics {
        response: oneshot::Sender<Vec<BmpPeerStats>>,
    },
    /// Query server-owned gauges for a Prometheus scrape
    GetMetricsSnapshot {
        response: oneshot::Sender<MetricsSnapshot>,
    },
    /// Apply a checked config that is saved.
    ApplyConfig {
        config: Box<BgpConfig>,
        policy_ctx: PolicyContext,
        response: oneshot::Sender<Result<(), Error>>,
    },
    /// Start a peer if it's stopped.
    StartPeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    /// Remove a local route that isn't in the config.
    RemoveLocalRoute {
        key: Box<RouteKey>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    /// A metric for the server to emit.
    Metric(MetricRecord),
}

impl BgpServer {
    pub(crate) async fn handle_server_op(&mut self, op: ServerOp) {
        match op {
            ServerOp::GetBmpStatistics { response } => {
                self.handle_get_bmp_statistics(response);
            }
            ServerOp::GetMetricsSnapshot { response } => {
                let _ = response.send(self.collect_metrics_snapshot());
            }
            ServerOp::ApplyConfig {
                config,
                policy_ctx,
                response,
            } => {
                apply_config(self, *config, policy_ctx).await;
                let _ = response.send(Ok(()));
            }
            ServerOp::StartPeer { addr, response } => {
                self.start_stopped_peer(addr);
                let _ = response.send(Ok(()));
            }
            ServerOp::RemoveLocalRoute { key, response } => {
                let delta = self.rib.remove_local_route(&key);
                self.apply_delta(delta).await;
                let _ = response.send(Ok(()));
            }
            ServerOp::Metric(record) => self.telemetry.emit(record),
        }
    }
}
