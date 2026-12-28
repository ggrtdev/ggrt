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

use super::metrics::MetricsSnapshot;
use super::{BgpServer, BmpPeerStats};
use crate::telemetry::MetricRecord;
use tokio::sync::oneshot;

/// Ops from our own tasks.
pub enum ServerOp {
    /// Query BMP statistics for all established peers
    GetBmpStatistics {
        response: oneshot::Sender<Vec<BmpPeerStats>>,
    },
    /// Query server-owned gauges for a Prometheus scrape
    GetMetricsSnapshot {
        response: oneshot::Sender<MetricsSnapshot>,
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
            ServerOp::Metric(record) => self.telemetry.emit(record),
        }
    }
}
