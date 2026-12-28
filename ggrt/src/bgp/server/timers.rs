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

use super::ops_peer::{PeerEventBody, PeerEventSender};
use std::collections::HashMap;
use std::hash::Hash;
use std::time::Duration;
use tokio::task::JoinHandle;

/// Keyed timer map. Each key has at most one running timer that sends a
/// PeerEvent on expiry. Used for LLGR (RFC 9494) and enhanced RR (RFC 7313).
pub struct PeerEventTimers<K: Eq + Hash + Copy> {
    timers: HashMap<K, JoinHandle<()>>,
}

impl<K: Eq + Hash + Copy> Default for PeerEventTimers<K> {
    fn default() -> Self {
        Self {
            timers: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Copy> PeerEventTimers<K> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a timer that sends `body` after `duration_secs`.
    /// Cancels any existing timer for the same key first.
    pub fn run(
        &mut self,
        key: K,
        duration_secs: u64,
        body: PeerEventBody,
        peer_event_tx: PeerEventSender,
    ) {
        self.cancel(&key);
        self.timers.insert(
            key,
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(duration_secs)).await;
                peer_event_tx.send(body);
            }),
        );
    }

    /// Cancel a running timer. No-op if not running.
    pub fn cancel(&mut self, key: &K) {
        if let Some(handle) = self.timers.remove(key) {
            handle.abort();
        }
    }

    /// Cancel all running timers.
    pub fn cancel_all(&mut self) {
        for (_, handle) in self.timers.drain() {
            handle.abort();
        }
    }

    /// True if a timer exists for the key.
    pub fn contains(&self, key: &K) -> bool {
        self.timers.contains_key(key)
    }

    /// Keys with running timers.
    pub fn keys(&self) -> Vec<K> {
        self.timers.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::server::test_helpers::peer_task_id;
    use crate::bgp::wire::mp::{Afi, AfiSafi, Safi};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_peer_event_timers_contains() {
        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv6 = AfiSafi::new(Afi::Ipv6, Safi::Unicast);
        let (peer_event_tx, _peer_event_rx) = mpsc::unbounded_channel();
        let peer_event_tx = PeerEventSender::new(peer_task_id(), peer_event_tx);
        let body = PeerEventBody::LlgrTimerExpired { afi_safi: ipv4 };
        let mut timers = PeerEventTimers::new();

        assert!(!timers.contains(&ipv4));
        timers.run(ipv4, 3600, body, peer_event_tx);
        assert!(timers.contains(&ipv4));
        assert!(!timers.contains(&ipv6));
        timers.cancel(&ipv4);
        assert!(!timers.contains(&ipv4));
    }
}
