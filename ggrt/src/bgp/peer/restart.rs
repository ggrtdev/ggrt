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

//! Graceful Restart as the Receiving Speaker (RFC 4724), and End-of-RIB.

use super::{BgpState, Peer, PeerDownReason, QueuedMessage};
use crate::bgp::log::{debug, info};
use crate::bgp::metrics;
use crate::bgp::server::ops_peer::PeerEventBody;
use crate::bgp::wire::mp::AfiSafi;
use crate::bgp::wire::msg::Message;
use crate::bgp::wire::msg_notification::CeaseSubcode;
use crate::bgp::wire::msg_update::UpdateMessage;
use crate::conf::bgp::StaleTime;
use crate::telemetry::Unit;
use std::collections::{HashMap, HashSet};
use tokio::task::JoinHandle;

/// Runtime Graceful Restart state for a peer (RFC 4724)
#[derive(Debug)]
pub struct GracefulRestartState {
    /// Per-AFI/SAFI restart state (true = in restart for this AFI/SAFI)
    pub in_restart: HashMap<AfiSafi, bool>,
    /// Restart timer task handle
    pub restart_timer: Option<JoinHandle<()>>,
    /// End-of-RIB markers received (per AFI/SAFI)
    pub eor_received: HashSet<AfiSafi>,
    /// AFI/SAFIs the peer advertised GR support for
    pub afi_safis: HashSet<AfiSafi>,
}

impl Peer {
    /// Check if routes should be preserved with Graceful Restart (RFC 4724)
    /// Returns true if GR is enabled and peer advertised a restart time > 0
    pub(super) fn should_preserve_routes_with_gr(&self, reason: &PeerDownReason) -> bool {
        // RFC 4724 Section 5: NOTIFICATION always deletes routes, even with GR
        // Only TcpConnectionFails preserves routes when GR is active
        match reason {
            PeerDownReason::RemoteNotification(_) | PeerDownReason::LocalNotification(_) => {
                return false;
            }
            _ => {}
        }

        // Only preserve routes if we're in Established state and have GR negotiated
        if self.fsm.state() != BgpState::Established {
            return false;
        }

        if let Some(gr_cap) = &self.capabilities.graceful_restart {
            if gr_cap.families.is_empty() {
                return false;
            }
            if !gr_cap.restart_time.is_zero() {
                return true;
            }
            // RFC 9494 Section 4.2: restart_time=0 with nonzero LLST still preserves routes
            if let Some(llgr_cap) = &self.capabilities.llgr {
                return llgr_cap.entries.iter().any(|e| !e.stale_time.is_zero());
            }
        }
        false
    }

    /// Whether the peer should keep using our routes after we stop, until we are
    /// back or its restart timer expires. It does that only if the session ends
    /// without a NOTIFICATION (RFC 4724 Section 4).
    pub(super) async fn keeps_routes_over_stop(&self, subcode: &CeaseSubcode) -> bool {
        *subcode == CeaseSubcode::AdministrativeShutdown
            && self.config.graceful_restart.enabled
            && self.capabilities.graceful_restart.is_some()
            && self.krib.retains_fib().await == Some(true)
    }

    /// Abort the GR restart timer. Stale routes then wait for End-of-RIB
    /// (RFC 4724 Section 4.2).
    pub(super) fn cancel_gr_restart_timer(&mut self) {
        if let Some(timer) = self
            .gr_state
            .as_mut()
            .and_then(|state| state.restart_timer.take())
        {
            timer.abort();
        }
    }

    /// Start Graceful Restart timer (RFC 4724)
    pub(super) fn start_gr_restart_timer(&mut self) {
        let Some(gr_cap) = &self.capabilities.graceful_restart else {
            return;
        };

        let restart_time = gr_cap.restart_time;

        // Use the AFI/SAFIs the peer advertised for GR
        let gr_afi_safis: HashSet<_> = gr_cap.afi_safis().into_iter().collect();

        if gr_afi_safis.is_empty() {
            return;
        }

        // RFC 9494: Collect LLGR-capable AFI/SAFIs and their stale times from peer cap
        let llgr_afi_safis: Vec<(AfiSafi, StaleTime)> = self
            .capabilities
            .llgr
            .as_ref()
            .map(|cap| {
                cap.entries
                    .iter()
                    .map(|entry| (entry.afi_safi, entry.stale_time))
                    .collect()
            })
            .unwrap_or_default();

        // Cancel existing timer if any
        if let Some(state) = &mut self.gr_state {
            if let Some(timer) = state.restart_timer.take() {
                timer.abort();
            }
        }

        let peer_ip = self.addr;
        let peer_event_tx = self.peer_event_tx.clone();

        // Spawn restart timer. restart_time=0 with LLGR yields once to let
        // Disconnected mark routes stale before firing (RFC 9494 Section 4.2).
        let timer = tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_secs(restart_time.get().into())).await;
            peer_event_tx.send(PeerEventBody::GracefulRestartTimerExpired { llgr_afi_safis });
        });

        // Initialize or update GR state
        let mut in_restart = HashMap::new();
        for afi_safi in &gr_afi_safis {
            in_restart.insert(*afi_safi, true);
        }

        self.gr_state = Some(GracefulRestartState {
            in_restart,
            restart_timer: Some(timer),
            eor_received: HashSet::new(),
            afi_safis: gr_afi_safis,
        });

        info!(peer_ip = %peer_ip, %restart_time,
              "started Graceful Restart timer (Receiving Speaker mode)");
    }

    /// Handle End-of-RIB marker received (RFC 4724)
    pub(super) async fn handle_eor_received(&mut self, afi_safi: AfiSafi) {
        // Convergence: Established -> EoR elapsed, with or without GR.
        if self.eor_received.insert(afi_safi) {
            if let Some(established_at) = self.established_at {
                self.metric(
                    metrics::SESSION_CONVERGENCE_MILLISECONDS,
                    established_at.elapsed().as_millis() as u64,
                    Unit::Milliseconds,
                    &[("Peer", &self.addr), ("AfiSafi", &afi_safi)],
                    &[&["Peer"], &["AfiSafi"], &["Peer", "AfiSafi"]],
                    &[],
                );
            }
            // Its routes first.
            self.flush_pending_routes();
            self.peer_event_tx
                .send(PeerEventBody::EndOfRib { afi_safi });
        }

        let negotiated = self.capabilities.afi_safis();
        let Some(gr_state) = &mut self.gr_state else {
            debug!(peer_ip = %self.addr, %afi_safi, "EOR received but no GR state");
            return;
        };

        if !gr_state.afi_safis.contains(&afi_safi) {
            debug!(peer_ip = %self.addr, %afi_safi, "EOR received for non-GR AFI/SAFI");
            return;
        }

        if gr_state.eor_received.insert(afi_safi) {
            info!(peer_ip = %self.addr, %afi_safi, "End-of-RIB received");

            // Mark this AFI/SAFI as no longer in restart
            gr_state.in_restart.insert(afi_safi, false);

            // Cancel the restart timer once every family still negotiated
            // has sent End-of-RIB.
            let all_eors_received = gr_state
                .afi_safis
                .iter()
                .filter(|afi_safi| negotiated.contains(afi_safi))
                .all(|afi_safi| gr_state.eor_received.contains(afi_safi));

            if all_eors_received {
                info!(peer_ip = %self.addr, "all EORs received - Graceful Restart complete");
                if let Some(timer) = gr_state.restart_timer.take() {
                    timer.abort();
                }
            }

            // Flush any pending route updates so the server processes them
            // before the stale sweep triggered by GracefulRestartComplete.
            self.flush_pending_routes();

            // Notify server to remove stale routes for this AFI/SAFI
            self.peer_event_tx
                .send(PeerEventBody::GracefulRestartComplete { afi_safi });
        }
    }

    /// Queue End-of-RIB for the AFI/SAFI once per session (RFC 4724 Section 4).
    pub(super) fn queue_eor(&mut self, afi_safi: AfiSafi) {
        if !self.eor_sent.insert(afi_safi) {
            return;
        }
        let format = self.capabilities.send_format(self.session_type);
        let eor_msg = UpdateMessage::new_eor(afi_safi.afi, afi_safi.safi, format);
        self.send_queue
            .push(QueuedMessage::EndOfRib(eor_msg.serialize()));
        info!(peer_ip = %self.addr, %afi_safi, "queued End-of-RIB marker");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::fsm::FsmEvent;
    use crate::bgp::peer::test_helpers::create_test_peer_with_state;
    use crate::bgp::server::ops_peer::PeerEventSender;
    use crate::bgp::server::test_helpers::{
        announce, ipv4_unicast, make_established, peer_ip, received_prefixes,
    };
    use crate::bgp::wire::mp::{Afi, Safi};
    use crate::bgp::wire::msg_notification::{BgpError, NotificationMessage};
    use crate::bgp::wire::msg_open_types::{
        GracefulRestartCapability, GracefulRestartFamily, LlgrCapability, LlgrEntry,
    };
    use crate::conf::bgp::{Asn, PeerConfig, RestartTime};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_should_preserve_routes_with_gr() {
        let afi_safi = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let gr = |restart_time| {
            Some(GracefulRestartCapability {
                restart_time: RestartTime::new(restart_time).unwrap(),
                restart_state: false,
                families: vec![GracefulRestartFamily {
                    afi_safi,
                    forwarding_preserved: true,
                }],
            })
        };
        let llgr = |stale_time| {
            Some(LlgrCapability {
                entries: vec![LlgrEntry {
                    afi_safi,
                    forwarding_preserved: true,
                    stale_time: StaleTime::new(stale_time).unwrap(),
                }],
            })
        };
        let lost = PeerDownReason::RemoteNoNotification;
        let notification = PeerDownReason::RemoteNotification(NotificationMessage::new(
            BgpError::Cease(CeaseSubcode::AdministrativeReset),
            vec![],
        ));
        let established = BgpState::Established;

        // (name, state, GR, LLGR, why the session ended, whether routes are kept)
        let cases = [
            ("GR", established, gr(120), None, &lost, true),
            ("no GR", established, None, None, &lost, false),
            (
                "NOTIFICATION",
                established,
                gr(120),
                None,
                &notification,
                false,
            ),
            (
                "no session",
                BgpState::OpenSent,
                gr(120),
                None,
                &lost,
                false,
            ),
            ("restart time 0", established, gr(0), None, &lost, false),
            (
                "only LLGR time",
                established,
                gr(0),
                llgr(3600),
                &lost,
                true,
            ),
            ("both times 0", established, gr(0), llgr(0), &lost, false),
        ];
        for (name, state, graceful_restart, llgr, reason, expected) in cases {
            let mut peer = create_test_peer_with_state(state).await;
            peer.capabilities.graceful_restart = graceful_restart;
            peer.capabilities.llgr = llgr;
            let preserves = peer.should_preserve_routes_with_gr(reason);
            assert_eq!(preserves, expected, "{name}");
        }
    }

    /// The server handles DisablePeer before what the peer sent it earlier: its
    /// last routes, and that the session dropped.
    #[tokio::test]
    async fn test_disable_as_session_drops_removes_routes() {
        for enabled_again in [false, true] {
            let (mut server, _dir, peer_op_rx) = make_established();
            let config = PeerConfig::new("10.0.0.1".parse().unwrap(), Asn::new(65000).unwrap());
            server.config.insert_peer(config).unwrap();
            let mut disabled = server.config.clone();
            disabled.peers[0].admin_down = true;
            let (peer_event_tx, mut peer_event_rx) = mpsc::unbounded_channel();
            let mut peer = create_test_peer_with_state(BgpState::Established).await;
            peer.addr = peer_ip();
            peer.peer_op_rx = peer_op_rx;
            peer.peer_event_tx =
                PeerEventSender::new(server.peers[&peer_ip()].task_id, peer_event_tx);
            peer.capabilities.graceful_restart = Some(GracefulRestartCapability {
                restart_time: RestartTime::new(120).unwrap(),
                restart_state: false,
                families: vec![GracefulRestartFamily {
                    afi_safi: ipv4_unicast(),
                    forwarding_preserved: true,
                }],
            });

            peer.pending_routes = vec![announce("10.1.0.0/24")];
            peer.disconnect(true, PeerDownReason::RemoteNoNotification);
            peer.try_process_event(&FsmEvent::TcpConnectionFails).await;
            tokio::join!(
                server.reconfigure_peers(&disabled),
                peer.handle_idle_state()
            );
            if enabled_again {
                server.admin_start_peer(peer_ip(), false);
            }

            let mut had_routes = false;
            while let Ok(event) = peer_event_rx.try_recv() {
                server.handle_peer_event(event).await;
                had_routes |= !received_prefixes(&server).is_empty();
            }
            assert!(
                had_routes,
                "no route arrived after DisablePeer, enabled again: {enabled_again}"
            );
            assert!(
                received_prefixes(&server).is_empty(),
                "enabled again: {enabled_again}"
            );
        }
    }
}
