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

//! The RTR manager and its RPKI caches.

use super::BgpServer;
use crate::bgp::log::{error, info};
use crate::bgp::rpki::manager::{
    RpkiEvent, RpkiOp, RtrCacheConfig, RtrManager, RtrTransport, SshTransport,
};
use crate::conf::bgp::{BgpConfig, RpkiCacheConfig, TransportType};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::sync::mpsc;

/// Convert RPKI cache transport config to runtime RtrTransport.
pub(super) fn rpki_cache_to_transport(config: &RpkiCacheConfig) -> Result<RtrTransport, String> {
    match config.transport {
        TransportType::Tcp => Ok(RtrTransport::Tcp),
        TransportType::Ssh => {
            let username = config
                .ssh_username
                .as_ref()
                .ok_or("SSH transport requires ssh-username")?;
            let private_key_file = config
                .ssh_private_key_file
                .as_ref()
                .ok_or("SSH transport requires ssh-private-key-file")?;
            Ok(RtrTransport::Ssh(SshTransport {
                username: username.clone(),
                private_key_file: private_key_file.clone(),
                known_hosts_file: config.ssh_known_hosts_file.clone(),
            }))
        }
    }
}

impl BgpServer {
    /// Diff `old.rpki_caches` vs `new.rpki_caches` by address. Spawns the RTR
    /// manager on first addition; sends `AddCache`/`RemoveCache` for deltas.
    pub(crate) fn reconfigure_rpki_caches(&mut self, old: &BgpConfig, new: &BgpConfig) {
        let new_by_addr: HashMap<SocketAddr, &RpkiCacheConfig> = new
            .rpki_caches
            .iter()
            .filter_map(|cache| {
                cache
                    .addr
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|addr| (addr, cache))
            })
            .collect();
        let old_by_addr: HashMap<SocketAddr, &RpkiCacheConfig> = old
            .rpki_caches
            .iter()
            .filter_map(|cache| {
                cache
                    .addr
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|addr| (addr, cache))
            })
            .collect();

        for addr in old_by_addr.keys() {
            if !new_by_addr.contains_key(addr) {
                if let Err(e) = self.stop_single_rpki_cache(*addr) {
                    error!(%addr, error = %e, "failed to remove RPKI cache");
                }
            }
        }

        for (addr, cfg) in &new_by_addr {
            if old_by_addr.contains_key(addr) {
                continue;
            }
            if let Err(e) = self.spawn_single_rpki_cache(cfg) {
                error!(%addr, error = %e, "failed to add RPKI cache");
            }
        }
    }

    /// Send `AddCache` to the RTR manager for `cfg`, spawning the manager if
    /// it isn't running yet. Used by both `reconfigure_rpki_caches` and
    /// `handle_add_rpki_cache`.
    pub(crate) fn spawn_single_rpki_cache(&mut self, cfg: &RpkiCacheConfig) -> Result<(), String> {
        let addr: SocketAddr = cfg
            .addr
            .parse()
            .map_err(|e| format!("invalid RPKI cache address '{}': {}", cfg.addr, e))?;
        let transport = rpki_cache_to_transport(cfg)?;
        let rpki_op_tx = match &self.rpki_op_tx {
            Some(tx) => tx.clone(),
            None => self.spawn_rtr_manager(),
        };
        let cache_config = RtrCacheConfig {
            addr,
            preference: cfg.preference,
            transport,
            retry_interval: cfg.retry_interval,
            refresh_interval: cfg.refresh_interval,
            expire_interval: cfg.expire_interval,
        };
        if rpki_op_tx.send(RpkiOp::AddCache(cache_config)).is_err() {
            return Err("RPKI manager not running".to_string());
        }
        info!(%addr, "RPKI cache added");
        Ok(())
    }

    /// Send `RemoveCache` to the RTR manager. Returns Err if the manager isn't
    /// running.
    pub(crate) fn stop_single_rpki_cache(&mut self, addr: SocketAddr) -> Result<(), String> {
        let Some(rpki_op_tx) = &self.rpki_op_tx else {
            return Err("RPKI manager not running".to_string());
        };
        if rpki_op_tx.send(RpkiOp::RemoveCache(addr)).is_err() {
            return Err("RPKI manager not running".to_string());
        }
        info!(%addr, "RPKI cache removed");
        Ok(())
    }

    pub(super) fn init_configured_rpki_caches(&mut self) {
        if self.config.rpki_caches.is_empty() {
            return;
        }

        let rpki_op_tx = self.spawn_rtr_manager();

        for rpki_cfg in &self.config.rpki_caches.clone() {
            let Ok(addr) = rpki_cfg.addr.parse::<SocketAddr>() else {
                error!(addr = %rpki_cfg.addr, "invalid RPKI cache address in config");
                continue;
            };

            let transport = match rpki_cache_to_transport(rpki_cfg) {
                Ok(transport) => transport,
                Err(err) => {
                    error!(%addr, %err, "invalid RPKI cache transport config");
                    continue;
                }
            };

            let cache_config = RtrCacheConfig {
                addr,
                preference: rpki_cfg.preference,
                transport,
                retry_interval: rpki_cfg.retry_interval,
                refresh_interval: rpki_cfg.refresh_interval,
                expire_interval: rpki_cfg.expire_interval,
            };
            let _ = rpki_op_tx.send(RpkiOp::AddCache(cache_config));
            info!(%addr, "configured RPKI cache");
        }
    }

    pub(super) async fn handle_rpki_event(&mut self, event: RpkiEvent) {
        match event {
            RpkiEvent::VrpUpdate { added, removed } => {
                self.handle_vrp_update(added, removed).await;
            }
        }
    }

    fn spawn_rtr_manager(&mut self) -> mpsc::UnboundedSender<RpkiOp> {
        let (rpki_op_tx, rpki_op_rx) = mpsc::unbounded_channel();
        let manager = RtrManager::new(rpki_op_rx, self.rpki_events.tx.clone());

        tokio::spawn(async move {
            manager.run().await;
        });

        self.rpki_op_tx = Some(rpki_op_tx.clone());
        rpki_op_tx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rpki_cache_to_transport() {
        let ssh = |username: Option<&str>, key: Option<&str>| RpkiCacheConfig {
            transport: TransportType::Ssh,
            ssh_username: username.map(str::to_string),
            ssh_private_key_file: key.map(str::to_string),
            ssh_known_hosts_file: Some("/known_hosts".to_string()),
            ..Default::default()
        };
        // (name, config, the SSH user and key or the error)
        let cases = [
            ("ssh", ssh(Some("rpki"), Some("/key")), Ok(("rpki", "/key"))),
            ("no username", ssh(None, Some("/key")), Err("ssh-username")),
            (
                "no key",
                ssh(Some("rpki"), None),
                Err("ssh-private-key-file"),
            ),
        ];
        for (name, config, expected) in cases {
            match (rpki_cache_to_transport(&config), expected) {
                (Ok(RtrTransport::Ssh(transport)), Ok((username, key))) => {
                    assert_eq!(transport.username, username, "{name}");
                    assert_eq!(transport.private_key_file, key, "{name}");
                    assert_eq!(
                        transport.known_hosts_file.as_deref(),
                        Some("/known_hosts"),
                        "{name}"
                    );
                }
                (Err(err), Err(want)) => assert!(err.contains(want), "{name}: {err}"),
                _ => panic!("{name}: unexpected result"),
            }
        }

        let tcp = RpkiCacheConfig {
            transport: TransportType::Tcp,
            ..Default::default()
        };
        assert!(matches!(
            rpki_cache_to_transport(&tcp),
            Ok(RtrTransport::Tcp)
        ));
    }
}
