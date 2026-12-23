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

//! Management requests for policies and defined sets.

use super::ops_mgmt::PolicyInfoResponse;
use super::BgpServer;
use super::Error;
use crate::bgp::policy::DefinedSetType;
use crate::conf::bgp::{
    AsPathSetConfig, CommunitySetConfig, DefinedSetConfig, NeighborSetConfig, PrefixMatchConfig,
    PrefixSetConfig,
};
use tokio::sync::oneshot;

impl BgpServer {
    pub(super) fn handle_list_defined_sets(
        &self,
        set_type: Option<DefinedSetType>,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<DefinedSetConfig>, Error>>,
    ) {
        let mut results = Vec::new();

        // Collect prefix sets
        if set_type.is_none() || set_type == Some(DefinedSetType::PrefixSet) {
            for (set_name, prefix_set) in &self.policy_ctx.defined_sets.prefix_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let prefixes = prefix_set
                    .prefixes()
                    .iter()
                    .map(|pm| PrefixMatchConfig {
                        prefix: pm.network.to_string(),
                        masklength_range: if pm.min_len == pm.max_len {
                            None
                        } else {
                            Some(format!("{}..{}", pm.min_len, pm.max_len))
                        },
                    })
                    .collect();

                results.push(DefinedSetConfig::PrefixSet(PrefixSetConfig {
                    name: set_name.clone(),
                    prefixes,
                }));
            }
        }

        // Collect neighbor sets
        if set_type.is_none() || set_type == Some(DefinedSetType::NeighborSet) {
            for (set_name, neighbor_set) in &self.policy_ctx.defined_sets.neighbor_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let neighbors = neighbor_set
                    .neighbors
                    .iter()
                    .map(|addr| addr.to_string())
                    .collect();

                results.push(DefinedSetConfig::NeighborSet(NeighborSetConfig {
                    name: set_name.clone(),
                    neighbors,
                }));
            }
        }

        // Collect AS path sets
        if set_type.is_none() || set_type == Some(DefinedSetType::AsPathSet) {
            for (set_name, as_path_set) in &self.policy_ctx.defined_sets.as_path_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let patterns = as_path_set
                    .patterns
                    .iter()
                    .map(|r| r.as_str().to_string())
                    .collect();

                results.push(DefinedSetConfig::AsPathSet(AsPathSetConfig {
                    name: set_name.clone(),
                    patterns,
                }));
            }
        }

        // Collect community sets
        if set_type.is_none() || set_type == Some(DefinedSetType::CommunitySet) {
            for (set_name, community_set) in &self.policy_ctx.defined_sets.community_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let comms = community_set
                    .communities
                    .iter()
                    .map(|comm| comm.to_string())
                    .collect();

                results.push(DefinedSetConfig::CommunitySet(CommunitySetConfig {
                    name: set_name.clone(),
                    communities: comms,
                }));
            }
        }

        let _ = response.send(Ok(results));
    }

    pub(super) fn handle_list_policies(
        &self,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<PolicyInfoResponse>, Error>>,
    ) {
        let mut results = Vec::new();

        for (policy_name, policy) in &self.policy_ctx.policies {
            if name.is_some() && name.as_ref() != Some(policy_name) {
                continue;
            }

            // Convert compiled statements back to config format
            let statements = policy
                .statements()
                .iter()
                .map(|stmt| stmt.to_config())
                .collect();

            results.push(PolicyInfoResponse {
                name: policy_name.clone(),
                statements,
                default_action: policy
                    .default_statement()
                    .map(|stmt| stmt.to_config().actions),
            });
        }

        let _ = response.send(Ok(results));
    }
}
