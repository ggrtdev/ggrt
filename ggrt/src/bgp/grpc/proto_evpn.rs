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

//! EVPN routes (RFC 7432, RFC 9136) to proto.

use super::proto::{self, evpn_nlri as proto_nlri};
use crate::bgp::wire::evpn_nlri::{EvpnAttrs, EvpnNlri, EvpnRoute};

/// A route key. `evpn_attrs_to_proto` has the other fields.
pub fn evpn_nlri_to_proto(nlri: &EvpnNlri) -> proto::EvpnNlri {
    let route = match &nlri.route {
        EvpnRoute::EthernetAd {
            esi, ethernet_tag, ..
        } => proto_nlri::Route::EthernetAd(proto_nlri::EthernetAd {
            esi: esi.0.to_vec(),
            ethernet_tag: *ethernet_tag,
        }),
        EvpnRoute::MacIp {
            ethernet_tag,
            mac,
            ip,
            ..
        } => proto_nlri::Route::MacIp(proto_nlri::MacIp {
            ethernet_tag: *ethernet_tag,
            mac_address: mac.0.to_vec(),
            ip_address: ip.map(|addr| addr.to_string()),
        }),
        EvpnRoute::InclusiveMulticast {
            ethernet_tag,
            originator,
        } => proto_nlri::Route::InclusiveMulticast(proto_nlri::InclusiveMulticast {
            ethernet_tag: *ethernet_tag,
            originator: originator.to_string(),
        }),
        EvpnRoute::EthernetSegment { esi, originator } => {
            proto_nlri::Route::EthernetSegment(proto_nlri::EthernetSegment {
                esi: esi.0.to_vec(),
                originator: originator.to_string(),
            })
        }
        EvpnRoute::IpPrefix {
            ethernet_tag,
            prefix,
            ..
        } => proto_nlri::Route::IpPrefix(proto_nlri::IpPrefix {
            ethernet_tag: *ethernet_tag,
            prefix: prefix.to_string(),
        }),
    };
    proto::EvpnNlri {
        route_distinguisher: nlri.rd.to_string(),
        route: Some(route),
    }
}

pub fn evpn_attrs_to_proto(attrs: &EvpnAttrs) -> proto::EvpnAttributes {
    proto::EvpnAttributes {
        label: attrs.label.map(|label| label.0),
        label2: attrs.label2.map(|label| label.0),
        esi: attrs.esi.map(|esi| esi.0.to_vec()),
        gateway: attrs.gateway.map(|addr| addr.to_string()),
    }
}
