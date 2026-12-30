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

use super::msg::{Message, MessageType};
use super::utils::PeerHeader;
use crate::bgp::wire::msg::Message as BgpMessage;
use crate::bgp::wire::msg_update::UpdateMessage;

/// Route Monitoring message - carries BGP UPDATE messages (RFC 7854 Section 5)
#[derive(Clone, Debug)]
pub struct RouteMonitoringMessage {
    pub peer_header: PeerHeader,
    pub bgp_update: UpdateMessage,
}

impl RouteMonitoringMessage {
    pub fn new(peer_header: PeerHeader, bgp_update: UpdateMessage) -> Self {
        Self {
            peer_header,
            bgp_update,
        }
    }

    pub fn peer_header(&self) -> &PeerHeader {
        &self.peer_header
    }

    pub fn bgp_update(&self) -> &UpdateMessage {
        &self.bgp_update
    }
}

impl Message for RouteMonitoringMessage {
    fn message_type(&self) -> MessageType {
        MessageType::RouteMonitoring
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // Per-Peer Header (42 bytes)
        bytes.extend_from_slice(&self.peer_header.to_bytes());

        // BGP UPDATE Message (BMP uses 4-byte ASN encoding per RFC 7854)
        bytes.extend_from_slice(&self.bgp_update.serialize());

        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::bmp::utils::test_peer_header;
    use crate::bgp::wire::msg::{AfiSafiMask, MessageFormat};

    #[test]
    fn test_route_monitoring_message() {
        use crate::bgp::wire::msg_update::UpdateMessage;
        use crate::bgp::wire::msg_update_types::Nlri;
        use crate::bgp::wire::nlri_v4;

        // Create a withdrawal UPDATE message
        let withdrawn: Vec<Nlri> = vec![nlri_v4(10, 0, 0, 0, 24, None)];
        let update = UpdateMessage::new_withdraw(
            withdrawn,
            vec![],
            MessageFormat {
                use_4byte_asn: true,
                add_path: AfiSafiMask::NONE,
                afi_safis: AfiSafiMask::ALL,
                is_ebgp: false,
                enhanced_rr: false,
                extended_next_hop: AfiSafiMask::NONE,
            },
        );

        let msg = RouteMonitoringMessage::new(test_peer_header(), update);

        let serialized = msg.serialize();
        assert_eq!(serialized[0], 3); // Version
        assert_eq!(serialized[5], MessageType::RouteMonitoring.as_u8());
    }
}
