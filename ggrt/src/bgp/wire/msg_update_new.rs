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

//! Building the UPDATEs that we send.

use super::evpn_nlri::{write_evpn_nlri_list, EvpnNlri};
use super::ls_attr::LsAttr;
use super::ls_nlri::{write_ls_nlri_list, LsNlri};
use super::mp::{Afi, AfiSafi, Safi};
use super::msg::{Message, MessageFormat, MAX_MESSAGE_SIZE, MIN_UPDATE_SIZE};
use super::msg_update::UpdateMessage;
use super::msg_update_codec::{write_nlri_list, write_path_attributes};
use super::msg_update_types::{
    make_nlri_list, AsPath, MpReachNlri, MpUnreachNlri, NextHopAddr, Nlri, PathAttrFlag,
    PathAttrValue, PathAttribute,
};
use super::tunnel::TunnelEncap;
use crate::bgp::table::Path;
use crate::net::IpNetwork;
use std::{mem, slice};

/// MP_UNREACH_NLRI attribute header: flags, type, extended length (2), AFI (2), SAFI (1).
const MP_UNREACH_HEADER_SIZE: usize = 7;

/// Room left for withdrawn NLRI in one UPDATE: in Withdrawn Routes, or
/// inside MP_UNREACH_NLRI (RFC 4271 Section 4).
const WITHDRAWN_ROUTES_BUDGET: usize = (MAX_MESSAGE_SIZE - MIN_UPDATE_SIZE) as usize;

const MP_UNREACH_BUDGET: usize = WITHDRAWN_ROUTES_BUDGET - MP_UNREACH_HEADER_SIZE;

/// Split `items` in order into chunks whose encoded size fits `budget`. An item
/// larger than `budget` gets a chunk of its own.
fn chunk_by_size<T>(items: Vec<T>, budget: usize, size: impl Fn(&T) -> usize) -> Vec<Vec<T>> {
    let mut chunks = Vec::new();
    let mut chunk = Vec::new();
    let mut used = 0;
    for item in items {
        let item_size = size(&item);
        if !chunk.is_empty() && used + item_size > budget {
            chunks.push(mem::take(&mut chunk));
            used = 0;
        }
        used += item_size;
        chunk.push(item);
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    chunks
}

/// Split NLRI into UPDATEs built by `build` that fit MAX_MESSAGE_SIZE. The
/// overhead (header, attributes, MP_REACH next hop) is measured from an UPDATE
/// with one NLRI, plus one octet in case MP_REACH_NLRI needs extended length.
/// If the attributes alone are too large, each NLRI gets its own UPDATE.
fn split_announcements<T: Clone>(
    items: Vec<T>,
    size: impl Fn(&T) -> usize,
    build: impl Fn(Vec<T>) -> UpdateMessage,
) -> Vec<UpdateMessage> {
    let Some(first) = items.first() else {
        return Vec::new();
    };
    let overhead = build(vec![first.clone()])
        .serialize()
        .len()
        .saturating_sub(size(first));
    let budget = (MAX_MESSAGE_SIZE as usize).saturating_sub(overhead + 1);
    chunk_by_size(items, budget, size)
        .into_iter()
        .map(build)
        .collect()
}

impl UpdateMessage {
    /// Create an UPDATE for IP routes. IPv4 -> traditional NLRI + NEXT_HOP attr,
    /// IPv6 -> MP_REACH_NLRI. IPv4 with an IPv6 next hop -> MP_REACH_NLRI
    /// (RFC 8950 Section 4).
    pub fn new(path: &Path, nlri_list: Vec<IpNetwork>, format: MessageFormat) -> Self {
        let (ipv4_routes, ipv6_routes): (Vec<_>, Vec<_>) = nlri_list
            .into_iter()
            .partition(|p| matches!(p, IpNetwork::V4(_)));

        let mut path_attributes = Self::build_common_path_attrs(path);

        let ipv4_path_id =
            path.path_id_for(&format.add_path, &AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        let ipv6_path_id =
            path.path_id_for(&format.add_path, &AfiSafi::new(Afi::Ipv6, Safi::Unicast));

        // IPv4 routes with an IPv4 next hop use the NEXT_HOP attribute and the
        // UPDATE's NLRI field (RFC 4271 Section 4.3). Other routes go in
        // MP_REACH_NLRI (RFC 4760 Section 3, RFC 8950 Section 4).
        let mut ipv4_nlri = Vec::new();
        if !ipv4_routes.is_empty() {
            if matches!(path.nh(), NextHopAddr::Ipv4(_)) {
                path_attributes.push(PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                    value: PathAttrValue::NextHop(*path.nh()),
                });
                ipv4_nlri = make_nlri_list(&ipv4_routes, ipv4_path_id);
            } else {
                path_attributes.push(PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                    value: PathAttrValue::MpReachNlri(MpReachNlri {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        next_hop: *path.nh(),
                        nlri: make_nlri_list(&ipv4_routes, ipv4_path_id),
                        ls_nlri: vec![],
                        evpn_nlri: vec![],
                    }),
                });
            }
        }

        if !ipv6_routes.is_empty() {
            path_attributes.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MpReachNlri(MpReachNlri {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                    next_hop: *path.nh(),
                    nlri: make_nlri_list(&ipv6_routes, ipv6_path_id),
                    ls_nlri: vec![],
                    evpn_nlri: vec![],
                }),
            });
        }

        UpdateMessage {
            withdrawn_routes_len: 0,
            withdrawn_routes: vec![],
            total_path_attributes_len: write_path_attributes(&path_attributes, format.use_4byte_asn)
                .len() as u16,
            path_attributes,
            nlri_list: ipv4_nlri,
            format,
        }
    }

    /// Announcement UPDATEs of at most MAX_MESSAGE_SIZE octets, with the path
    /// attributes repeated in each (RFC 4271 Section 4). IPv4 and IPv6 go in
    /// separate UPDATEs.
    pub fn new_announces(
        path: &Path,
        prefixes: Vec<IpNetwork>,
        format: MessageFormat,
    ) -> Vec<Self> {
        let (ipv4, ipv6): (Vec<_>, Vec<_>) = prefixes
            .into_iter()
            .partition(|p| matches!(p, IpNetwork::V4(_)));
        let build = |chunk: Vec<IpNetwork>| Self::new(path, chunk, format);
        let mut updates = Vec::new();
        for (routes, afi) in [(ipv4, Afi::Ipv4), (ipv6, Afi::Ipv6)] {
            let path_id = path.path_id_for(&format.add_path, &AfiSafi::new(afi, Safi::Unicast));
            let size = |prefix: &IpNetwork| {
                write_nlri_list(&make_nlri_list(slice::from_ref(prefix), path_id)).len()
            };
            updates.extend(split_announcements(routes, size, build));
        }
        updates
    }

    /// BGP-LS announcement UPDATEs of at most MAX_MESSAGE_SIZE octets.
    pub fn new_ls_announces(
        path: &Path,
        ls_nlri: Vec<LsNlri>,
        afi_safi: AfiSafi,
        format: MessageFormat,
    ) -> Vec<Self> {
        let size = |nlri: &LsNlri| write_ls_nlri_list(slice::from_ref(nlri)).len();
        let build = |chunk: Vec<LsNlri>| Self::new_ls(path, chunk, afi_safi, format);
        split_announcements(ls_nlri, size, build)
    }

    /// Create an UPDATE for BGP-LS routes. NLRIs go in MP_REACH_NLRI with AFI 16388.
    pub fn new_ls(
        path: &Path,
        ls_nlri: Vec<LsNlri>,
        afi_safi: AfiSafi,
        format: MessageFormat,
    ) -> Self {
        let mut path_attributes = Self::build_common_path_attrs(path);

        path_attributes.push(PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
            value: PathAttrValue::MpReachNlri(MpReachNlri {
                afi: afi_safi.afi,
                safi: afi_safi.safi,
                next_hop: *path.nh(),
                nlri: vec![],
                ls_nlri,
                evpn_nlri: vec![],
            }),
        });

        // BGP-LS Attribute (type 29) -- RFC 9552 Section 8.2.2: omit if absent
        if let Some(ref ls_attr) = path.attrs.ls_attr {
            path_attributes.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::LsAttr(LsAttr::clone(ls_attr)),
            });
        }
        Self::with_attrs(path_attributes, format)
    }

    /// Create a withdrawal UPDATE for IP and EVPN routes. IPv4 -> traditional withdrawn
    /// field, IPv6 and EVPN -> an MP_UNREACH_NLRI each.
    pub fn new_withdraw(
        withdrawn: Vec<Nlri>,
        evpn_withdrawn: Vec<EvpnNlri>,
        format: MessageFormat,
    ) -> Self {
        let (ipv4_withdrawn, ipv6_withdrawn): (Vec<_>, Vec<_>) = withdrawn
            .into_iter()
            .partition(|nlri| matches!(nlri.prefix, IpNetwork::V4(_)));

        let mut path_attributes = vec![];

        if !ipv6_withdrawn.is_empty() {
            path_attributes.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                    withdrawn_routes: ipv6_withdrawn,
                    ls_withdrawn: vec![],
                    evpn_withdrawn: vec![],
                    is_eor: false,
                }),
            });
        }

        if !evpn_withdrawn.is_empty() {
            path_attributes.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                    afi: Afi::L2vpn,
                    safi: Safi::Evpn,
                    withdrawn_routes: vec![],
                    ls_withdrawn: vec![],
                    evpn_withdrawn,
                    is_eor: false,
                }),
            });
        }

        let withdrawn_routes = ipv4_withdrawn;

        UpdateMessage {
            withdrawn_routes_len: write_nlri_list(&withdrawn_routes).len() as u16,
            total_path_attributes_len: write_path_attributes(&path_attributes, format.use_4byte_asn)
                .len() as u16,
            withdrawn_routes,
            path_attributes,
            nlri_list: vec![],
            format,
        }
    }

    /// Withdrawal UPDATEs of at most MAX_MESSAGE_SIZE octets (RFC 4271 Section 4).
    /// IPv4 goes in Withdrawn Routes and IPv6 in MP_UNREACH_NLRI, in separate UPDATEs.
    pub fn new_withdraws(withdrawn: Vec<Nlri>, format: MessageFormat) -> Vec<Self> {
        let (ipv4, ipv6): (Vec<_>, Vec<_>) = withdrawn
            .into_iter()
            .partition(|nlri| matches!(nlri.prefix, IpNetwork::V4(_)));
        let size = |nlri: &Nlri| write_nlri_list(slice::from_ref(nlri)).len();
        let ipv4 = chunk_by_size(ipv4, WITHDRAWN_ROUTES_BUDGET, size);
        let ipv6 = chunk_by_size(ipv6, MP_UNREACH_BUDGET, size);
        ipv4.into_iter()
            .chain(ipv6)
            .map(|chunk| Self::new_withdraw(chunk, vec![], format))
            .collect()
    }

    /// BGP-LS withdrawal UPDATEs of at most MAX_MESSAGE_SIZE octets.
    pub fn new_ls_withdraws(
        ls_withdrawn: Vec<LsNlri>,
        afi_safi: AfiSafi,
        format: MessageFormat,
    ) -> Vec<Self> {
        let size = |nlri: &LsNlri| write_ls_nlri_list(slice::from_ref(nlri)).len();
        chunk_by_size(ls_withdrawn, MP_UNREACH_BUDGET, size)
            .into_iter()
            .map(|chunk| Self::new_ls_withdraw(chunk, afi_safi, format))
            .collect()
    }

    /// Create a withdrawal UPDATE for BGP-LS routes via MP_UNREACH_NLRI.
    pub fn new_ls_withdraw(
        ls_withdrawn: Vec<LsNlri>,
        afi_safi: AfiSafi,
        format: MessageFormat,
    ) -> Self {
        let path_attributes = vec![PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
            value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                afi: afi_safi.afi,
                safi: afi_safi.safi,
                withdrawn_routes: vec![],
                ls_withdrawn,
                evpn_withdrawn: vec![],
                is_eor: false,
            }),
        }];
        Self::with_attrs(path_attributes, format)
    }

    /// EVPN announcement UPDATEs of at most MAX_MESSAGE_SIZE octets.
    pub fn new_evpn_announces(
        path: &Path,
        evpn_nlri: Vec<EvpnNlri>,
        format: MessageFormat,
    ) -> Vec<Self> {
        let size = |nlri: &EvpnNlri| write_evpn_nlri_list(slice::from_ref(nlri)).len();
        let build = |chunk: Vec<EvpnNlri>| Self::new_evpn(path, chunk, format);
        split_announcements(evpn_nlri, size, build)
    }

    /// An UPDATE for EVPN routes, in MP_REACH_NLRI (RFC 7432 Section 7).
    pub fn new_evpn(path: &Path, evpn_nlri: Vec<EvpnNlri>, format: MessageFormat) -> Self {
        let mut path_attributes = Self::build_common_path_attrs(path);
        path_attributes.push(PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
            value: PathAttrValue::MpReachNlri(MpReachNlri {
                afi: Afi::L2vpn,
                safi: Safi::Evpn,
                next_hop: *path.nh(),
                nlri: vec![],
                ls_nlri: vec![],
                evpn_nlri,
            }),
        });
        Self::with_attrs(path_attributes, format)
    }

    /// EVPN withdrawal UPDATEs of at most MAX_MESSAGE_SIZE octets.
    pub fn new_evpn_withdraws(evpn_withdrawn: Vec<EvpnNlri>, format: MessageFormat) -> Vec<Self> {
        let size = |nlri: &EvpnNlri| write_evpn_nlri_list(slice::from_ref(nlri)).len();
        chunk_by_size(evpn_withdrawn, MP_UNREACH_BUDGET, size)
            .into_iter()
            .map(|chunk| Self::new_withdraw(vec![], chunk, format))
            .collect()
    }

    /// An UPDATE with only path attributes.
    fn with_attrs(path_attributes: Vec<PathAttribute>, format: MessageFormat) -> Self {
        UpdateMessage {
            withdrawn_routes_len: 0,
            withdrawn_routes: vec![],
            total_path_attributes_len: write_path_attributes(&path_attributes, format.use_4byte_asn)
                .len() as u16,
            path_attributes,
            nlri_list: vec![],
            format,
        }
    }

    /// Build common path attributes shared by all UPDATE types.
    fn build_common_path_attrs(path: &Path) -> Vec<PathAttribute> {
        let mut attrs = vec![
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Origin(path.origin()),
            },
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath {
                    segments: path.as_path().to_vec(),
                }),
            },
        ];

        if let Some(pref) = path.local_pref() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::LocalPref(pref),
            });
        }

        if let Some(metric) = path.med() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MultiExtiDisc(metric),
            });
        }

        if path.atomic_aggregate() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AtomicAggregate,
            });
        }

        if let Some(ref agg) = path.aggregator() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Aggregator(agg.clone()),
            });
        }

        if !path.comms().is_empty() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Communities(path.comms().to_vec()),
            });
        }

        if let Some(originator) = path.originator_id() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::OriginatorId(originator),
            });
        }

        if !path.cluster_list().is_empty() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::ClusterList(path.cluster_list().to_vec()),
            });
        }

        if !path.ext_comms().is_empty() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::ExtendedCommunities(path.ext_comms().to_vec()),
            });
        }

        if !path.large_comms().is_empty() {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::LargeCommunities(path.large_comms().to_vec()),
            });
        }

        if let Some(tunnel_encap) = &path.attrs.tunnel_encap {
            attrs.push(PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::TunnelEncap(TunnelEncap::clone(tunnel_encap)),
            });
        }

        // RFC 4271 Section 5: Partial set by a previous AS stays set
        for attr in &mut attrs {
            if path.attrs.partial_attrs.contains(&attr.type_code()) {
                attr.flags.0 |= PathAttrFlag::PARTIAL;
            }
        }

        attrs.extend(path.unknown_attrs().iter().cloned());

        attrs
    }

    /// Create an End-of-RIB marker (RFC 4724)
    /// For IPv4 Unicast: empty UPDATE message
    /// For all other AFI/SAFI: UPDATE with MP_UNREACH_NLRI with empty withdrawn routes
    pub fn new_eor(afi: Afi, safi: Safi, format: MessageFormat) -> Self {
        if matches!((afi, safi), (Afi::Ipv4, Safi::Unicast)) {
            // IPv4 Unicast: empty UPDATE
            UpdateMessage {
                withdrawn_routes_len: 0,
                withdrawn_routes: Vec::new(),
                total_path_attributes_len: 0,
                path_attributes: Vec::new(),
                nlri_list: Vec::new(),
                format,
            }
        } else {
            // All other AFI/SAFI: MP_UNREACH_NLRI with empty withdrawn routes
            UpdateMessage {
                withdrawn_routes_len: 0,
                withdrawn_routes: Vec::new(),
                total_path_attributes_len: 0,
                path_attributes: vec![PathAttribute {
                    flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                    value: PathAttrValue::MpUnreachNlri(MpUnreachNlri {
                        afi,
                        safi,
                        withdrawn_routes: Vec::new(),
                        ls_withdrawn: Vec::new(),
                        evpn_withdrawn: Vec::new(),
                        is_eor: true,
                    }),
                }],
                nlri_list: Vec::new(),
                format,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::comm::Community;
    use crate::bgp::wire::evpn_nlri::EvpnRoute;
    use crate::bgp::wire::ls_nlri::{
        build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
    };
    use crate::bgp::wire::msg_update::tests::test_path;
    use crate::bgp::wire::msg_update_types::{AsPathSegment, AsPathSegmentType, PathId};
    use crate::bgp::wire::rd::RouteDistinguisher;
    use crate::bgp::wire::{nlri_v4, ADDPATH_FORMAT, DEFAULT_FORMAT};
    use crate::conf::bgp::Asn;
    use crate::net::{Ipv4Net, Ipv6Net};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use thin_vec::thin_vec;

    #[test]
    fn test_new_withdraw() {
        // Create a withdraw message with multiple prefixes
        let withdrawn_nlri: Vec<Nlri> = vec![
            nlri_v4(10, 0, 0, 0, 24, None),
            nlri_v4(192, 168, 1, 0, 24, None),
        ];

        let withdrawn: Vec<Nlri> = vec![
            nlri_v4(10, 0, 0, 0, 24, None),
            nlri_v4(192, 168, 1, 0, 24, None),
        ];

        let message = UpdateMessage::new_withdraw(withdrawn, vec![], DEFAULT_FORMAT);

        // Verify message structure
        assert_eq!(message.withdrawn_routes, withdrawn_nlri);
        assert_eq!(message.path_attributes, vec![]);
        assert_eq!(message.nlri_list, vec![]);
        assert_eq!(message.total_path_attributes_len, 0);

        // Verify the withdrawn routes length is calculated correctly
        // 10.0.0.0/24 = 1 byte (prefix length) + 3 bytes (address) = 4 bytes
        // 192.168.1.0/24 = 1 byte (prefix length) + 3 bytes (address) = 4 bytes
        // Total = 8 bytes
        assert_eq!(message.withdrawn_routes_len, 8);
    }

    #[test]
    fn test_chunk_by_size() {
        // Each item is (name, size); expected chunks list item names
        type Case = (&'static str, Vec<(char, usize)>, Vec<&'static str>);
        let budget = 10;
        let cases: Vec<Case> = vec![
            ("empty", vec![], vec![]),
            ("all fit", vec![('a', 3), ('b', 3), ('c', 3)], vec!["abc"]),
            ("exactly budget", vec![('a', 5), ('b', 5)], vec!["ab"]),
            (
                "one over",
                vec![('a', 5), ('b', 5), ('c', 1)],
                vec!["ab", "c"],
            ),
            (
                "several chunks",
                vec![('a', 4), ('b', 4), ('c', 4), ('d', 4), ('e', 4)],
                vec!["ab", "cd", "e"],
            ),
            (
                "keeps order",
                vec![('a', 6), ('b', 2), ('c', 6), ('d', 2)],
                vec!["ab", "cd"],
            ),
            (
                "item over budget",
                vec![('a', 2), ('b', 12), ('c', 2)],
                vec!["a", "b", "c"],
            ),
        ];
        for (name, items, expected) in cases {
            let chunks: Vec<String> = chunk_by_size(items, budget, |(_, size)| *size)
                .into_iter()
                .map(|chunk| chunk.into_iter().map(|(item, _)| item).collect())
                .collect();
            assert_eq!(chunks, expected, "{name}");
        }
    }

    #[test]
    fn test_new_withdraws_fit_max_message_size() {
        let ipv4 = |i: u32| Nlri {
            prefix: IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::from(0x0a00_0000 + (i << 8)),
                prefix_length: 24,
            }),
            path_id: None,
        };
        let ipv6 = |i: u32| Nlri {
            prefix: IpNetwork::V6(Ipv6Net {
                addr: Ipv6Addr::from((0x2001_0db8_u128 << 96) + (u128::from(i) << 80)),
                prefix_length: 48,
            }),
            path_id: Some(PathId::from(i)),
        };
        // (IPv4 count, IPv6 count, format, expected UPDATE count)
        let cases = [
            (0, 0, DEFAULT_FORMAT, 0),
            (1, 0, DEFAULT_FORMAT, 1),
            (1, 1, DEFAULT_FORMAT, 2),
            (1018, 0, DEFAULT_FORMAT, 1), // 1018 * 4 bytes = 4072, just fits
            (1019, 0, DEFAULT_FORMAT, 2),
            (3000, 700, ADDPATH_FORMAT, 5), // 3 IPv4 + 2 IPv6 (11 bytes each with path ID)
        ];
        for (v4_count, v6_count, format, expected) in cases {
            let withdrawn: Vec<Nlri> = (0..v4_count)
                .map(ipv4)
                .chain((0..v6_count).map(ipv6))
                .collect();
            let updates = UpdateMessage::new_withdraws(withdrawn.clone(), format);
            assert_eq!(updates.len(), expected, "{v4_count}/{v6_count}");

            let mut sent = Vec::new();
            for update in &updates {
                let bytes = update.serialize();
                assert!(bytes.len() <= MAX_MESSAGE_SIZE as usize, "{}", bytes.len());
                sent.extend(update.withdrawn_routes());
            }
            assert_eq!(sent, withdrawn, "{v4_count}/{v6_count}");
        }
    }

    #[test]
    fn test_new_announces_fit_max_message_size() {
        let ipv4 = |i: u32| {
            IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::from(0x0a00_0000 + (i << 8)),
                prefix_length: 24,
            })
        };
        let ipv6 = |i: u32| {
            IpNetwork::V6(Ipv6Net {
                addr: Ipv6Addr::from((0x2001_0db8_u128 << 96) + (u128::from(i) << 80)),
                prefix_length: 48,
            })
        };
        let v4_nh = NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
        let v6_nh = NextHopAddr::Ipv6("2001:db8::1".parse().unwrap());
        // (IPv4 count, IPv6 count, next hop, format, expected UPDATE count)
        let cases = [
            (0, 0, v4_nh, DEFAULT_FORMAT, 0),
            (1, 0, v4_nh, DEFAULT_FORMAT, 1),
            // 134 bytes of header and attributes leave room for 990 /24s
            (990, 0, v4_nh, DEFAULT_FORMAT, 1),
            (991, 0, v4_nh, DEFAULT_FORMAT, 2),
            (5000, 0, v4_nh, DEFAULT_FORMAT, 6),
            (3000, 0, v4_nh, ADDPATH_FORMAT, 7), // 8 bytes each with path ID
            // MP_REACH_NLRI leaves room for 563 /48s (7 bytes each)
            (0, 563, v6_nh, DEFAULT_FORMAT, 1),
            (0, 564, v6_nh, DEFAULT_FORMAT, 2),
            (0, 700, v6_nh, ADDPATH_FORMAT, 2),
        ];
        for (v4_count, v6_count, nh, format, expected) in cases {
            let mut path = test_path();
            path.local_path_id = Some(PathId::from(7));
            path.update_attrs(|attrs| attrs.next_hop = nh);
            path.update_attrs(|attrs| {
                attrs.as_path = thin_vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![
                        Asn::new(65001).unwrap(),
                        Asn::new(65002).unwrap(),
                        Asn::new(65003).unwrap()
                    ],
                }]
            });
            path.update_attrs(|attrs| attrs.communities = (0..20).map(Community).collect());
            let prefixes: Vec<IpNetwork> = (0..v4_count)
                .map(ipv4)
                .chain((0..v6_count).map(ipv6))
                .collect();
            let updates = UpdateMessage::new_announces(&path, prefixes.clone(), format);
            assert_eq!(updates.len(), expected, "{v4_count}/{v6_count}");

            let mut sent = Vec::new();
            for update in &updates {
                let bytes = update.serialize();
                assert!(bytes.len() <= MAX_MESSAGE_SIZE as usize, "{}", bytes.len());
                let decoded = UpdateMessage::from_bytes(update.to_bytes(), format, &[]).unwrap();
                assert_eq!(decoded.comms(), Some(path.comms().to_vec()));
                sent.extend(decoded.nlri_prefixes());
            }
            assert_eq!(sent, prefixes, "{v4_count}/{v6_count}");
        }
    }

    #[test]
    fn test_new_ls_announces_fit_max_message_size() {
        let ls_family = AfiSafi::new(Afi::LinkState, Safi::LinkState);
        for (count, expected) in [(0, 0), (1, 1), (500, 4)] {
            let ls_nlri: Vec<LsNlri> = (0..count)
                .map(|i: u32| {
                    build_ls_nlri(
                        LsNlriType::Node,
                        LsProtocolId::IsIsL1,
                        42,
                        LsDescriptors::Node {
                            local_node: NodeDescriptor {
                                igp_router_id: Some(i.to_be_bytes().to_vec()),
                                ..NodeDescriptor::default()
                            },
                        },
                        None,
                    )
                })
                .collect();
            let updates = UpdateMessage::new_ls_announces(
                &test_path(),
                ls_nlri.clone(),
                ls_family,
                DEFAULT_FORMAT,
            );
            assert_eq!(updates.len(), expected, "{count}");

            let mut sent = Vec::new();
            for update in &updates {
                let bytes = update.serialize();
                assert!(bytes.len() <= MAX_MESSAGE_SIZE as usize, "{}", bytes.len());
                let decoded =
                    UpdateMessage::from_bytes(update.to_bytes(), DEFAULT_FORMAT, &[]).unwrap();
                sent.extend(decoded.ls_nlri_list());
            }
            assert_eq!(sent, ls_nlri, "{count}");
        }
    }

    #[test]
    fn test_new_evpn_updates_fit_max_message_size() {
        for (count, expected) in [(0, 0), (1, 1), (500, 3)] {
            let routes: Vec<EvpnNlri> = (0..count)
                .map(|i: u32| EvpnNlri {
                    rd: RouteDistinguisher([0, 0, 0xfd, 0xe9, 0, 0, 0, 1]),
                    route: EvpnRoute::InclusiveMulticast {
                        ethernet_tag: i,
                        originator: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    },
                })
                .collect();
            let announces =
                UpdateMessage::new_evpn_announces(&test_path(), routes.clone(), DEFAULT_FORMAT);
            let withdraws = UpdateMessage::new_evpn_withdraws(routes.clone(), DEFAULT_FORMAT);
            assert_eq!(announces.len(), expected, "{count}");
            assert_eq!(withdraws.len(), expected, "{count}");

            let mut announced = Vec::new();
            let mut withdrawn = Vec::new();
            for update in announces.iter().chain(&withdraws) {
                let bytes = update.serialize();
                assert!(bytes.len() <= MAX_MESSAGE_SIZE as usize, "{}", bytes.len());
                let decoded =
                    UpdateMessage::from_bytes(update.to_bytes(), DEFAULT_FORMAT, &[]).unwrap();
                announced.extend(decoded.evpn_nlri_list());
                withdrawn.extend(decoded.evpn_withdrawn_list());
                assert!(!decoded.is_eor(), "{count}");
            }
            assert_eq!(announced, routes, "{count}");
            assert_eq!(withdrawn, routes, "{count}");
        }
        let eor = UpdateMessage::new_eor(Afi::L2vpn, Safi::Evpn, DEFAULT_FORMAT);
        let decoded = UpdateMessage::from_bytes(eor.to_bytes(), DEFAULT_FORMAT, &[]).unwrap();
        assert_eq!(
            decoded.eor_afi_safi(),
            Some(AfiSafi::new(Afi::L2vpn, Safi::Evpn))
        );
    }

    #[test]
    fn test_new_withdraw_serialization() {
        // Create a withdraw message
        let withdrawn: Vec<Nlri> = vec![nlri_v4(10, 0, 0, 0, 24, None)];

        let message = UpdateMessage::new_withdraw(withdrawn, vec![], DEFAULT_FORMAT);

        // Serialize the message - created with use_4byte_asn=true
        let serialized = message.serialize();

        // Verify BGP header
        assert_eq!(&serialized[0..16], &[0xff; 16]); // Marker
        let length = u16::from_be_bytes([serialized[16], serialized[17]]);
        assert_eq!(length, serialized.len() as u16); // Length field matches actual length
        assert_eq!(serialized[18], 2); // Message type: UPDATE

        // Decode the body
        let body = &serialized[19..];

        // Withdrawn routes length
        let withdrawn_len = u16::from_be_bytes([body[0], body[1]]);
        assert_eq!(withdrawn_len, 4); // 1 byte prefix length + 3 bytes address

        // Withdrawn route data
        assert_eq!(body[2], 24); // Prefix length
        assert_eq!(&body[3..6], &[10, 0, 0]); // Address (only significant octets)

        // Total path attributes length
        let path_attr_len = u16::from_be_bytes([body[6], body[7]]);
        assert_eq!(path_attr_len, 0);

        // No NLRI
        assert_eq!(body.len(), 8);
    }

    #[test]
    fn test_new_eor() {
        let cases = vec![
            ("IPv4 Unicast - empty UPDATE", Afi::Ipv4, Safi::Unicast),
            ("IPv6 Unicast - MP_UNREACH_NLRI", Afi::Ipv6, Safi::Unicast),
            (
                "IPv4 Multicast - MP_UNREACH_NLRI",
                Afi::Ipv4,
                Safi::Multicast,
            ),
        ];

        for (desc, afi, safi) in cases {
            let eor = UpdateMessage::new_eor(afi, safi, DEFAULT_FORMAT);

            // All EOR markers should be recognized as EOR
            assert!(eor.is_eor(), "{}: should be EOR marker", desc);

            // All should have empty withdrawn and NLRI
            assert_eq!(eor.withdrawn_routes, vec![], "{}", desc);
            assert_eq!(eor.nlri_list, vec![], "{}", desc);

            // IPv4 Unicast should have no attributes
            if matches!((afi, safi), (Afi::Ipv4, Safi::Unicast)) {
                assert_eq!(eor.path_attributes, vec![], "{}", desc);
            } else {
                // Others should have exactly one MP_UNREACH_NLRI attribute
                assert_eq!(eor.path_attributes.len(), 1, "{}", desc);

                let attr = &eor.path_attributes[0];
                assert_eq!(attr.flags, PathAttrFlag(PathAttrFlag::OPTIONAL), "{}", desc);

                match &attr.value {
                    PathAttrValue::MpUnreachNlri(mp_unreach) => {
                        assert_eq!(mp_unreach.afi, afi, "{}", desc);
                        assert_eq!(mp_unreach.safi, safi, "{}", desc);
                        assert_eq!(mp_unreach.withdrawn_routes, vec![], "{}", desc);
                    }
                    _ => panic!("{}: expected MP_UNREACH_NLRI", desc),
                }
            }
        }
    }
}
