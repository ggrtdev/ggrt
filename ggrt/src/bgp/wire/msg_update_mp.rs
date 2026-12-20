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

//! MP_REACH_NLRI and MP_UNREACH_NLRI attributes (RFC 4760).

use super::evpn_nlri::{parse_evpn_nlri_list, write_evpn_nlri_list, EvpnNlri};
use super::ls_nlri::{parse_ls_nlri_list, write_ls_nlri_list};
use super::mp::{Afi, AfiSafi, Safi};
use super::msg::MessageFormat;
use super::msg_notification::{BgpError, UpdateMessageError};
use super::msg_update_codec::{attribute_length_error, optional_attribute_error, write_nlri_list};
use super::msg_update_types::{MpReachNlri, MpUnreachNlri, NextHopAddr, Nlri};
use super::rd::RD_LEN;
use super::reader::{exact, ByteReader};
use super::utils::{is_valid_unicast_ipv4, parse_nlri_list, parse_nlri_v6_list, ParserError};
use crate::bgp::log::warn;
use crate::net::IpNetwork;

pub(super) fn validate_nlri_afi(afi: &Afi, nlri_list: &[Nlri]) -> bool {
    for nlri in nlri_list {
        match (afi, &nlri.prefix) {
            (Afi::Ipv4, IpNetwork::V4(_)) | (Afi::Ipv6, IpNetwork::V6(_)) => {}
            _ => return false,
        }
    }
    true
}

fn invalid_nh() -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::InvalidNextHopAttribute),
        data: Vec::new(),
    }
}

/// Checks the MP_REACH_NLRI next hop length against the AFI/SAFI.
fn validate_mp_nh_len(
    afi: &Afi,
    safi: &Safi,
    nh_len: usize,
    format: MessageFormat,
) -> Result<(), ParserError> {
    // IPv4=4, IPv6=16 or 32 (global or global+link-local per RFC 2545).
    // IPv4 families may also use an IPv6 next hop if negotiated (RFC 8950 Section 3).
    // BGP-LS uses IPv4 or IPv6 next hop based on session type (RFC 9552 Section 5.5).
    // BGP-LS-VPN (SAFI 72) prepends an 8-byte all-zero RD to the next hop.
    let valid = match (afi, safi) {
        (Afi::Ipv4, _)
            if format
                .extended_next_hop
                .contains(&AfiSafi::new(*afi, *safi)) =>
        {
            nh_len == 4 || nh_len == 16 || nh_len == 32
        }
        (Afi::Ipv4, Safi::Unicast | Safi::Multicast | Safi::MplsLabel) => nh_len == 4,
        (Afi::Ipv6, Safi::Unicast | Safi::Multicast | Safi::MplsLabel) => {
            nh_len == 16 || nh_len == 32
        }
        (Afi::LinkState, Safi::LinkStateVpn) => {
            nh_len == RD_LEN + 4 || nh_len == RD_LEN + 16 || nh_len == RD_LEN + 32
        }
        (Afi::LinkState, Safi::LinkState) | (Afi::L2vpn, Safi::Evpn) => {
            nh_len == 4 || nh_len == 16 || nh_len == 32
        }
        _ => false,
    };
    if !valid {
        return Err(attribute_length_error());
    }
    Ok(())
}

/// Parse an MP_REACH_NLRI next hop. Its length is already validated.
fn parse_mp_nh(nh: &[u8], afi: Afi) -> Result<NextHopAddr, ParserError> {
    match afi {
        // RFC 8950: IPv6 next hop for IPv4 NLRI. Length was checked against
        // the negotiated capability.
        Afi::Ipv4 if nh.len() != 4 => parse_ipv6_nh(nh),
        Afi::Ipv4 => exact::<4>(nh)
            .map(|octets| NextHopAddr::Ipv4(octets.into()))
            .map_err(|_| invalid_nh()),
        Afi::Ipv6 => parse_ipv6_nh(nh),
        Afi::L2vpn if nh.len() != 4 => parse_ipv6_nh(nh),
        Afi::L2vpn => exact::<4>(nh)
            .map(|octets| NextHopAddr::Ipv4(octets.into()))
            .map_err(|_| invalid_nh()),
        // VPN (SAFI 72) prepends 8-byte all-zero RD: skip it to reach the address.
        Afi::LinkState => {
            let addr = match nh.len() {
                n if n == RD_LEN + 4 || n == RD_LEN + 16 || n == RD_LEN + 32 => {
                    nh.split_at_checked(RD_LEN).map_or(nh, |(_rd, addr)| addr)
                }
                _ => nh,
            };
            match addr.len() {
                4 => exact::<4>(addr)
                    .map(|octets| NextHopAddr::Ipv4(octets.into()))
                    .map_err(|_| invalid_nh()),
                _ => parse_ipv6_nh(addr),
            }
        }
    }
}

/// Whether an MP_REACH_NLRI next hop can be a host address (RFC 4760
/// Section 3, RFC 4271 Section 6.3). An unspecified IPv6 global address is
/// allowed with a link-local address.
pub(super) fn valid_mp_nh(mp_reach: &MpReachNlri) -> bool {
    // RFC 9552 Section 5.5: BGP-LS next hop has no forwarding semantic.
    if mp_reach.afi == Afi::LinkState {
        return true;
    }
    match mp_reach.next_hop {
        NextHopAddr::Ipv4(addr) => is_valid_unicast_ipv4(u32::from(addr)),
        NextHopAddr::Ipv6(global) => !global.is_unspecified() && !global.is_multicast(),
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) if global.is_unspecified() => {
            link_local.is_unicast_link_local()
        }
        NextHopAddr::Ipv6WithLinkLocal(global, _) => !global.is_multicast(),
    }
}

/// IPv6 next hop: 16-byte global, or 32-byte global + link-local (RFC 2545).
fn parse_ipv6_nh(bytes: &[u8]) -> Result<NextHopAddr, ParserError> {
    if bytes.len() == 16 {
        let global = exact::<16>(bytes).map_err(|_| invalid_nh())?;
        return Ok(NextHopAddr::Ipv6(global.into()));
    }
    let (global, link_local) = bytes.split_at_checked(16).ok_or_else(invalid_nh)?;
    let (Ok(global), Ok(link_local)) = (exact::<16>(global), exact::<16>(link_local)) else {
        return Err(invalid_nh());
    };
    Ok(NextHopAddr::Ipv6WithLinkLocal(
        global.into(),
        link_local.into(),
    ))
}

pub(super) fn read_attr_mp_reach_nlri(
    bytes: &[u8],
    format: MessageFormat,
) -> Result<MpReachNlri, ParserError> {
    // MP_REACH_NLRI: AFI(2) + SAFI(1) + NextHopLen(1) + NextHop + Reserved(1) + NLRI
    let mut reader = ByteReader::new(bytes);
    let (Ok(afi), Ok(safi), Ok(nh_len)) = (reader.u16(), reader.u8(), reader.u8()) else {
        return Err(optional_attribute_error(&[]));
    };
    let afi = Afi::try_from(afi)?;
    let safi = Safi::try_from(safi)?;
    let nh_len = usize::from(nh_len);

    // Resolve ADD-PATH from the AFI/SAFI declared in this attribute
    let add_path = format.add_path.contains(&AfiSafi::new(afi, safi));

    validate_mp_nh_len(&afi, &safi, nh_len, format)?;
    let (Ok(nh), Ok(_reserved)) = (reader.bytes(nh_len), reader.u8()) else {
        return Err(attribute_length_error());
    };
    let nh = parse_mp_nh(nh, afi)?;
    let nlri_bytes = reader.rest();

    let (nlri, ls_nlri, evpn_nlri) = match afi {
        Afi::Ipv4 => (parse_nlri_list(nlri_bytes, add_path)?, vec![], vec![]),
        Afi::Ipv6 => (parse_nlri_v6_list(nlri_bytes, add_path)?, vec![], vec![]),
        Afi::L2vpn => (vec![], vec![], read_evpn_nlri(nlri_bytes)?),
        Afi::LinkState => (vec![], parse_ls_nlri_list(nlri_bytes, safi)?, vec![]),
    };

    Ok(MpReachNlri {
        afi,
        safi,
        next_hop: nh,
        nlri,
        ls_nlri,
        evpn_nlri,
    })
}

pub(super) fn read_attr_mp_unreach_nlri(
    bytes: &[u8],
    format: MessageFormat,
) -> Result<MpUnreachNlri, ParserError> {
    // MP_UNREACH_NLRI: AFI(2) + SAFI(1) + Withdrawn Routes
    let mut reader = ByteReader::new(bytes);
    let (Ok(afi), Ok(safi)) = (reader.u16(), reader.u8()) else {
        return Err(optional_attribute_error(&[]));
    };
    let afi = Afi::try_from(afi)?;
    let safi = Safi::try_from(safi)?;

    // Resolve ADD-PATH from the AFI/SAFI declared in this attribute
    let add_path = format.add_path.contains(&AfiSafi::new(afi, safi));

    let nlri_bytes = reader.rest();
    let (withdrawn_routes, ls_withdrawn, evpn_withdrawn) = match afi {
        Afi::Ipv4 => (parse_nlri_list(nlri_bytes, add_path)?, vec![], vec![]),
        Afi::Ipv6 => (parse_nlri_v6_list(nlri_bytes, add_path)?, vec![], vec![]),
        Afi::L2vpn => (vec![], vec![], read_evpn_nlri(nlri_bytes)?),
        Afi::LinkState => (vec![], parse_ls_nlri_list(nlri_bytes, safi)?, vec![]),
    };

    Ok(MpUnreachNlri {
        afi,
        safi,
        withdrawn_routes,
        ls_withdrawn,
        evpn_withdrawn,
        is_eor: nlri_bytes.is_empty(),
    })
}

/// EVPN NLRI of MP_REACH_NLRI or MP_UNREACH_NLRI. An error makes the
/// attribute malformed (RFC 7606 Section 5.3).
fn read_evpn_nlri(bytes: &[u8]) -> Result<Vec<EvpnNlri>, ParserError> {
    parse_evpn_nlri_list(bytes).map_err(|err| {
        warn!(error = %err, "malformed EVPN NLRI");
        optional_attribute_error(&[])
    })
}

pub(super) fn write_attr_mp_reach_nlri(mp_reach: &MpReachNlri) -> Vec<u8> {
    let mut bytes = Vec::new();

    // AFI (2 bytes)
    bytes.extend_from_slice(&(mp_reach.afi as u16).to_be_bytes());

    // SAFI (1 byte)
    bytes.push(mp_reach.safi as u8);

    let vpn = mp_reach.safi == Safi::LinkStateVpn;

    // Next hop length and address.
    // RFC 9552 Section 5.5: VPN SAFI prepends 8-byte all-zero RD to next hop.
    match &mp_reach.next_hop {
        NextHopAddr::Ipv4(addr) => {
            if vpn {
                bytes.push((RD_LEN + 4) as u8);
                bytes.extend_from_slice(&[0u8; RD_LEN]);
            } else {
                bytes.push(4);
            }
            bytes.extend_from_slice(&addr.octets());
        }
        NextHopAddr::Ipv6(addr) => {
            if vpn {
                bytes.push((RD_LEN + 16) as u8);
                bytes.extend_from_slice(&[0u8; RD_LEN]);
            } else {
                bytes.push(16);
            }
            bytes.extend_from_slice(&addr.octets());
        }
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) => {
            if vpn {
                bytes.push((RD_LEN + 32) as u8);
                bytes.extend_from_slice(&[0u8; RD_LEN]);
            } else {
                bytes.push(32);
            }
            bytes.extend_from_slice(&global.octets());
            bytes.extend_from_slice(&link_local.octets());
        }
    }

    // Reserved (1 byte)
    bytes.push(0);

    // NLRI
    match mp_reach.afi {
        Afi::LinkState => bytes.extend_from_slice(&write_ls_nlri_list(&mp_reach.ls_nlri)),
        Afi::L2vpn => bytes.extend_from_slice(&write_evpn_nlri_list(&mp_reach.evpn_nlri)),
        Afi::Ipv4 | Afi::Ipv6 => bytes.extend_from_slice(&write_nlri_list(&mp_reach.nlri)),
    }

    bytes
}

pub(super) fn write_attr_mp_unreach_nlri(mp_unreach: &MpUnreachNlri) -> Vec<u8> {
    let mut bytes = Vec::new();

    // AFI (2 bytes)
    bytes.extend_from_slice(&(mp_unreach.afi as u16).to_be_bytes());

    // SAFI (1 byte)
    bytes.push(mp_unreach.safi as u8);

    match mp_unreach.afi {
        Afi::LinkState => bytes.extend_from_slice(&write_ls_nlri_list(&mp_unreach.ls_withdrawn)),
        Afi::L2vpn => bytes.extend_from_slice(&write_evpn_nlri_list(&mp_unreach.evpn_withdrawn)),
        Afi::Ipv4 | Afi::Ipv6 => {
            bytes.extend_from_slice(&write_nlri_list(&mp_unreach.withdrawn_routes))
        }
    }

    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::evpn_nlri::EvpnRoute;
    use crate::bgp::wire::ls_nlri::{
        build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
    };
    use crate::bgp::wire::msg::AfiSafiMask;
    use crate::bgp::wire::msg_update_codec::tests::MP_REACH_IPV4_SAMPLE;
    use crate::bgp::wire::msg_update_types::PathId;
    use crate::bgp::wire::rd::RouteDistinguisher;
    use crate::bgp::wire::{nlri_v4, ADDPATH_FORMAT, DEFAULT_FORMAT};
    use crate::net::Ipv6Net;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_validate_nlri_afi_mismatch() {
        let ipv6_route = Nlri {
            prefix: IpNetwork::V6(Ipv6Net {
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                prefix_length: 64,
            }),
            path_id: None,
        };
        let ipv4_route = nlri_v4(192, 168, 1, 0, 24, None);

        // AFI mismatch should fail
        assert!(!validate_nlri_afi(&Afi::Ipv4, &[ipv6_route]));
        assert!(!validate_nlri_afi(&Afi::Ipv6, &[ipv4_route]));

        // AFI match should succeed
        assert!(validate_nlri_afi(&Afi::Ipv4, &[ipv4_route]));
        assert!(validate_nlri_afi(&Afi::Ipv6, &[ipv6_route]));
    }

    #[test]
    fn test_read_attr_mp_reach_nlri_ipv4() {
        // (name, input, format, expected_nlri)
        let tests: Vec<(&str, &[u8], MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                MP_REACH_IPV4_SAMPLE,
                DEFAULT_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, None)],
            ),
            (
                "with add_path",
                &[
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    0x04, // Next hop length = 4
                    0xc0, 0xa8, 0x01, 0x01, // Next hop 192.168.1.1
                    0x00, // Reserved
                    // NLRI: path_id=42, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x2a, 0x08, 0x0a,
                ],
                ADDPATH_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, Some(PathId::from(42)))],
            ),
            (
                "with add_path multiple NLRIs",
                &[
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    0x04, // Next hop length = 4
                    0xc0, 0xa8, 0x01, 0x01, // Next hop 192.168.1.1
                    0x00, // Reserved
                    // NLRI 1: path_id=1, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x01, 0x08, 0x0a,
                    // NLRI 2: path_id=2, 172.16.0.0/16
                    0x00, 0x00, 0x00, 0x02, 0x10, 0xac, 0x10,
                ],
                ADDPATH_FORMAT,
                vec![
                    nlri_v4(10, 0, 0, 0, 8, Some(PathId::from(1))),
                    nlri_v4(172, 16, 0, 0, 16, Some(PathId::from(2))),
                ],
            ),
        ];

        for (name, input, format, expected_nlri) in tests {
            let result = read_attr_mp_reach_nlri(input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv4, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(
                result.next_hop,
                NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                "{name}"
            );
            assert_eq!(result.nlri, expected_nlri, "{name}");
        }
    }

    #[test]
    fn test_mp_reach_ipv4_addpath_roundtrip() {
        let mp_reach = MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
            nlri: vec![
                nlri_v4(10, 0, 0, 0, 8, Some(PathId::from(1))),
                nlri_v4(172, 16, 0, 0, 16, Some(PathId::from(2))),
            ],
            ls_nlri: vec![],
            evpn_nlri: vec![],
        };

        let bytes = write_attr_mp_reach_nlri(&mp_reach);
        let parsed = read_attr_mp_reach_nlri(&bytes, ADDPATH_FORMAT).unwrap();

        assert_eq!(parsed.afi, mp_reach.afi);
        assert_eq!(parsed.safi, mp_reach.safi);
        assert_eq!(parsed.next_hop, mp_reach.next_hop);
        assert_eq!(parsed.nlri, mp_reach.nlri);
    }

    #[test]
    fn test_mp_reach_ipv6_link_local_roundtrip() {
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xade0);
        let mp_reach = MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop: NextHopAddr::Ipv6WithLinkLocal(global, link_local),
            nlri: vec![Nlri {
                prefix: IpNetwork::V6(Ipv6Net {
                    addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                    prefix_length: 32,
                }),
                path_id: None,
            }],
            ls_nlri: vec![],
            evpn_nlri: vec![],
        };

        let bytes = write_attr_mp_reach_nlri(&mp_reach);
        let parsed = read_attr_mp_reach_nlri(&bytes, DEFAULT_FORMAT).unwrap();

        assert_eq!(
            parsed.next_hop,
            NextHopAddr::Ipv6WithLinkLocal(global, link_local)
        );
        assert_eq!(parsed.nlri, mp_reach.nlri);
    }

    #[test]
    fn test_mp_reach_ipv6_32byte_parse() {
        // 32-byte next-hop: global 2001:db8::1 + link-local fe80::1
        let input: Vec<u8> = vec![
            0x00, 0x02, // AFI = IPv6
            0x01, // SAFI = unicast
            0x20, // Next hop length = 32
            // Global: 2001:db8::1
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, // Link-local: fe80::1
            0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, // Reserved
            // NLRI: 2001:db8::/32
            0x20, 0x20, 0x01, 0x0d, 0xb8,
        ];

        let result = read_attr_mp_reach_nlri(&input, DEFAULT_FORMAT).unwrap();
        assert_eq!(
            result.next_hop,
            NextHopAddr::Ipv6WithLinkLocal(
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            )
        );
    }

    #[test]
    fn test_mp_reach_ipv4_with_ipv6_nh() {
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let enhe_format = MessageFormat {
            extended_next_hop: AfiSafiMask::NONE.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
            ..DEFAULT_FORMAT
        };
        let enhe_multicast = |nh| MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Multicast,
            next_hop: nh,
            nlri: vec![nlri_v4(10, 0, 0, 0, 8, None)],
            ls_nlri: vec![],
            evpn_nlri: vec![],
        };
        let ipv4_unicast = |nh| MpReachNlri {
            safi: Safi::Unicast,
            ..enhe_multicast(nh)
        };

        // (name, attr, format, parses)
        let cases = vec![
            (
                "16-byte next hop, negotiated",
                ipv4_unicast(NextHopAddr::Ipv6(global)),
                enhe_format,
                true,
            ),
            (
                "32-byte next hop, negotiated",
                ipv4_unicast(NextHopAddr::Ipv6WithLinkLocal(global, link_local)),
                enhe_format,
                true,
            ),
            (
                "4-byte next hop, negotiated",
                ipv4_unicast(NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1))),
                enhe_format,
                true,
            ),
            (
                "16-byte next hop, not negotiated",
                ipv4_unicast(NextHopAddr::Ipv6(global)),
                DEFAULT_FORMAT,
                false,
            ),
            (
                "multicast, only unicast negotiated",
                enhe_multicast(NextHopAddr::Ipv6(global)),
                enhe_format,
                false,
            ),
        ];

        for (name, mp_reach, format, parses) in cases {
            let bytes = write_attr_mp_reach_nlri(&mp_reach);
            match read_attr_mp_reach_nlri(&bytes, format) {
                Ok(parsed) => {
                    assert!(parses, "{name}: expected error");
                    assert_eq!(parsed, mp_reach, "{name}");
                }
                Err(err) => {
                    assert!(!parses, "{name}: unexpected error {err:?}");
                    assert_eq!(err, attribute_length_error(), "{name}");
                }
            }
        }
    }

    #[test]
    fn test_mp_reach_bad_nh_len() {
        // (name, AFI, SAFI, next hop length)
        let cases: [(&str, u16, u8, u8); 6] = [
            ("ipv4 empty", 1, 1, 0),
            ("ipv4 short", 1, 1, 3),
            ("ipv6 empty", 2, 1, 0),
            ("ipv6 ipv4-sized", 2, 1, 4),
            ("evpn empty", 25, 70, 0),
            ("evpn short", 25, 70, 3),
        ];
        for (name, afi, safi, nh_len) in cases {
            let mut bytes = afi.to_be_bytes().to_vec();
            bytes.extend([safi, nh_len]);
            bytes.extend(vec![0; usize::from(nh_len)]);
            bytes.push(0); // Reserved
            let err = read_attr_mp_reach_nlri(&bytes, DEFAULT_FORMAT).unwrap_err();
            assert_eq!(err, attribute_length_error(), "{name}");
        }
    }

    #[test]
    fn test_mp_reach_evpn() {
        let route = EvpnNlri {
            rd: RouteDistinguisher([0, 0, 0xfd, 0xe9, 0, 0, 0, 1]),
            route: EvpnRoute::InclusiveMulticast {
                ethernet_tag: 0,
                originator: "192.0.2.1".parse().unwrap(),
            },
        };
        let next_hops = [
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            NextHopAddr::Ipv6("2001:db8::1".parse().unwrap()),
        ];
        for next_hop in next_hops {
            let mp_reach = MpReachNlri {
                afi: Afi::L2vpn,
                safi: Safi::Evpn,
                next_hop,
                nlri: vec![],
                ls_nlri: vec![],
                evpn_nlri: vec![route.clone()],
            };
            let bytes = write_attr_mp_reach_nlri(&mp_reach);
            assert_eq!(
                read_attr_mp_reach_nlri(&bytes, DEFAULT_FORMAT).unwrap(),
                mp_reach
            );
        }

        // A type 3 route one octet short is malformed (RFC 7606 Section 5.3).
        let short_route = [&[3, 16][..], &[0; 16]].concat();
        let reach = [&[0, 25, 70, 4, 192, 0, 2, 1, 0][..], &short_route].concat();
        let unreach = [&[0, 25, 70][..], &short_route].concat();
        assert!(read_attr_mp_reach_nlri(&reach, DEFAULT_FORMAT).is_err());
        assert!(read_attr_mp_unreach_nlri(&unreach, DEFAULT_FORMAT).is_err());
    }

    #[test]
    fn test_valid_mp_nh() {
        let v4 = |addr: &str| NextHopAddr::Ipv4(addr.parse().unwrap());
        let v6 = |addr: &str| NextHopAddr::Ipv6(addr.parse().unwrap());
        let v6_ll = |global: &str, link_local: &str| {
            NextHopAddr::Ipv6WithLinkLocal(global.parse().unwrap(), link_local.parse().unwrap())
        };
        // (AFI, next hop, valid)
        let cases = [
            (Afi::Ipv4, v4("10.0.0.1"), true),
            (Afi::Ipv4, v4("0.0.0.0"), false),
            (Afi::Ipv4, v4("224.0.0.1"), false),
            (Afi::Ipv4, v6("2001:db8::1"), true),
            (Afi::Ipv4, v6("::"), false),
            (Afi::Ipv6, v6("2001:db8::1"), true),
            (Afi::Ipv6, v6("::1"), true),
            (Afi::Ipv6, v6("::"), false),
            (Afi::Ipv6, v6("ff02::5"), false),
            (Afi::Ipv6, v6_ll("2001:db8::1", "fe80::1"), true),
            (Afi::Ipv6, v6_ll("::", "fe80::1"), true),
            (Afi::Ipv6, v6_ll("::", "2001:db8::2"), false),
            (Afi::Ipv6, v6_ll("ff02::5", "fe80::1"), false),
            (Afi::LinkState, v4("0.0.0.0"), true),
            (Afi::L2vpn, v4("10.0.0.1"), true),
            (Afi::L2vpn, v4("0.0.0.0"), false),
        ];
        for (afi, nh, valid) in cases {
            let mp_reach = MpReachNlri {
                afi,
                safi: Safi::Unicast,
                next_hop: nh,
                nlri: vec![],
                ls_nlri: vec![],
                evpn_nlri: vec![],
            };
            assert_eq!(valid_mp_nh(&mp_reach), valid, "{afi:?} {nh:?}");
        }
    }

    #[test]
    fn test_mp_reach_ls_roundtrip() {
        let ls_entries = vec![build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::Direct,
            1,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    as_number: Some(65001),
                    igp_router_id: Some(vec![10, 0, 0, 1]),
                    ..Default::default()
                },
            },
            None,
        )];

        let ipv4 = NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
        let ipv6 = NextHopAddr::Ipv6("2001:db8::1".parse().unwrap());
        let ipv6_ll = NextHopAddr::Ipv6WithLinkLocal(
            "2001:db8::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        );
        // RFC 9552 Section 5.5: (SAFI, next hop, next hop length on the wire)
        let cases = [
            (Safi::LinkState, ipv4, 4),
            (Safi::LinkState, ipv6, 16),
            (Safi::LinkState, ipv6_ll, 32),
            (Safi::LinkStateVpn, ipv4, RD_LEN + 4),
            (Safi::LinkStateVpn, ipv6, RD_LEN + 16),
            (Safi::LinkStateVpn, ipv6_ll, RD_LEN + 32),
        ];

        for (safi, nh, nh_len) in cases {
            let mut ls_nlri = ls_entries.clone();
            if safi == Safi::LinkStateVpn {
                ls_nlri[0].route_distinguisher =
                    Some(RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 100]));
            }
            let mp_reach = MpReachNlri {
                afi: Afi::LinkState,
                safi,
                next_hop: nh,
                nlri: vec![],
                ls_nlri,
                evpn_nlri: vec![],
            };

            let reach_bytes = write_attr_mp_reach_nlri(&mp_reach);
            assert_eq!(usize::from(reach_bytes[3]), nh_len, "{safi:?} {nh:?}");
            let parsed = read_attr_mp_reach_nlri(&reach_bytes, DEFAULT_FORMAT).unwrap();

            assert_eq!(parsed.afi, Afi::LinkState);
            assert_eq!(parsed.safi, safi);
            assert_eq!(parsed.next_hop, nh, "{safi:?}");
            assert!(parsed.nlri.is_empty());
            assert_eq!(parsed.ls_nlri.len(), 1);
            assert_eq!(parsed.ls_nlri[0].nlri_type, LsNlriType::Node as u16);
            let body = parsed.ls_nlri[0]
                .body
                .as_ref()
                .expect("expected parsed body");
            assert_eq!(body.protocol_id(), Some(LsProtocolId::Direct));
        }
    }

    #[test]
    fn test_mp_unreach_ls_roundtrip() {
        let ls_entries = vec![build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::Direct,
            1,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    as_number: Some(65001),
                    igp_router_id: Some(vec![10, 0, 0, 1]),
                    ..Default::default()
                },
            },
            None,
        )];

        let mp_unreach = MpUnreachNlri {
            afi: Afi::LinkState,
            safi: Safi::LinkState,
            withdrawn_routes: vec![],
            ls_withdrawn: ls_entries,
            evpn_withdrawn: vec![],
            is_eor: false,
        };

        let unreach_bytes = write_attr_mp_unreach_nlri(&mp_unreach);
        let parsed = read_attr_mp_unreach_nlri(&unreach_bytes, DEFAULT_FORMAT).unwrap();

        assert_eq!(parsed.afi, Afi::LinkState);
        assert_eq!(parsed.safi, Safi::LinkState);
        assert!(parsed.withdrawn_routes.is_empty());
        assert_eq!(parsed.ls_withdrawn.len(), 1);
    }

    #[test]
    fn test_read_attr_mp_reach_nlri_ipv6() {
        // Common IPv6 header: AFI=IPv6, SAFI=1, next_hop=2001:db8::1
        let ipv6_header: &[u8] = &[
            0x00, 0x02, // AFI = IPv6 (2)
            0x01, // SAFI = 1 (unicast)
            0x10, // Next hop length = 16
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, // Next hop 2001:db8::1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // Reserved
        ];

        // (name, nlri_bytes, format, expected_nlri)
        let tests: Vec<(&str, &[u8], MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                // 2001:db8::/32
                &[0x20, 0x20, 0x01, 0x0d, 0xb8],
                DEFAULT_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: None,
                }],
            ),
            (
                "with add_path",
                // path_id=100, 2001:db8::/32
                &[0x00, 0x00, 0x00, 0x64, 0x20, 0x20, 0x01, 0x0d, 0xb8],
                ADDPATH_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: Some(PathId::from(100)),
                }],
            ),
        ];

        for (name, nlri_bytes, format, expected_nlri) in tests {
            let mut input = ipv6_header.to_vec();
            input.extend_from_slice(nlri_bytes);

            let result = read_attr_mp_reach_nlri(&input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv6, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(
                result.next_hop,
                NextHopAddr::Ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                "{name}"
            );
            assert_eq!(result.nlri, expected_nlri, "{name}");
        }
    }

    #[test]
    fn test_read_attr_mp_unreach_nlri_ipv4() {
        // (name, input, format, expected_withdrawn)
        let tests: Vec<(&str, Vec<u8>, MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                vec![
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    0x08, 0x0a, // Withdrawn: 10.0.0.0/8
                ],
                DEFAULT_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, None)],
            ),
            (
                "with add_path",
                vec![
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    // path_id=5, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x05, 0x08, 0x0a,
                ],
                ADDPATH_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, Some(PathId::from(5)))],
            ),
            (
                "with add_path same prefix different path_ids",
                vec![
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    // path_id=1, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x01, 0x08, 0x0a, // path_id=2, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x02, 0x08, 0x0a,
                ],
                ADDPATH_FORMAT,
                vec![
                    nlri_v4(10, 0, 0, 0, 8, Some(PathId::from(1))),
                    nlri_v4(10, 0, 0, 0, 8, Some(PathId::from(2))),
                ],
            ),
        ];

        for (name, input, format, expected_withdrawn) in tests {
            let result = read_attr_mp_unreach_nlri(&input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv4, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(result.withdrawn_routes, expected_withdrawn, "{name}");
        }
    }

    #[test]
    fn test_read_attr_mp_unreach_nlri_ipv6() {
        // (name, input, format, expected_withdrawn)
        let tests: Vec<(&str, &[u8], MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                &[
                    0x00, 0x02, // AFI = IPv6
                    0x01, // SAFI = unicast
                    0x20, 0x20, 0x01, 0x0d, 0xb8, // Withdrawn: 2001:db8::/32
                ],
                DEFAULT_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: None,
                }],
            ),
            (
                "with add_path",
                &[
                    0x00, 0x02, // AFI = IPv6
                    0x01, // SAFI = unicast
                    // path_id=7, 2001:db8::/32
                    0x00, 0x00, 0x00, 0x07, 0x20, 0x20, 0x01, 0x0d, 0xb8,
                ],
                ADDPATH_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: Some(PathId::from(7)),
                }],
            ),
        ];

        for (name, input, format, expected_withdrawn) in tests {
            let result = read_attr_mp_unreach_nlri(input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv6, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(result.withdrawn_routes, expected_withdrawn, "{name}");
        }
    }
}
