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

//! `originate` lines: static routes.

use crate::conf::lang::{expect_word, parse_err, peek_kind, ParseError, Token, TokenKind};
use crate::conf::lang_bgp::{parse_list, quote_word};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Static route origination entry: `originate <prefix> nexthop <addr>
/// [<attribute> <value>]...`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OriginateRoute {
    pub prefix: String,
    pub nexthop: String,
    /// RFC 2545 link-local next hop, sent beside the global `nexthop`.
    pub link_local: Option<Ipv6Addr>,
    pub origin: RouteOrigin,
    pub as_path: Vec<AsSegment>,
    pub med: Option<u32>,
    pub local_pref: Option<u32>,
    pub atomic_aggregate: bool,
    /// ASN and address.
    pub aggregator: Option<(u32, Ipv4Addr)>,
    pub communities: Vec<u32>,
    /// Kept as text, e.g. `rt:65000:1` or `0x...`.
    pub ext_communities: Vec<String>,
    /// Global administrator and the two local data parts.
    pub large_communities: Vec<(u32, u32, u32)>,
    pub originator_id: Option<Ipv4Addr>,
    pub cluster_list: Vec<Ipv4Addr>,
    /// Name of a tunnel-set.
    pub tunnel_encap: Option<String>,
}

/// ORIGIN of an `originate` entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteOrigin {
    #[default]
    Igp,
    Egp,
    Incomplete,
}

/// AS_PATH segment of an `originate` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsSegment {
    pub segment_type: AsSegmentType,
    pub asns: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AsSegmentType {
    Sequence,
    Set,
    ConfedSequence,
    ConfedSet,
}

impl AsSegmentType {
    /// Brackets around the ASNs. None for a sequence.
    fn brackets(self) -> Option<(char, char)> {
        match self {
            AsSegmentType::Sequence => None,
            AsSegmentType::Set => Some(('{', '}')),
            AsSegmentType::ConfedSequence => Some(('(', ')')),
            AsSegmentType::ConfedSet => Some(('[', ']')),
        }
    }
}

impl fmt::Display for OriginateRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "originate {} nexthop {}",
            quote_word(&self.prefix),
            quote_word(&self.nexthop)
        )?;
        if let Some(addr) = &self.link_local {
            write!(f, " link-local {}", addr)?;
        }
        match self.origin {
            RouteOrigin::Igp => {}
            RouteOrigin::Egp => write!(f, " origin egp")?,
            RouteOrigin::Incomplete => write!(f, " origin incomplete")?,
        }
        if self.as_path.iter().any(|seg| !seg.asns.is_empty()) {
            write!(f, " as-path \"{}\"", format_as_path(&self.as_path))?;
        }
        if let Some(med) = self.med {
            write!(f, " med {}", med)?;
        }
        if let Some(local_pref) = self.local_pref {
            write!(f, " local-pref {}", local_pref)?;
        }
        if self.atomic_aggregate {
            write!(f, " atomic-aggregate")?;
        }
        if let Some((asn, addr)) = &self.aggregator {
            write!(f, " aggregator {}:{}", asn, addr)?;
        }
        write_list(f, "community", &self.communities, |value| {
            format!("{}:{}", value >> 16, value & 0xFFFF)
        })?;
        write_list(f, "ext-community", &self.ext_communities, |value| {
            value.clone()
        })?;
        write_list(
            f,
            "large-community",
            &self.large_communities,
            |(ga, ld1, ld2)| format!("{}:{}:{}", ga, ld1, ld2),
        )?;
        if let Some(id) = &self.originator_id {
            write!(f, " originator-id {}", id)?;
        }
        write_list(f, "cluster-list", &self.cluster_list, |id| id.to_string())?;
        if let Some(name) = &self.tunnel_encap {
            write!(f, " tunnel-encap {}", quote_word(name))?;
        }
        Ok(())
    }
}

/// ` <keyword> a,b,c`, or nothing for an empty list.
fn write_list<T>(
    f: &mut fmt::Formatter<'_>,
    keyword: &str,
    values: &[T],
    format: impl Fn(&T) -> String,
) -> fmt::Result {
    if values.is_empty() {
        return Ok(());
    }
    let values: Vec<String> = values.iter().map(format).collect();
    write!(f, " {} {}", keyword, quote_word(&values.join(",")))
}

/// Plain ASNs print as a sequence; `{}` a set, `()` a confed sequence, `[]`
/// a confed set. Empty segments are left out.
fn format_as_path(segments: &[AsSegment]) -> String {
    let mut parts = Vec::new();
    for seg in segments.iter().filter(|seg| !seg.asns.is_empty()) {
        let asns: Vec<String> = seg.asns.iter().map(|asn| asn.to_string()).collect();
        match seg.segment_type.brackets() {
            None => parts.push(asns.join(" ")),
            Some((open, close)) => parts.push(format!("{}{}{}", open, asns.join(" "), close)),
        }
    }
    parts.join(" ")
}

/// The inverse of `format_as_path`. Adjacent plain ASNs join one sequence.
fn parse_as_path(text: &str) -> Result<Vec<AsSegment>, String> {
    let invalid = |why: &str| format!("invalid as-path '{}': {}", text, why);
    let mut segments: Vec<AsSegment> = Vec::new();
    let mut open: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(&ch) = chars.peek() {
        let bracket = match ch {
            '{' => Some((AsSegmentType::Set, '}')),
            '(' => Some((AsSegmentType::ConfedSequence, ')')),
            '[' => Some((AsSegmentType::ConfedSet, ']')),
            _ => None,
        };
        if let Some((segment_type, close)) = bracket {
            chars.next();
            if open.is_some() {
                return Err(invalid("nested segment"));
            }
            open = Some(close);
            segments.push(AsSegment {
                segment_type,
                asns: vec![],
            });
        } else if matches!(ch, '}' | ')' | ']') {
            chars.next();
            if open.take() != Some(ch) {
                return Err(invalid("unmatched closing bracket"));
            }
            if segments.last().is_some_and(|seg| seg.asns.is_empty()) {
                return Err(invalid("empty segment"));
            }
        } else if ch.is_whitespace() {
            chars.next();
        } else if ch.is_ascii_digit() {
            let mut digits = String::new();
            while let Some(&digit) = chars.peek() {
                if !digit.is_ascii_digit() {
                    break;
                }
                digits.push(digit);
                chars.next();
            }
            let asn: u32 = digits.parse().map_err(|_| invalid("ASN out of range"))?;
            let in_sequence = open.is_none()
                && segments
                    .last()
                    .is_some_and(|seg| seg.segment_type == AsSegmentType::Sequence);
            match segments.last_mut() {
                Some(seg) if open.is_some() || in_sequence => seg.asns.push(asn),
                _ => segments.push(AsSegment {
                    segment_type: AsSegmentType::Sequence,
                    asns: vec![asn],
                }),
            }
        } else {
            return Err(invalid("unexpected character"));
        }
    }
    if open.is_some() {
        return Err(invalid("unclosed segment"));
    }
    Ok(segments)
}

/// `AA:NN` or a decimal value.
fn parse_comm(value: &str) -> Option<u32> {
    if let Ok(number) = value.parse::<u32>() {
        return Some(number);
    }
    let (high, low) = value.split_once(':')?;
    let high = high.parse::<u16>().ok()?;
    let low = low.parse::<u16>().ok()?;
    Some((high as u32) << 16 | low as u32)
}

/// `GA:LD1:LD2`.
fn parse_large_comm(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split(':').map(|part| part.parse::<u32>().ok());
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Some(ga)), Some(Some(ld1)), Some(Some(ld2)), None) => Some((ga, ld1, ld2)),
        _ => None,
    }
}

/// `<asn>:<ipv4>`.
fn parse_aggregator(value: &str) -> Option<(u32, Ipv4Addr)> {
    let (asn, addr) = value.split_once(':')?;
    Some((asn.parse().ok()?, addr.parse().ok()?))
}

/// Consume the body of an `originate <prefix> nexthop <addr> [<attribute>
/// <value>]...` line. The leading `originate` keyword is already consumed by
/// the caller.
pub(super) fn parse_originate_setting(
    tokens: &[Token],
    pos: &mut usize,
    line: usize,
) -> Result<OriginateRoute, ParseError> {
    let prefix = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "originate requires a prefix"))?
        .0;
    let kw = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "originate requires 'nexthop <addr>'"))?
        .0;
    if kw != "nexthop" {
        return Err(parse_err(line, format!("expected 'nexthop', got '{}'", kw)));
    }
    let nexthop = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "nexthop requires an address"))?
        .0;
    let mut route = OriginateRoute {
        prefix,
        nexthop,
        ..Default::default()
    };
    let mut seen: Vec<String> = Vec::new();
    while let Some(TokenKind::Word(_)) = peek_kind(tokens, *pos) {
        let (key, _) = expect_word(tokens, pos)?;
        if seen.contains(&key) {
            return Err(parse_err(line, format!("duplicate '{}' in originate", key)));
        }
        seen.push(key.clone());
        if key == "atomic-aggregate" {
            route.atomic_aggregate = true;
            continue;
        }
        let value = expect_word(tokens, pos)
            .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
            .0;
        let invalid = || parse_err(line, format!("invalid {} '{}'", key, value));
        match key.as_str() {
            "link-local" => route.link_local = Some(value.parse().map_err(|_| invalid())?),
            "origin" => {
                route.origin = match value.as_str() {
                    "igp" => RouteOrigin::Igp,
                    "egp" => RouteOrigin::Egp,
                    "incomplete" => RouteOrigin::Incomplete,
                    _ => {
                        return Err(parse_err(
                            line,
                            format!("origin must be igp, egp or incomplete, got '{}'", value),
                        ))
                    }
                }
            }
            "as-path" => {
                route.as_path = parse_as_path(&value).map_err(|err| parse_err(line, err))?
            }
            "med" => route.med = Some(value.parse().map_err(|_| invalid())?),
            "local-pref" => route.local_pref = Some(value.parse().map_err(|_| invalid())?),
            "aggregator" => route.aggregator = Some(parse_aggregator(&value).ok_or_else(invalid)?),
            "community" => {
                route.communities = parse_list(&value, parse_comm).ok_or_else(invalid)?
            }
            "ext-community" => {
                route.ext_communities = value.split(',').map(str::to_string).collect()
            }
            "large-community" => {
                route.large_communities =
                    parse_list(&value, parse_large_comm).ok_or_else(invalid)?
            }
            "originator-id" => route.originator_id = Some(value.parse().map_err(|_| invalid())?),
            "cluster-list" => {
                route.cluster_list =
                    parse_list(&value, |item| item.parse().ok()).ok_or_else(invalid)?
            }
            "tunnel-encap" => route.tunnel_encap = Some(value),
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown originate attribute '{}'", key),
                ))
            }
        }
    }
    Ok(route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::lang::parse;
    use crate::conf::lang_bgp::Setting;

    #[test]
    fn test_parse_originate() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert!(body.settings().any(|setting| setting
            == &Setting::Originate(Box::new(OriginateRoute {
                prefix: "172.23.211.0/27".to_string(),
                nexthop: "192.168.217.19".to_string(),
                ..Default::default()
            }))));
        assert!(body.settings().any(|setting| setting
            == &Setting::Originate(Box::new(OriginateRoute {
                prefix: "fd0d:fbde:bca5::/48".to_string(),
                nexthop: "fe80::ade1".to_string(),
                ..Default::default()
            }))));
    }

    #[test]
    fn test_parse_originate_missing_nexthop() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n originate 10.0.0.0/24 }").unwrap_err();
        assert!(
            err.message.contains("nexthop"),
            "expected nexthop in error: {}",
            err.message
        );
    }

    #[test]
    fn test_as_path_round_trip() {
        let seg = |segment_type, asns: &[u32]| AsSegment {
            segment_type,
            asns: asns.to_vec(),
        };
        let cases = vec![
            ("", vec![]),
            ("65010", vec![seg(AsSegmentType::Sequence, &[65010])]),
            (
                "65010 65020 {65030 65040}",
                vec![
                    seg(AsSegmentType::Sequence, &[65010, 65020]),
                    seg(AsSegmentType::Set, &[65030, 65040]),
                ],
            ),
            (
                "(65001 65002) [65003] 65010 {4200000000}",
                vec![
                    seg(AsSegmentType::ConfedSequence, &[65001, 65002]),
                    seg(AsSegmentType::ConfedSet, &[65003]),
                    seg(AsSegmentType::Sequence, &[65010]),
                    seg(AsSegmentType::Set, &[4200000000]),
                ],
            ),
        ];
        for (text, segments) in cases {
            assert_eq!(parse_as_path(text).unwrap(), segments, "{}", text);
            assert_eq!(format_as_path(&segments), text);
        }
    }

    #[test]
    fn test_parse_originate_bad_attribute() {
        let cases = [
            ("origin bgp", "origin must be"),
            ("med x", "invalid med"),
            ("local-pref", "requires a value"),
            ("med 1 med 2", "duplicate 'med'"),
            ("color 5", "unknown originate attribute 'color'"),
            ("link-local 1.1.1.1", "invalid link-local"),
            ("as-path \"{65001\"", "unclosed segment"),
            ("as-path \"{}\"", "empty segment"),
            ("as-path \"{65001 (65002)}\"", "nested segment"),
            ("as-path \"65001}\"", "unmatched closing bracket"),
            ("as-path \"65001 x\"", "unexpected character"),
            ("as-path 4294967296", "ASN out of range"),
            ("aggregator 65001", "invalid aggregator"),
            ("community 65536:1", "invalid community"),
            ("community 1:2,x", "invalid community"),
            ("large-community 1:2", "invalid large-community"),
            ("originator-id ::1", "invalid originator-id"),
            ("cluster-list 1.1.1", "invalid cluster-list"),
        ];
        for (attrs, want) in cases {
            let input = format!(
                "service bgp {{ asn 1\n router-id 1.1.1.1\n originate 10.0.0.0/24 nexthop 1.2.3.4 {}\n}}",
                attrs
            );
            let err = parse(&input).unwrap_err();
            assert!(err.message.contains(want), "{}: {}", attrs, err.message);
        }
    }

    #[test]
    fn test_parse_originate_wrong_keyword() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n originate 10.0.0.0/24 via 1.2.3.4 }")
                .unwrap_err();
        assert!(
            err.message.contains("expected 'nexthop'"),
            "expected wrong-keyword error: {}",
            err.message
        );
    }
}
