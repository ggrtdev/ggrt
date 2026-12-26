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

//! `tunnel-set` blocks (RFC 9012).

use crate::conf::lang::{
    finish_statement, parse_err, parse_items, stmts, write_block, Item, ParseError, Token,
};
use crate::conf::lang_bgp::{check_once, expect_arg, open_block, parse_scalar, quote_word};
use crate::conf::lang_bgp_ls::{format_hex, parse_hex};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// `tunnel-set <name> { tunnel <type> { ... } }` block (RFC 9012).
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelSetBlock {
    pub name: String,
    pub items: Vec<Item<TunnelBlock>>,
}

impl TunnelSetBlock {
    pub fn tunnels(&self) -> impl Iterator<Item = &TunnelBlock> {
        stmts(&self.items)
    }
}

/// `tunnel <type> { ... }` block of a tunnel-set.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TunnelBlock {
    pub tunnel_type: TunnelTypeConfig,
    pub items: Vec<Item<TunnelStmt>>,
}

/// A statement of a `tunnel` block.
#[derive(Debug, Clone, PartialEq)]
pub enum TunnelStmt {
    Endpoint(TunnelEndpointConfig),
    Color(u32),
    Protocol(TunnelProtocol),
    Ds(u8),
    VnId(u32),
    Mac(MacAddr),
    SessionId(u32),
    Cookie(Vec<u8>),
    Key(u32),
    UdpPort(u16),
    LabelHandling(TunnelLabelHandling),
    Label(u32),
    LabelIndex(u32),
    Srgb(LabelRange),
}

/// Tunnel egress endpoint of a `tunnel` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelEndpointConfig {
    NextHop,
    Addr(IpAddr),
}

/// Tunnel type of a `tunnel` block (RFC 9012 Section 14.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelTypeConfig {
    L2tpv3,
    Gre,
    #[default]
    IpInIp,
    Vxlan,
    Nvgre,
    MplsInGre,
    MplsInUdp,
}

/// Payload of a tunnel (RFC 9012 Section 3.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelProtocol {
    Ipv4,
    Ipv6,
    Mpls,
}

/// Embedded label handling of a VXLAN or NVGRE tunnel (RFC 9012 Section 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelLabelHandling {
    /// The label tops the payload's label stack.
    Payload,
    /// The label goes in the virtual network ID.
    VnId,
}

/// MAC address, `aa:bb:cc:dd:ee:ff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

/// Label range `<first>-<last>`, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelRange {
    pub first: u32,
    pub last: u32,
}

impl TunnelBlock {
    pub fn endpoint(&self) -> Option<TunnelEndpointConfig> {
        stmts(&self.items).find_map(|stmt| match stmt {
            TunnelStmt::Endpoint(endpoint) => Some(*endpoint),
            _ => None,
        })
    }
}

impl fmt::Display for TunnelSetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("tunnel-set {}", quote_word(&self.name)),
            &self.items,
        )
    }
}

impl fmt::Display for TunnelBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, &format!("tunnel {}", self.tunnel_type), &self.items)
    }
}

impl fmt::Display for TunnelStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelStmt::Endpoint(endpoint) => write!(f, "endpoint {}", endpoint),
            TunnelStmt::Color(color) => write!(f, "color {}", color),
            TunnelStmt::Protocol(protocol) => write!(f, "protocol {}", protocol),
            TunnelStmt::Ds(ds) => write!(f, "ds {}", ds),
            TunnelStmt::VnId(vn_id) => write!(f, "vn-id {}", vn_id),
            TunnelStmt::Mac(mac) => write!(f, "mac {}", mac),
            TunnelStmt::SessionId(session_id) => write!(f, "session-id {}", session_id),
            TunnelStmt::Cookie(cookie) => write!(f, "cookie {}", format_hex(cookie)),
            TunnelStmt::Key(key) => write!(f, "key {}", key),
            TunnelStmt::UdpPort(port) => write!(f, "udp-port {}", port),
            TunnelStmt::LabelHandling(handling) => write!(f, "label-handling {}", handling),
            TunnelStmt::Label(label) => write!(f, "label {}", label),
            TunnelStmt::LabelIndex(index) => write!(f, "label-index {}", index),
            TunnelStmt::Srgb(range) => write!(f, "srgb {}", range),
        }
    }
}

impl fmt::Display for TunnelEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelEndpointConfig::NextHop => write!(f, "next-hop"),
            TunnelEndpointConfig::Addr(addr) => write!(f, "{}", addr),
        }
    }
}

impl FromStr for TunnelEndpointConfig {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "next-hop" {
            return Ok(TunnelEndpointConfig::NextHop);
        }
        value
            .parse()
            .map(TunnelEndpointConfig::Addr)
            .map_err(|_| "expected an address or next-hop".to_string())
    }
}

impl fmt::Display for TunnelProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelProtocol::Ipv4 => write!(f, "ipv4"),
            TunnelProtocol::Ipv6 => write!(f, "ipv6"),
            TunnelProtocol::Mpls => write!(f, "mpls"),
        }
    }
}

impl FromStr for TunnelProtocol {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ipv4" => Ok(TunnelProtocol::Ipv4),
            "ipv6" => Ok(TunnelProtocol::Ipv6),
            "mpls" => Ok(TunnelProtocol::Mpls),
            _ => Err("expected ipv4, ipv6 or mpls".to_string()),
        }
    }
}

impl TunnelTypeConfig {
    const NAMES: [(TunnelTypeConfig, &'static str); 7] = [
        (TunnelTypeConfig::L2tpv3, "l2tpv3"),
        (TunnelTypeConfig::Gre, "gre"),
        (TunnelTypeConfig::IpInIp, "ip-in-ip"),
        (TunnelTypeConfig::Vxlan, "vxlan"),
        (TunnelTypeConfig::Nvgre, "nvgre"),
        (TunnelTypeConfig::MplsInGre, "mpls-in-gre"),
        (TunnelTypeConfig::MplsInUdp, "mpls-in-udp"),
    ];
}

impl fmt::Display for TunnelTypeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = Self::NAMES
            .iter()
            .find(|(tunnel_type, _)| tunnel_type == self)
            .map_or("", |(_, name)| name);
        write!(f, "{}", name)
    }
}

impl FromStr for TunnelTypeConfig {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::NAMES
            .iter()
            .find(|(_, name)| *name == value)
            .map(|(tunnel_type, _)| *tunnel_type)
            .ok_or_else(|| {
                let names: Vec<&str> = Self::NAMES.iter().map(|(_, name)| *name).collect();
                format!("expected one of {}", names.join(", "))
            })
    }
}

impl fmt::Display for TunnelLabelHandling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelLabelHandling::Payload => write!(f, "payload"),
            TunnelLabelHandling::VnId => write!(f, "vn-id"),
        }
    }
}

impl FromStr for TunnelLabelHandling {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "payload" => Ok(TunnelLabelHandling::Payload),
            "vn-id" => Ok(TunnelLabelHandling::VnId),
            _ => Err("expected payload or vn-id".to_string()),
        }
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let octets: Vec<String> = self.0.iter().map(|byte| format!("{:02x}", byte)).collect();
        write!(f, "{}", octets.join(":"))
    }
}

impl FromStr for MacAddr {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let octets: Vec<u8> = value
            .split(':')
            .map(|octet| match octet.len() {
                1 | 2 => u8::from_str_radix(octet, 16).ok(),
                _ => None,
            })
            .collect::<Option<_>>()
            .ok_or("expected aa:bb:cc:dd:ee:ff")?;
        octets
            .try_into()
            .map(MacAddr)
            .map_err(|_| "expected aa:bb:cc:dd:ee:ff".to_string())
    }
}

impl fmt::Display for LabelRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.first, self.last)
    }
}

impl FromStr for LabelRange {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (first, last) = value
            .split_once('-')
            .and_then(|(first, last)| Some((first.parse().ok()?, last.parse().ok()?)))
            .ok_or("expected <first>-<last>")?;
        Ok(LabelRange { first, last })
    }
}

/// The `tunnel` blocks of a tunnel-set.
pub(super) fn parse_tunnel_set_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<TunnelBlock>>, ParseError> {
    parse_items(tokens, pos, "tunnel-set", |key, line, tokens, pos| {
        if key != "tunnel" {
            return Err(parse_err(
                line,
                format!("unknown tunnel-set directive '{}'", key),
            ));
        }
        let name = expect_arg(key, "a tunnel type", line, tokens, pos)?;
        let tunnel_type = name
            .parse()
            .map_err(|err| parse_err(line, format!("invalid tunnel type '{}': {}", name, err)))?;
        open_block(tokens, pos)?;
        let block = parse_tunnel_block(tunnel_type, tokens, pos)?;
        if block.endpoint().is_none() {
            return Err(parse_err(line, "tunnel requires an endpoint"));
        }
        Ok(block)
    })
}

fn parse_tunnel_block(
    tunnel_type: TunnelTypeConfig,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<TunnelBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "tunnel", |key, line, tokens, pos| {
        if !matches!(key, "color" | "protocol" | "label" | "srgb") {
            check_once(&mut seen, key, line)?;
        }
        let stmt = match key {
            "endpoint" => TunnelStmt::Endpoint(parse_scalar(key, line, tokens, pos)?),
            "color" => TunnelStmt::Color(parse_scalar(key, line, tokens, pos)?),
            "protocol" => TunnelStmt::Protocol(parse_scalar(key, line, tokens, pos)?),
            "ds" => TunnelStmt::Ds(parse_scalar(key, line, tokens, pos)?),
            "vn-id" => TunnelStmt::VnId(parse_scalar(key, line, tokens, pos)?),
            "mac" => TunnelStmt::Mac(parse_scalar(key, line, tokens, pos)?),
            "session-id" => TunnelStmt::SessionId(parse_scalar(key, line, tokens, pos)?),
            "cookie" => {
                let value = expect_arg(key, "a value", line, tokens, pos)?;
                let cookie = parse_hex(&value).ok_or_else(|| {
                    parse_err(
                        line,
                        format!("invalid cookie '{}': expected 0x and hex", value),
                    )
                })?;
                finish_statement(tokens, pos)?;
                TunnelStmt::Cookie(cookie)
            }
            "key" => TunnelStmt::Key(parse_scalar(key, line, tokens, pos)?),
            "udp-port" => TunnelStmt::UdpPort(parse_scalar(key, line, tokens, pos)?),
            "label-handling" => TunnelStmt::LabelHandling(parse_scalar(key, line, tokens, pos)?),
            "label" => TunnelStmt::Label(parse_scalar(key, line, tokens, pos)?),
            "label-index" => TunnelStmt::LabelIndex(parse_scalar(key, line, tokens, pos)?),
            "srgb" => TunnelStmt::Srgb(parse_scalar(key, line, tokens, pos)?),
            other => {
                return Err(parse_err(
                    line,
                    format!("unknown tunnel directive '{}'", other),
                ))
            }
        };
        Ok(stmt)
    })?;
    Ok(TunnelBlock { tunnel_type, items })
}

#[cfg(test)]
mod tests {
    use crate::conf::lang::parse;

    #[test]
    fn test_parse_tunnel_set_errors() {
        let cases = [
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { color 10 } } }",
                "tunnel requires an endpoint",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint 10.0.0.1\n endpoint 10.0.0.2 } } }",
                "duplicate 'endpoint'",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint here } } }",
                "invalid endpoint 'here'",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint next-hop\n protocol ipx } } }",
                "invalid protocol 'ipx'",
            ),
            (
                "service bgp { tunnel-set t { tunnel vxlan { endpoint next-hop\n vn-id 1\n vn-id 2 } } }",
                "duplicate 'vn-id'",
            ),
            (
                "service bgp { tunnel-set t { tunnel vxlan { endpoint next-hop\n mac aa:bb:cc:dd:ee } } }",
                "invalid mac 'aa:bb:cc:dd:ee'",
            ),
            (
                "service bgp { tunnel-set t { tunnel l2tpv3 { endpoint next-hop\n cookie dead } } }",
                "invalid cookie 'dead'",
            ),
            (
                "service bgp { tunnel-set t { tunnel vxlan { endpoint next-hop\n label-handling top } } }",
                "invalid label-handling 'top'",
            ),
            (
                "service bgp { tunnel-set t { tunnel gre { endpoint next-hop\n srgb 16000 } } }",
                "invalid srgb '16000'",
            ),
            (
                "service bgp { tunnel-set t { tunnel geneve { endpoint next-hop } } }",
                "invalid tunnel type 'geneve': expected one of l2tpv3, gre, ip-in-ip",
            ),
            (
                "service bgp { tunnel-set t { tunnel gre { endpoint next-hop\n weight 1 } } }",
                "unknown tunnel directive 'weight'",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint next-hop\n ds 256 } } }",
                "invalid ds '256'",
            ),
            (
                "service bgp { tunnel-set t { endpoint next-hop } }",
                "unknown tunnel-set directive 'endpoint'",
            ),
            (
                "service bgp { policy p { statement { match tunnel-color red } } }",
                "invalid tunnel-color 'red'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }
}
