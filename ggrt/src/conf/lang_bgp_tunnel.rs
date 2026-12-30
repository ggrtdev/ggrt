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

//! `tunnel` blocks (RFC 9012).

use crate::conf::lang::{
    finish_statement, parse_err, parse_items, write_block, Item, ParseError, Token,
};
use crate::conf::lang_bgp::{check_once, expect_arg, parse_scalar, quote_word};
use crate::conf::lang_bgp_ls::{format_hex, parse_hex};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// `tunnel <name> { ... }` block (RFC 9012).
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelBlock {
    pub name: String,
    pub items: Vec<Item<TunnelStmt>>,
}

/// A statement of a `tunnel` block.
#[derive(Debug, Clone, PartialEq)]
pub enum TunnelStmt {
    Type(TunnelTypeConfig),
    /// Tunnel egress endpoint.
    Endpoint(IpAddr),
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

/// Tunnel type of a `tunnel` block (RFC 9012 Section 14.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelTypeConfig {
    L2tpv3,
    Gre,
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

impl fmt::Display for TunnelBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("tunnel {}", quote_word(&self.name)),
            &self.items,
        )
    }
}

impl fmt::Display for TunnelStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelStmt::Type(tunnel_type) => write!(f, "type {}", tunnel_type),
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

/// The rest of a `tunnel <name> { ... }` block, after the `{`.
pub(super) fn parse_tunnel_block(
    name: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<TunnelBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "tunnel", |key, line, tokens, pos| {
        if !matches!(key, "color" | "protocol" | "label" | "srgb") {
            check_once(&mut seen, key, line)?;
        }
        let stmt = match key {
            "type" => TunnelStmt::Type(parse_scalar(key, line, tokens, pos)?),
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
    Ok(TunnelBlock { name, items })
}

#[cfg(test)]
mod tests {
    use crate::conf::lang::parse;

    #[test]
    fn test_parse_tunnel_errors() {
        let cases = [
            (
                "type geneve",
                "invalid type 'geneve': expected one of l2tpv3, gre, ip-in-ip",
            ),
            ("type gre\n type vxlan", "duplicate 'type'"),
            (
                "endpoint 10.0.0.1\n endpoint 10.0.0.2",
                "duplicate 'endpoint'",
            ),
            ("endpoint next-hop", "invalid endpoint 'next-hop'"),
            ("protocol ipx", "invalid protocol 'ipx'"),
            ("vn-id 1\n vn-id 2", "duplicate 'vn-id'"),
            ("mac aa:bb:cc:dd:ee", "invalid mac 'aa:bb:cc:dd:ee'"),
            ("cookie dead", "invalid cookie 'dead'"),
            ("label-handling top", "invalid label-handling 'top'"),
            ("srgb 16000", "invalid srgb '16000'"),
            ("weight 1", "unknown tunnel directive 'weight'"),
            ("ds 256", "invalid ds '256'"),
            ("}\n tunnel t {", "duplicate 'tunnel t'"),
        ];
        for (body, expected) in cases {
            let err = parse(&format!("service bgp {{ tunnel t {{ {body} }} }}")).unwrap_err();
            assert!(err.message.contains(expected), "{body}: {}", err.message);
        }
    }
}
