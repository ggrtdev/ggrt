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

//! BGP-specific AST types and parsing for the ggrt config language.
//!
//! ## Grammar (BGP scope)
//!
//! ```text
//! bgp_body     = (setting | peer | policy | prefix_list | bmp_server | rpki_cache)*
//! peer         = "peer" NAME '{' (setting | family)* '}'
//! family       = "family" AFI SAFI '{' family_dir* '}'
//! family_dir   = ("export" | "import") "policy" NAME
//! policy       = "policy" NAME '{' policy_rule* '}'
//! policy_rule  = "match" NAME ACTION | "default" ACTION
//! prefix_list  = "prefix-list" NAME '{' PREFIX* '}'
//! bmp_server   = "bmp-server" ADDR '{' bmp_directive* '}'
//! bmp_directive = "statistics-timeout" N
//! rpki_cache   = "rpki-cache" ADDR '{' rpki_directive* '}'
//! rpki_directive = "preference" N | "transport" ("tcp" | "ssh")
//!                | "ssh-username" NAME | "ssh-private-key-file" PATH
//!                | "ssh-known-hosts-file" PATH
//!                | "retry-interval" N | "refresh-interval" N | "expire-interval" N
//! setting      = KEY VALUE NEWLINE
//! ```

pub use crate::conf::lang_bgp_ls::*;
pub use crate::conf::lang_bgp_peer::*;
pub use crate::conf::lang_bgp_policy::*;
pub use crate::conf::lang_bgp_tunnel::*;

use crate::conf::bgp::{PeerAddr, TransportType};
use crate::conf::lang::{
    expect_open_brace, expect_word, finish_statement, parse_err, parse_items, peek_kind,
    skip_newlines, stmts, stmts_mut, take_word, write_block, Item, ParseError, Token, TokenKind,
};
use crate::conf::lang_bgp_ls::parse_originate_ls_block;
use crate::conf::lang_bgp_peer::{parse_llgr_block, parse_peer_block};
use crate::conf::lang_bgp_policy::{
    parse_policy_block, parse_prefix_list_block, parse_word_list_block,
};
use crate::conf::lang_bgp_tunnel::parse_tunnel_set_block;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Body of `service bgp { ... }`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BgpServiceBody {
    pub items: Vec<Item<BgpStmt>>,
}

/// A statement of `service bgp { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub enum BgpStmt {
    Setting(Setting),
    Peer(PeerBlock),
    Policy(PolicyBlock),
    PrefixList(PrefixListBlock),
    NeighborSet(NeighborSetBlock),
    AsPathSet(AsPathSetBlock),
    CommunitySet(CommunitySetBlock),
    ExtCommunitySet(ExtCommunitySetBlock),
    LargeCommunitySet(LargeCommunitySetBlock),
    TunnelSet(TunnelSetBlock),
    BmpServer(BmpServerBlock),
    RpkiCache(RpkiCacheBlock),
    BgpLs(BgpLsBlock),
    Telemetry(TelemetryBlock),
    OriginateLs(OriginateLsBlock),
    GracefulRestart(ServerGracefulRestartBlock),
    Llgr(LlgrBlock),
}

impl BgpServiceBody {
    pub fn settings(&self) -> impl Iterator<Item = &Setting> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Setting(value) => Some(value),
            _ => None,
        })
    }

    pub fn peers(&self) -> impl Iterator<Item = &PeerBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Peer(value) => Some(value),
            _ => None,
        })
    }

    pub fn peers_mut(&mut self) -> impl Iterator<Item = &mut PeerBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::Peer(value) => Some(value),
            _ => None,
        })
    }

    pub fn policies(&self) -> impl Iterator<Item = &PolicyBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Policy(value) => Some(value),
            _ => None,
        })
    }

    pub fn policies_mut(&mut self) -> impl Iterator<Item = &mut PolicyBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::Policy(value) => Some(value),
            _ => None,
        })
    }

    pub fn prefix_lists(&self) -> impl Iterator<Item = &PrefixListBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::PrefixList(value) => Some(value),
            _ => None,
        })
    }

    pub fn prefix_lists_mut(&mut self) -> impl Iterator<Item = &mut PrefixListBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::PrefixList(value) => Some(value),
            _ => None,
        })
    }

    pub fn neighbor_sets(&self) -> impl Iterator<Item = &NeighborSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::NeighborSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn as_path_sets(&self) -> impl Iterator<Item = &AsPathSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::AsPathSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn community_sets(&self) -> impl Iterator<Item = &CommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::CommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn ext_community_sets(&self) -> impl Iterator<Item = &ExtCommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::ExtCommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn large_community_sets(&self) -> impl Iterator<Item = &LargeCommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::LargeCommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn tunnel_sets(&self) -> impl Iterator<Item = &TunnelSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::TunnelSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn bmp_servers(&self) -> impl Iterator<Item = &BmpServerBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::BmpServer(value) => Some(value),
            _ => None,
        })
    }

    pub fn bmp_servers_mut(&mut self) -> impl Iterator<Item = &mut BmpServerBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::BmpServer(value) => Some(value),
            _ => None,
        })
    }

    pub fn rpki_caches(&self) -> impl Iterator<Item = &RpkiCacheBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::RpkiCache(value) => Some(value),
            _ => None,
        })
    }

    pub fn rpki_caches_mut(&mut self) -> impl Iterator<Item = &mut RpkiCacheBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::RpkiCache(value) => Some(value),
            _ => None,
        })
    }

    pub fn bgp_ls_blocks(&self) -> impl Iterator<Item = &BgpLsBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::BgpLs(value) => Some(value),
            _ => None,
        })
    }

    pub fn bgp_ls_blocks_mut(&mut self) -> impl Iterator<Item = &mut BgpLsBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::BgpLs(value) => Some(value),
            _ => None,
        })
    }

    pub fn telemetry_blocks(&self) -> impl Iterator<Item = &TelemetryBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::Telemetry(value) => Some(value),
            _ => None,
        })
    }

    pub fn telemetry_blocks_mut(&mut self) -> impl Iterator<Item = &mut TelemetryBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BgpStmt::Telemetry(value) => Some(value),
            _ => None,
        })
    }

    pub fn originate_ls(&self) -> impl Iterator<Item = &OriginateLsBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BgpStmt::OriginateLs(value) => Some(value),
            _ => None,
        })
    }

    /// The `bgp-ls` block.
    pub fn bgp_ls(&self) -> Option<&BgpLsBlock> {
        self.bgp_ls_blocks().next()
    }

    /// The `graceful-restart` block.
    pub fn graceful_restart(&self) -> Option<&ServerGracefulRestartBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpStmt::GracefulRestart(value) => Some(value),
            _ => None,
        })
    }

    pub fn graceful_restart_mut(&mut self) -> Option<&mut ServerGracefulRestartBlock> {
        stmts_mut(&mut self.items).find_map(|stmt| match stmt {
            BgpStmt::GracefulRestart(value) => Some(value),
            _ => None,
        })
    }

    /// The `llgr` block.
    pub fn llgr(&self) -> Option<&LlgrBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpStmt::Llgr(value) => Some(value),
            _ => None,
        })
    }

    /// The `telemetry` block.
    pub fn telemetry(&self) -> Option<&TelemetryBlock> {
        self.telemetry_blocks().next()
    }
}

/// Typed config setting. Values are parsed at parse time.
/// Boolean settings (next-hop-self, passive, etc.) take "true" or "false".
#[derive(Debug, Clone, PartialEq)]
pub enum Setting {
    Asn(u32),
    RouterId(Ipv4Addr),
    ListenAddr(String),
    LogLevel(String),
    HoldTime(u16),
    ConnectRetry(u64),
    ClusterId(Ipv4Addr),
    SysName(String),
    SysDescr(String),
    EnhancedRrStaleTtl(u64),
    Address(String),
    RemoteAs(u32),
    Port(u16),
    Md5KeyFile(String),
    TtlMin(u8),
    LocalAddr(IpAddr),
    NextHopSelf(bool),
    Passive(bool),
    RrClient(bool),
    RsClient(bool),
    GracefulShutdown(bool),
    Originate(Box<OriginateRoute>),
    DelayOpenTimeSecs(u64),
    IdleHoldTimeSecs(u64),
    DampPeerOscillations(bool),
    AllowAutomaticStop(bool),
    SendNotificationWithoutOpen(bool),
    MinRouteAdvertisementIntervalSecs(u64),
    EnforceFirstAs(bool),
    SendRpkiCommunity(bool),
    ExtendedNextHop(bool),
    TunnelEncapAccept(bool),
    TunnelEncapSend(bool),
    Multihop(bool),
    AdminDown(bool),
    AddPathReceive(bool),
}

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

/// A comma-separated list.
pub(super) fn parse_list<T>(value: &str, parse: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    value.split(',').map(parse).collect()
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

pub(super) fn to_strings<T: ToString>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Whether a word prints and parses back unchanged.
pub(crate) fn is_printable_word(word: &str) -> bool {
    !word.contains(|ch: char| ch == '"' || ch.is_control())
}

/// Each statement of `items` quoted where needed.
pub(super) fn quoted(items: &[Item<String>]) -> Vec<Item<String>> {
    items
        .iter()
        .map(|item| match item {
            Item::Stmt(word) => Item::Stmt(quote_word(word)),
            Item::Comment(text) => Item::Comment(text.clone()),
            Item::Newline => Item::Newline,
        })
        .collect()
}

/// A word, quoted when it is empty or has spaces or config syntax characters.
pub(super) fn quote_word(word: &str) -> String {
    if word.is_empty() || word.contains(|ch: char| ch.is_whitespace() || "#{}".contains(ch)) {
        format!("\"{}\"", word)
    } else {
        word.to_string()
    }
}

/// `graceful-restart { ... }` block of `service bgp` (RFC 4724).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ServerGracefulRestartBlock {
    pub items: Vec<Item<ServerGracefulRestartStmt>>,
}

/// A statement of the `graceful-restart` block of `service bgp`.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerGracefulRestartStmt {
    /// Seconds.
    SelectionDeferralTime(u16),
}

impl ServerGracefulRestartStmt {
    /// The key this statement sets.
    pub fn key(&self) -> ServerGracefulRestartKey {
        match self {
            ServerGracefulRestartStmt::SelectionDeferralTime(_) => {
                ServerGracefulRestartKey::SelectionDeferralTime
            }
        }
    }
}

impl ServerGracefulRestartBlock {
    pub fn selection_deferral_time(&self) -> Option<u16> {
        stmts(&self.items)
            .map(|stmt| match stmt {
                ServerGracefulRestartStmt::SelectionDeferralTime(value) => *value,
            })
            .next()
    }
}

/// `bmp-server <ADDR> { ... }` block. Mirrors `conf::bgp::BmpConfig`.
#[derive(Debug, Clone, PartialEq)]
pub struct BmpServerBlock {
    pub addr: String,
    pub items: Vec<Item<BmpServerStmt>>,
}

/// A statement of a `bmp-server` block.
#[derive(Debug, Clone, PartialEq)]
pub enum BmpServerStmt {
    StatisticsTimeout(u64),
}

impl BmpServerBlock {
    /// The `statistics-timeout` of the block.
    pub fn statistics_timeout(&self) -> Option<u64> {
        stmts(&self.items).next().map(|stmt| match stmt {
            BmpServerStmt::StatisticsTimeout(value) => *value,
        })
    }
}

/// `bgp-ls { ... }` block. Mirrors operational fields of `conf::bgp::BgpLsConfig`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BgpLsBlock {
    pub items: Vec<Item<BgpLsStmt>>,
}

/// A statement of a `bgp-ls` block.
#[derive(Debug, Clone, PartialEq)]
pub enum BgpLsStmt {
    InstanceId(u64),
    MaxLsEntries(u32),
}

impl BgpLsStmt {
    /// The key this statement sets.
    pub fn key(&self) -> BgpLsKey {
        match self {
            BgpLsStmt::InstanceId(_) => BgpLsKey::InstanceId,
            BgpLsStmt::MaxLsEntries(_) => BgpLsKey::MaxLsEntries,
        }
    }
}

impl BgpLsBlock {
    /// The `instance-id` of the block.
    pub fn instance_id(&self) -> Option<u64> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpLsStmt::InstanceId(value) => Some(*value),
            _ => None,
        })
    }

    /// The `max-ls-entries` of the block.
    pub fn max_ls_entries(&self) -> Option<u32> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpLsStmt::MaxLsEntries(value) => Some(*value),
            _ => None,
        })
    }
}

/// `telemetry { ... }` block. Mirrors `conf::bgp::TelemetryConfig`.
/// `json` and `cloudwatch-emf` are mutually exclusive (both render metrics to
/// the same stdout stream); enforced at parse time.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TelemetryBlock {
    pub items: Vec<Item<TelemetryStmt>>,
}

/// A statement of a `telemetry` block.
#[derive(Debug, Clone, PartialEq)]
pub enum TelemetryStmt {
    Json(JsonBlock),
    CloudwatchEmf(CloudwatchEmfBlock),
    Prometheus(PrometheusBlock),
}

impl TelemetryBlock {
    pub fn json_blocks(&self) -> impl Iterator<Item = &JsonBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::Json(value) => Some(value),
            _ => None,
        })
    }

    pub fn cloudwatch_emf_blocks(&self) -> impl Iterator<Item = &CloudwatchEmfBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::CloudwatchEmf(value) => Some(value),
            _ => None,
        })
    }

    pub fn prometheus_blocks(&self) -> impl Iterator<Item = &PrometheusBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::Prometheus(value) => Some(value),
            _ => None,
        })
    }

    pub fn prometheus_blocks_mut(&mut self) -> impl Iterator<Item = &mut PrometheusBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::Prometheus(value) => Some(value),
            _ => None,
        })
    }

    /// Whether the block has a `json` block.
    pub fn json(&self) -> bool {
        self.json_blocks().next().is_some()
    }

    /// The `cloudwatch-emf` block.
    pub fn cloudwatch_emf(&self) -> Option<&CloudwatchEmfBlock> {
        self.cloudwatch_emf_blocks().next()
    }

    /// The `prometheus` block.
    pub fn prometheus(&self) -> Option<&PrometheusBlock> {
        self.prometheus_blocks().next()
    }
}

/// `json { }` sub-block of telemetry. It has no statements.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct JsonBlock {
    pub items: Vec<Item<NoStmt>>,
}

/// The statements of a block that has none.
#[derive(Debug, Clone, PartialEq)]
pub enum NoStmt {}

/// `cloudwatch-emf { ... }` sub-block of telemetry.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CloudwatchEmfBlock {
    pub items: Vec<Item<CloudwatchEmfStmt>>,
}

/// A statement of a `cloudwatch-emf` block.
#[derive(Debug, Clone, PartialEq)]
pub enum CloudwatchEmfStmt {
    Namespace(String),
}

impl CloudwatchEmfBlock {
    /// The `namespace` of the block.
    pub fn namespace(&self) -> Option<&str> {
        stmts(&self.items).next().map(|stmt| match stmt {
            CloudwatchEmfStmt::Namespace(value) => value.as_str(),
        })
    }
}

/// `prometheus { ... }` sub-block of telemetry.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PrometheusBlock {
    pub items: Vec<Item<PrometheusStmt>>,
}

/// A statement of a `prometheus` block.
#[derive(Debug, Clone, PartialEq)]
pub enum PrometheusStmt {
    Listen(String),
    MaxConnections(usize),
    /// Seconds.
    IdleTimeout(u64),
    /// Seconds.
    MaxConnectionAge(u64),
}

impl PrometheusBlock {
    /// The `listen` of the block.
    pub fn listen(&self) -> Option<&str> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PrometheusStmt::Listen(value) => Some(value.as_str()),
            _ => None,
        })
    }

    /// The `max-connections` of the block.
    pub fn max_connections(&self) -> Option<usize> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PrometheusStmt::MaxConnections(value) => Some(*value),
            _ => None,
        })
    }

    /// The `idle-timeout` of the block.
    pub fn idle_timeout(&self) -> Option<u64> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PrometheusStmt::IdleTimeout(value) => Some(*value),
            _ => None,
        })
    }

    /// The `max-connection-age` of the block.
    pub fn max_connection_age(&self) -> Option<u64> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PrometheusStmt::MaxConnectionAge(value) => Some(*value),
            _ => None,
        })
    }
}

/// `rpki-cache <ADDR> { ... }` block. Mirrors `conf::bgp::RpkiCacheConfig`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RpkiCacheBlock {
    pub addr: String,
    pub items: Vec<Item<RpkiCacheStmt>>,
}

/// A statement of an `rpki-cache` block.
#[derive(Debug, Clone, PartialEq)]
pub enum RpkiCacheStmt {
    Preference(u8),
    Transport(TransportType),
    SshUsername(String),
    SshPrivateKeyFile(String),
    SshKnownHostsFile(String),
    RetryInterval(u64),
    RefreshInterval(u64),
    ExpireInterval(u64),
}

impl RpkiCacheStmt {
    pub fn key(&self) -> RpkiCacheKey {
        match self {
            RpkiCacheStmt::Preference(_) => RpkiCacheKey::Preference,
            RpkiCacheStmt::Transport(_) => RpkiCacheKey::Transport,
            RpkiCacheStmt::SshUsername(_) => RpkiCacheKey::SshUsername,
            RpkiCacheStmt::SshPrivateKeyFile(_) => RpkiCacheKey::SshPrivateKeyFile,
            RpkiCacheStmt::SshKnownHostsFile(_) => RpkiCacheKey::SshKnownHostsFile,
            RpkiCacheStmt::RetryInterval(_) => RpkiCacheKey::RetryInterval,
            RpkiCacheStmt::RefreshInterval(_) => RpkiCacheKey::RefreshInterval,
            RpkiCacheStmt::ExpireInterval(_) => RpkiCacheKey::ExpireInterval,
        }
    }

    /// Parse the statement for `key` from its value.
    pub fn parse(key: RpkiCacheKey, value: &str) -> Result<RpkiCacheStmt, String> {
        let name = key.as_str();
        Ok(match key {
            RpkiCacheKey::Preference => RpkiCacheStmt::Preference(parse_value(name, Some(value))?),
            RpkiCacheKey::Transport => RpkiCacheStmt::Transport(parse_value(name, Some(value))?),
            RpkiCacheKey::SshUsername => RpkiCacheStmt::SshUsername(value.to_string()),
            RpkiCacheKey::SshPrivateKeyFile => RpkiCacheStmt::SshPrivateKeyFile(value.to_string()),
            RpkiCacheKey::SshKnownHostsFile => RpkiCacheStmt::SshKnownHostsFile(value.to_string()),
            RpkiCacheKey::RetryInterval => {
                RpkiCacheStmt::RetryInterval(parse_value(name, Some(value))?)
            }
            RpkiCacheKey::RefreshInterval => {
                RpkiCacheStmt::RefreshInterval(parse_value(name, Some(value))?)
            }
            RpkiCacheKey::ExpireInterval => {
                RpkiCacheStmt::ExpireInterval(parse_value(name, Some(value))?)
            }
        })
    }
}

impl RpkiCacheBlock {
    /// The statement for `key`.
    pub fn get(&self, key: RpkiCacheKey) -> Option<&RpkiCacheStmt> {
        stmts(&self.items).find(|stmt| stmt.key() == key)
    }

    pub fn preference(&self) -> Option<u8> {
        match self.get(RpkiCacheKey::Preference) {
            Some(RpkiCacheStmt::Preference(value)) => Some(*value),
            _ => None,
        }
    }

    pub fn transport(&self) -> Option<TransportType> {
        match self.get(RpkiCacheKey::Transport) {
            Some(RpkiCacheStmt::Transport(value)) => Some(value.clone()),
            _ => None,
        }
    }

    pub fn ssh_username(&self) -> Option<&str> {
        match self.get(RpkiCacheKey::SshUsername) {
            Some(RpkiCacheStmt::SshUsername(value)) => Some(value),
            _ => None,
        }
    }

    pub fn ssh_private_key_file(&self) -> Option<&str> {
        match self.get(RpkiCacheKey::SshPrivateKeyFile) {
            Some(RpkiCacheStmt::SshPrivateKeyFile(value)) => Some(value),
            _ => None,
        }
    }

    pub fn ssh_known_hosts_file(&self) -> Option<&str> {
        match self.get(RpkiCacheKey::SshKnownHostsFile) {
            Some(RpkiCacheStmt::SshKnownHostsFile(value)) => Some(value),
            _ => None,
        }
    }

    pub fn retry_interval(&self) -> Option<u64> {
        match self.get(RpkiCacheKey::RetryInterval) {
            Some(RpkiCacheStmt::RetryInterval(value)) => Some(*value),
            _ => None,
        }
    }

    pub fn refresh_interval(&self) -> Option<u64> {
        match self.get(RpkiCacheKey::RefreshInterval) {
            Some(RpkiCacheStmt::RefreshInterval(value)) => Some(*value),
            _ => None,
        }
    }

    pub fn expire_interval(&self) -> Option<u64> {
        match self.get(RpkiCacheKey::ExpireInterval) {
            Some(RpkiCacheStmt::ExpireInterval(value)) => Some(*value),
            _ => None,
        }
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Setting::Asn(v) => write!(f, "asn {}", v),
            Setting::RouterId(v) => write!(f, "router-id {}", v),
            Setting::ListenAddr(v) => write!(f, "listen-addr {}", quote_word(v)),
            Setting::LogLevel(v) => write!(f, "log-level {}", quote_word(v)),
            Setting::HoldTime(v) => write!(f, "hold-time {}", v),
            Setting::ConnectRetry(v) => write!(f, "connect-retry {}", v),
            Setting::ClusterId(v) => write!(f, "cluster-id {}", v),
            Setting::SysName(v) => write!(f, "sys-name {}", quote_word(v)),
            Setting::SysDescr(v) => write!(f, "sys-descr {}", quote_word(v)),
            Setting::EnhancedRrStaleTtl(v) => write!(f, "enhanced-rr-stale-ttl {}", v),
            Setting::Address(v) => write!(f, "addr {}", quote_word(v)),
            Setting::RemoteAs(v) => write!(f, "remote-as {}", v),
            Setting::Port(v) => write!(f, "port {}", v),
            Setting::Md5KeyFile(v) => write!(f, "md5-key-file {}", quote_word(v)),
            Setting::TtlMin(v) => write!(f, "ttl-min {}", v),
            Setting::LocalAddr(v) => write!(f, "local-addr {}", v),
            Setting::NextHopSelf(v) => write!(f, "next-hop-self {}", v),
            Setting::Passive(v) => write!(f, "passive {}", v),
            Setting::RrClient(v) => write!(f, "rr-client {}", v),
            Setting::RsClient(v) => write!(f, "rs-client {}", v),
            Setting::GracefulShutdown(v) => write!(f, "graceful-shutdown {}", v),
            Setting::Originate(r) => write!(f, "{}", r),
            Setting::DelayOpenTimeSecs(v) => write!(f, "delay-open-time-secs {}", v),
            Setting::IdleHoldTimeSecs(v) => write!(f, "idle-hold-time-secs {}", v),
            Setting::DampPeerOscillations(v) => write!(f, "damp-peer-oscillations {}", v),
            Setting::AllowAutomaticStop(v) => write!(f, "allow-automatic-stop {}", v),
            Setting::SendNotificationWithoutOpen(v) => {
                write!(f, "send-notification-without-open {}", v)
            }
            Setting::MinRouteAdvertisementIntervalSecs(v) => {
                write!(f, "min-route-advertisement-interval-secs {}", v)
            }
            Setting::EnforceFirstAs(v) => write!(f, "enforce-first-as {}", v),
            Setting::SendRpkiCommunity(v) => write!(f, "send-rpki-community {}", v),
            Setting::TunnelEncapAccept(v) => write!(f, "tunnel-encap-accept {}", v),
            Setting::TunnelEncapSend(v) => write!(f, "tunnel-encap-send {}", v),
            Setting::Multihop(v) => write!(f, "multihop {}", v),
            Setting::ExtendedNextHop(v) => write!(f, "extended-next-hop {}", v),
            Setting::AdminDown(v) => write!(f, "admin-down {}", v),
            Setting::AddPathReceive(v) => write!(f, "add-path-receive {}", v),
        }
    }
}

impl fmt::Display for ServerGracefulRestartBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "graceful-restart", &self.items)
    }
}

impl fmt::Display for ServerGracefulRestartStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerGracefulRestartStmt::SelectionDeferralTime(value) => {
                write!(f, "selection-deferral-time {}", value)
            }
        }
    }
}

impl fmt::Display for BgpLsBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "bgp-ls", &self.items)
    }
}

impl fmt::Display for BgpLsStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BgpLsStmt::InstanceId(value) => write!(f, "instance-id {}", value),
            BgpLsStmt::MaxLsEntries(value) => write!(f, "max-ls-entries {}", value),
        }
    }
}

impl fmt::Display for TelemetryBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "telemetry", &self.items)
    }
}

impl fmt::Display for TelemetryStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TelemetryStmt::Json(block) => write_block(f, "json", &block.items),
            TelemetryStmt::CloudwatchEmf(block) => write_block(f, "cloudwatch-emf", &block.items),
            TelemetryStmt::Prometheus(block) => write_block(f, "prometheus", &block.items),
        }
    }
}

impl fmt::Display for NoStmt {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {}
    }
}

impl fmt::Display for CloudwatchEmfStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloudwatchEmfStmt::Namespace(value) => write!(f, "namespace {}", quote_word(value)),
        }
    }
}

impl fmt::Display for PrometheusStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrometheusStmt::Listen(value) => write!(f, "listen {}", quote_word(value)),
            PrometheusStmt::MaxConnections(value) => write!(f, "max-connections {}", value),
            PrometheusStmt::IdleTimeout(value) => write!(f, "idle-timeout {}", value),
            PrometheusStmt::MaxConnectionAge(value) => write!(f, "max-connection-age {}", value),
        }
    }
}

impl fmt::Display for BmpServerBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("bmp-server {}", quote_word(&self.addr)),
            &self.items,
        )
    }
}

impl fmt::Display for BmpServerStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BmpServerStmt::StatisticsTimeout(value) => write!(f, "statistics-timeout {}", value),
        }
    }
}

impl fmt::Display for RpkiCacheBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("rpki-cache {}", quote_word(&self.addr)),
            &self.items,
        )
    }
}

impl fmt::Display for RpkiCacheStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key = self.key().as_str();
        match self {
            RpkiCacheStmt::Preference(value) => write!(f, "{} {}", key, value),
            RpkiCacheStmt::Transport(value) => write!(f, "{} {}", key, value.as_config_str()),
            RpkiCacheStmt::SshUsername(value)
            | RpkiCacheStmt::SshPrivateKeyFile(value)
            | RpkiCacheStmt::SshKnownHostsFile(value) => write!(f, "{} {}", key, quote_word(value)),
            RpkiCacheStmt::RetryInterval(value)
            | RpkiCacheStmt::RefreshInterval(value)
            | RpkiCacheStmt::ExpireInterval(value) => write!(f, "{} {}", key, value),
        }
    }
}

impl fmt::Display for BgpServiceBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "service bgp", &self.items)
    }
}

impl fmt::Display for BgpStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BgpStmt::Setting(stmt) => write!(f, "{}", stmt),
            BgpStmt::Peer(stmt) => write!(f, "{}", stmt),
            BgpStmt::Policy(stmt) => write!(f, "{}", stmt),
            BgpStmt::PrefixList(stmt) => write!(f, "{}", stmt),
            BgpStmt::NeighborSet(stmt) => write!(f, "{}", stmt),
            BgpStmt::AsPathSet(stmt) => write!(f, "{}", stmt),
            BgpStmt::CommunitySet(stmt) => write!(f, "{}", stmt),
            BgpStmt::ExtCommunitySet(stmt) => write!(f, "{}", stmt),
            BgpStmt::LargeCommunitySet(stmt) => write!(f, "{}", stmt),
            BgpStmt::TunnelSet(stmt) => write!(f, "{}", stmt),
            BgpStmt::BmpServer(stmt) => write!(f, "{}", stmt),
            BgpStmt::RpkiCache(stmt) => write!(f, "{}", stmt),
            BgpStmt::BgpLs(stmt) => write!(f, "{}", stmt),
            BgpStmt::GracefulRestart(stmt) => write!(f, "{}", stmt),
            BgpStmt::Llgr(stmt) => write!(f, "{}", stmt),
            BgpStmt::Telemetry(stmt) => write!(f, "{}", stmt),
            BgpStmt::OriginateLs(stmt) => write!(f, "{}", stmt),
        }
    }
}

impl Setting {
    /// Parse a typed Setting from a keyword and optional value word. Line-free;
    /// config-file callers attach line context, ggsh uses the message directly.
    pub fn parse(key: &str, value: Option<&str>) -> Result<Setting, String> {
        Ok(match key {
            "asn" => Setting::Asn(parse_value(key, value)?),
            "router-id" => Setting::RouterId(parse_value(key, value)?),
            "listen-addr" => Setting::ListenAddr(parse_value(key, value)?),
            "log-level" => Setting::LogLevel(parse_value(key, value)?),
            "hold-time" => Setting::HoldTime(parse_value(key, value)?),
            "connect-retry" => Setting::ConnectRetry(parse_value(key, value)?),
            "cluster-id" => Setting::ClusterId(parse_value(key, value)?),
            "sys-name" => Setting::SysName(parse_value(key, value)?),
            "sys-descr" => Setting::SysDescr(parse_value(key, value)?),
            "enhanced-rr-stale-ttl" => Setting::EnhancedRrStaleTtl(parse_value(key, value)?),
            "addr" => Setting::Address(parse_value(key, value)?),
            "remote-as" => Setting::RemoteAs(parse_value(key, value)?),
            "port" => Setting::Port(parse_value(key, value)?),
            "md5-key-file" => Setting::Md5KeyFile(parse_value(key, value)?),
            "ttl-min" => Setting::TtlMin(parse_value(key, value)?),
            "local-addr" => Setting::LocalAddr(parse_value(key, value)?),
            "next-hop-self" => Setting::NextHopSelf(parse_value(key, value)?),
            "passive" => Setting::Passive(parse_value(key, value)?),
            "rr-client" => Setting::RrClient(parse_value(key, value)?),
            "rs-client" => Setting::RsClient(parse_value(key, value)?),
            "graceful-shutdown" => Setting::GracefulShutdown(parse_value(key, value)?),
            "originate" => {
                return Err(
                    "originate must be written as 'originate <prefix> nexthop <addr>'".to_string(),
                )
            }
            "delay-open-time-secs" => Setting::DelayOpenTimeSecs(parse_value(key, value)?),
            "idle-hold-time-secs" => Setting::IdleHoldTimeSecs(parse_value(key, value)?),
            "damp-peer-oscillations" => Setting::DampPeerOscillations(parse_value(key, value)?),
            "allow-automatic-stop" => Setting::AllowAutomaticStop(parse_value(key, value)?),
            "send-notification-without-open" => {
                Setting::SendNotificationWithoutOpen(parse_value(key, value)?)
            }
            "min-route-advertisement-interval-secs" => {
                Setting::MinRouteAdvertisementIntervalSecs(parse_value(key, value)?)
            }
            "enforce-first-as" => Setting::EnforceFirstAs(parse_value(key, value)?),
            "send-rpki-community" => Setting::SendRpkiCommunity(parse_value(key, value)?),
            "tunnel-encap-accept" => Setting::TunnelEncapAccept(parse_value(key, value)?),
            "tunnel-encap-send" => Setting::TunnelEncapSend(parse_value(key, value)?),
            "multihop" => Setting::Multihop(parse_value(key, value)?),
            "extended-next-hop" => Setting::ExtendedNextHop(parse_value(key, value)?),
            "admin-down" => Setting::AdminDown(parse_value(key, value)?),
            "add-path-receive" => Setting::AddPathReceive(parse_value(key, value)?),
            other => return Err(format!("unknown setting '{}'", other)),
        })
    }
}

/// Parse a value of type `T` for the given keyword. `T`'s `FromStr` impl validates;
/// the Setting variant's inner type decides `T` via inference.
fn parse_value<T>(key: &str, value: Option<&str>) -> Result<T, String>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    let val = value.ok_or_else(|| format!("{} requires a value", key))?;
    val.parse::<T>()
        .map_err(|err| format!("invalid {} '{}': {}", key, val, err))
}

pub(crate) fn parse_bgp_body(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<BgpServiceBody, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "service bgp", |key, line, tokens, pos| {
        let stmt = match key {
            "peer" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::Peer(parse_peer_block(name, tokens, pos)?)
            }
            "policy" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::Policy(parse_policy_block(name, tokens, pos)?)
            }
            "prefix-list" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::PrefixList(parse_prefix_list_block(name, tokens, pos)?)
            }
            "neighbor-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::NeighborSet(NeighborSetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "as-path-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::AsPathSet(AsPathSetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::CommunitySet(CommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "ext-community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::ExtCommunitySet(ExtCommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "large-community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::LargeCommunitySet(LargeCommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "tunnel-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::TunnelSet(TunnelSetBlock {
                    name,
                    items: parse_tunnel_set_block(tokens, pos)?,
                })
            }
            "bmp-server" => {
                let addr = expect_arg(key, "an address", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::BmpServer(parse_bmp_server_block(addr, tokens, pos)?)
            }
            "rpki-cache" => {
                let addr = expect_arg(key, "an address", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::RpkiCache(parse_rpki_cache_block(addr, tokens, pos)?)
            }
            "bgp-ls" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::BgpLs(parse_bgp_ls_block(tokens, pos)?)
            }
            "graceful-restart" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::GracefulRestart(parse_server_graceful_restart_block(tokens, pos)?)
            }
            "llgr" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::Llgr(parse_llgr_block(tokens, pos)?)
            }
            "telemetry" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BgpStmt::Telemetry(parse_telemetry_block(line, tokens, pos)?)
            }
            "originate" => {
                let route = parse_originate_setting(tokens, pos, line)?;
                finish_statement(tokens, pos)?;
                BgpStmt::Setting(Setting::Originate(Box::new(route)))
            }
            "originate-ls" => {
                let kind = expect_arg(key, "a type", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BgpStmt::OriginateLs(parse_originate_ls_block(&kind, line, tokens, pos)?)
            }
            _ => BgpStmt::Setting(parse_setting(key, line, tokens, pos)?),
        };
        Ok(stmt)
    })?;
    Ok(BgpServiceBody { items })
}

/// The rest of a `<key> [<value>]` setting line.
pub(super) fn parse_setting(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Setting, ParseError> {
    let value = take_word(tokens, pos);
    finish_statement(tokens, pos)?;
    Setting::parse(key, value.as_deref()).map_err(|msg| parse_err(line, msg))
}

/// The word after `key`, which names a block.
pub(super) fn expect_arg(
    key: &str,
    what: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<String, ParseError> {
    expect_word(tokens, pos)
        .map(|(word, _)| word)
        .map_err(|_| parse_err(line, format!("{} requires {}", key, what)))
}

/// Consume the `{` of a block, which may be on the next line.
pub(super) fn open_block(tokens: &[Token], pos: &mut usize) -> Result<(), ParseError> {
    skip_newlines(tokens, pos);
    expect_open_brace(tokens, pos)
}

fn parse_server_graceful_restart_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<ServerGracefulRestartBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "graceful-restart", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "selection-deferral-time" => Ok(ServerGracefulRestartStmt::SelectionDeferralTime(
                parse_scalar(key, line, tokens, pos)?,
            )),
            other => Err(parse_err(
                line,
                format!("unknown graceful-restart directive '{}'", other),
            )),
        }
    })?;
    Ok(ServerGracefulRestartBlock { items })
}

/// Consume the body of an `originate <prefix> nexthop <addr> [<attribute>
/// <value>]...` line. The leading `originate` keyword is already consumed by
/// the caller.
fn parse_originate_setting(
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

/// The rest of a `<key> <value>` line, parsed with `parse`.
pub(super) fn parse_line_value<T>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, ParseError> {
    let value = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
        .0;
    let parsed =
        parse(&value).ok_or_else(|| parse_err(line, format!("invalid {} '{}'", key, value)))?;
    finish_statement(tokens, pos)?;
    Ok(parsed)
}

/// The rest of a `<key> <value>` line, parsed with `FromStr`.
pub(super) fn parse_line_from_str<T: FromStr>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<T, ParseError> {
    parse_line_value(key, line, tokens, pos, |value| value.parse().ok())
}

/// Fail when a keyword was already seen in this block.
pub(super) fn check_once(seen: &mut Vec<String>, key: &str, line: usize) -> Result<(), ParseError> {
    if seen.iter().any(|other| other == key) {
        return Err(parse_err(line, format!("duplicate '{}'", key)));
    }
    seen.push(key.to_string());
    Ok(())
}

/// Fail when a block was already seen in this block.
pub(super) fn check_once_block(
    seen: &mut Vec<String>,
    key: &str,
    line: usize,
) -> Result<(), ParseError> {
    check_once(seen, key, line).map_err(|_| parse_err(line, format!("duplicate '{}' block", key)))
}

/// A comma-separated list of numbers.
pub(super) fn parse_number_list<T: FromStr>(value: &str) -> Option<Vec<T>> {
    parse_list(value, |item| item.parse().ok())
}

/// Parse a scalar `key VALUE\n` line. `T` decides how the value is interpreted.
pub(super) fn parse_scalar<T>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<T, ParseError>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    let value = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
        .0;
    let parsed = value
        .parse::<T>()
        .map_err(|err| parse_err(line, format!("invalid {} '{}': {}", key, value, err)))?;
    finish_statement(tokens, pos)?;
    Ok(parsed)
}

fn parse_bmp_server_block(
    addr: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<BmpServerBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "bmp-server", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "statistics-timeout" => Ok(BmpServerStmt::StatisticsTimeout(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown bmp-server directive '{}'", other),
            )),
        }
    })?;
    Ok(BmpServerBlock { addr, items })
}

fn parse_bgp_ls_block(tokens: &[Token], pos: &mut usize) -> Result<BgpLsBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "bgp-ls", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "instance-id" => Ok(BgpLsStmt::InstanceId(parse_scalar(key, line, tokens, pos)?)),
            "max-ls-entries" => Ok(BgpLsStmt::MaxLsEntries(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown bgp-ls directive '{}'", other),
            )),
        }
    })?;
    Ok(BgpLsBlock { items })
}

fn parse_telemetry_block(
    block_line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<TelemetryBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "telemetry", |key, line, tokens, pos| {
        check_once_block(&mut seen, key, line)?;
        let stmt = match key {
            "json" => {
                open_block(tokens, pos)?;
                TelemetryStmt::Json(JsonBlock {
                    items: parse_items(tokens, pos, "json", |key, line, _, _| {
                        Err(parse_err(line, format!("unknown json directive '{}'", key)))
                    })?,
                })
            }
            "cloudwatch-emf" => {
                open_block(tokens, pos)?;
                TelemetryStmt::CloudwatchEmf(parse_cloudwatch_emf_block(line, tokens, pos)?)
            }
            "prometheus" => {
                open_block(tokens, pos)?;
                TelemetryStmt::Prometheus(parse_prometheus_block(tokens, pos)?)
            }
            other => {
                return Err(parse_err(
                    line,
                    format!("unknown telemetry directive '{}'", other),
                ));
            }
        };
        Ok(stmt)
    })?;
    let block = TelemetryBlock { items };
    if block.json() && block.cloudwatch_emf().is_some() {
        return Err(parse_err(
            block_line,
            "'json' and 'cloudwatch-emf' are mutually exclusive",
        ));
    }
    Ok(block)
}

fn parse_cloudwatch_emf_block(
    block_line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<CloudwatchEmfBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "cloudwatch-emf", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "namespace" => Ok(CloudwatchEmfStmt::Namespace(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown cloudwatch-emf directive '{}'", other),
            )),
        }
    })?;
    let block = CloudwatchEmfBlock { items };
    if block.namespace().is_none() {
        return Err(parse_err(block_line, "cloudwatch-emf requires 'namespace'"));
    }
    Ok(block)
}

fn parse_prometheus_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PrometheusBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "prometheus", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "listen" => Ok(PrometheusStmt::Listen(parse_scalar(
                key, line, tokens, pos,
            )?)),
            "max-connections" => Ok(PrometheusStmt::MaxConnections(parse_scalar(
                key, line, tokens, pos,
            )?)),
            "idle-timeout" => Ok(PrometheusStmt::IdleTimeout(parse_scalar(
                key, line, tokens, pos,
            )?)),
            "max-connection-age" => Ok(PrometheusStmt::MaxConnectionAge(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown prometheus directive '{}'", other),
            )),
        }
    })?;
    Ok(PrometheusBlock { items })
}

fn parse_rpki_cache_block(
    addr: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<RpkiCacheBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "rpki-cache", |key, line, tokens, pos| {
        let Some(rpki_key) = RpkiCacheKey::all()
            .iter()
            .find(|rpki_key| rpki_key.as_str() == key)
        else {
            return Err(parse_err(
                line,
                format!("unknown rpki-cache directive '{}'", key),
            ));
        };
        check_once(&mut seen, key, line)?;
        let value = expect_word(tokens, pos)
            .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
            .0;
        finish_statement(tokens, pos)?;
        RpkiCacheStmt::parse(*rpki_key, &value).map_err(|msg| parse_err(line, msg))
    })?;
    Ok(RpkiCacheBlock { addr, items })
}

/// Token shape vocabulary. Each variant is a predicate over a single token,
/// shared by config-setting values and grammar-tree args (peer addresses,
/// AFI/SAFI keywords, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Asn,
    Ipv4,
    IpAddr,
    PeerAddr,
    AddrPort,
    Prefix,
    Afi,
    Safi,
    LogLevel,
    String,
    Bool,
    U8,
    U16,
    U32,
    U64,
    Transport,
    PolicyName,
    SetName,
    Action,
}

impl ValueKind {
    pub fn validate(self, token: &str) -> bool {
        match self {
            ValueKind::Asn => token.parse::<u32>().is_ok(),
            ValueKind::Ipv4 => token.parse::<std::net::Ipv4Addr>().is_ok(),
            ValueKind::IpAddr => token.parse::<std::net::IpAddr>().is_ok(),
            ValueKind::PeerAddr => token.parse::<PeerAddr>().is_ok(),
            ValueKind::AddrPort => token.parse::<std::net::SocketAddr>().is_ok(),
            ValueKind::Prefix => token.contains('/'),
            ValueKind::Afi => matches!(token, "ipv4" | "ipv6" | "ls"),
            ValueKind::Safi => matches!(token, "unicast" | "multicast"),
            ValueKind::LogLevel
            | ValueKind::String
            | ValueKind::PolicyName
            | ValueKind::SetName
            | ValueKind::Action => !token.is_empty(),
            ValueKind::Bool => matches!(token, "true" | "false"),
            ValueKind::U8 => token.parse::<u8>().is_ok(),
            ValueKind::U16 => token.parse::<u16>().is_ok(),
            ValueKind::U32 => token.parse::<u32>().is_ok(),
            ValueKind::U64 => token.parse::<u64>().is_ok(),
            ValueKind::Transport => matches!(token, "tcp" | "ssh"),
        }
    }
}

/// Top-level settings inside `service bgp { ... }` (excluding `originate`,
/// which is multi-valued and handled separately).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BgpKey {
    Asn,
    RouterId,
    ListenAddr,
    LogLevel,
    HoldTime,
    ConnectRetry,
    ClusterId,
    SysName,
    SysDescr,
    EnhancedRrStaleTtl,
}

impl BgpKey {
    /// Whether `setting` sets this key.
    pub fn matches(self, setting: &Setting) -> bool {
        matches!(
            (self, setting),
            (BgpKey::Asn, Setting::Asn(_))
                | (BgpKey::RouterId, Setting::RouterId(_))
                | (BgpKey::ListenAddr, Setting::ListenAddr(_))
                | (BgpKey::LogLevel, Setting::LogLevel(_))
                | (BgpKey::HoldTime, Setting::HoldTime(_))
                | (BgpKey::ConnectRetry, Setting::ConnectRetry(_))
                | (BgpKey::ClusterId, Setting::ClusterId(_))
                | (BgpKey::SysName, Setting::SysName(_))
                | (BgpKey::SysDescr, Setting::SysDescr(_))
                | (BgpKey::EnhancedRrStaleTtl, Setting::EnhancedRrStaleTtl(_))
        )
    }

    pub fn all() -> &'static [BgpKey] {
        &[
            BgpKey::Asn,
            BgpKey::RouterId,
            BgpKey::ListenAddr,
            BgpKey::LogLevel,
            BgpKey::HoldTime,
            BgpKey::ConnectRetry,
            BgpKey::ClusterId,
            BgpKey::SysName,
            BgpKey::SysDescr,
            BgpKey::EnhancedRrStaleTtl,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BgpKey::Asn => "asn",
            BgpKey::RouterId => "router-id",
            BgpKey::ListenAddr => "listen-addr",
            BgpKey::LogLevel => "log-level",
            BgpKey::HoldTime => "hold-time",
            BgpKey::ConnectRetry => "connect-retry",
            BgpKey::ClusterId => "cluster-id",
            BgpKey::SysName => "sys-name",
            BgpKey::SysDescr => "sys-descr",
            BgpKey::EnhancedRrStaleTtl => "enhanced-rr-stale-ttl",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            BgpKey::Asn => ValueKind::Asn,
            BgpKey::RouterId => ValueKind::Ipv4,
            BgpKey::ListenAddr => ValueKind::AddrPort,
            BgpKey::LogLevel => ValueKind::LogLevel,
            BgpKey::HoldTime => ValueKind::U64,
            BgpKey::ConnectRetry => ValueKind::U64,
            BgpKey::ClusterId => ValueKind::Ipv4,
            BgpKey::SysName => ValueKind::String,
            BgpKey::SysDescr => ValueKind::String,
            BgpKey::EnhancedRrStaleTtl => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            BgpKey::Asn => "Local autonomous system number",
            BgpKey::RouterId => "BGP router ID (IPv4)",
            BgpKey::ListenAddr => "BGP listen address (host:port)",
            BgpKey::LogLevel => "Daemon log level (e.g. debug, info)",
            BgpKey::HoldTime => "Hold time in seconds",
            BgpKey::ConnectRetry => "Connect retry interval in seconds",
            BgpKey::ClusterId => "Route reflector cluster ID (IPv4)",
            BgpKey::SysName => "System name advertised in BMP / ops tooling",
            BgpKey::SysDescr => "System description string",
            BgpKey::EnhancedRrStaleTtl => "Enhanced route refresh stale TTL (seconds)",
        }
    }
}

/// Directive keyword inside `bmp-server <addr> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BmpServerKey {
    StatisticsTimeout,
}

impl BmpServerKey {
    pub fn all() -> &'static [BmpServerKey] {
        &[BmpServerKey::StatisticsTimeout]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BmpServerKey::StatisticsTimeout => "statistics-timeout",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            BmpServerKey::StatisticsTimeout => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            BmpServerKey::StatisticsTimeout => "BMP statistics report interval (seconds)",
        }
    }
}

/// Directive keyword inside `rpki-cache <addr> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpkiCacheKey {
    Preference,
    Transport,
    SshUsername,
    SshPrivateKeyFile,
    SshKnownHostsFile,
    RetryInterval,
    RefreshInterval,
    ExpireInterval,
}

impl RpkiCacheKey {
    pub fn all() -> &'static [RpkiCacheKey] {
        &[
            RpkiCacheKey::Preference,
            RpkiCacheKey::Transport,
            RpkiCacheKey::SshUsername,
            RpkiCacheKey::SshPrivateKeyFile,
            RpkiCacheKey::SshKnownHostsFile,
            RpkiCacheKey::RetryInterval,
            RpkiCacheKey::RefreshInterval,
            RpkiCacheKey::ExpireInterval,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RpkiCacheKey::Preference => "preference",
            RpkiCacheKey::Transport => "transport",
            RpkiCacheKey::SshUsername => "ssh-username",
            RpkiCacheKey::SshPrivateKeyFile => "ssh-private-key-file",
            RpkiCacheKey::SshKnownHostsFile => "ssh-known-hosts-file",
            RpkiCacheKey::RetryInterval => "retry-interval",
            RpkiCacheKey::RefreshInterval => "refresh-interval",
            RpkiCacheKey::ExpireInterval => "expire-interval",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            RpkiCacheKey::Preference => ValueKind::U8,
            RpkiCacheKey::Transport => ValueKind::Transport,
            RpkiCacheKey::SshUsername => ValueKind::String,
            RpkiCacheKey::SshPrivateKeyFile => ValueKind::String,
            RpkiCacheKey::SshKnownHostsFile => ValueKind::String,
            RpkiCacheKey::RetryInterval => ValueKind::U64,
            RpkiCacheKey::RefreshInterval => ValueKind::U64,
            RpkiCacheKey::ExpireInterval => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            RpkiCacheKey::Preference => "Cache preference tier (lower wins)",
            RpkiCacheKey::Transport => "Transport: tcp or ssh",
            RpkiCacheKey::SshUsername => "SSH username (transport ssh)",
            RpkiCacheKey::SshPrivateKeyFile => "Path to SSH private key (transport ssh)",
            RpkiCacheKey::SshKnownHostsFile => "Path to SSH known_hosts (transport ssh)",
            RpkiCacheKey::RetryInterval => "Retry interval (seconds)",
            RpkiCacheKey::RefreshInterval => "Refresh interval (seconds)",
            RpkiCacheKey::ExpireInterval => "Expire interval (seconds)",
        }
    }
}

/// Directive keyword inside `graceful-restart { ... }` of `service bgp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerGracefulRestartKey {
    SelectionDeferralTime,
}

impl ServerGracefulRestartKey {
    pub fn all() -> &'static [ServerGracefulRestartKey] {
        &[ServerGracefulRestartKey::SelectionDeferralTime]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ServerGracefulRestartKey::SelectionDeferralTime => "selection-deferral-time",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            ServerGracefulRestartKey::SelectionDeferralTime => ValueKind::U16,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            ServerGracefulRestartKey::SelectionDeferralTime => {
                "Longest wait for peers' routes after a restart (seconds)"
            }
        }
    }
}

/// Directive keyword inside `bgp-ls { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BgpLsKey {
    InstanceId,
    MaxLsEntries,
}

impl BgpLsKey {
    pub fn all() -> &'static [BgpLsKey] {
        &[BgpLsKey::InstanceId, BgpLsKey::MaxLsEntries]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BgpLsKey::InstanceId => "instance-id",
            BgpLsKey::MaxLsEntries => "max-ls-entries",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            BgpLsKey::InstanceId => ValueKind::U64,
            BgpLsKey::MaxLsEntries => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            BgpLsKey::InstanceId => "BGP-LS instance ID (RFC 9552)",
            BgpLsKey::MaxLsEntries => "Most BGP-LS routes in the RIB, 0 for no limit",
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::conf::lang::parse;

    #[test]
    fn test_parse_bgp_basic() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}";
        let root = parse(input).unwrap();

        let body = root.bgp().unwrap();
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(65001)));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::RouterId("1.1.1.1".parse().unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::ListenAddr("127.0.0.1:179".to_string())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::LogLevel("debug".to_string())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::HoldTime(90)));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::ConnectRetry(10)));
    }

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

    #[test]
    fn test_parse_full_config() {
        let input = "\
service bgp {
  asn 4242423930
  router-id 172.23.211.1
  listen-addr [::]:179
  log-level debug
  hold-time 90

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    next-hop-self true
    md5-key-file /etc/bgp/peer1.key

    family ipv4 unicast {
      export policy mine-only
    }

    family ipv6 unicast {
      export policy mine-only
    }
  }

  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}";
        let root = parse(input).unwrap();

        let body = root.bgp().unwrap();

        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(4242423930)));
        assert_eq!(body.peers().count(), 1);
        assert!(body.settings().any(|setting| setting
            == &Setting::Originate(Box::new(OriginateRoute {
                prefix: "172.23.211.0/27".to_string(),
                nexthop: "192.168.217.19".to_string(),
                ..Default::default()
            }))));
        assert_eq!(body.policies().count(), 1);
        assert_eq!(body.prefix_lists().count(), 1);
        assert!(body
            .peers()
            .next()
            .unwrap()
            .settings()
            .any(|setting| setting == &Setting::NextHopSelf(true)));
    }

    #[test]
    fn test_setting_parse_ok() {
        let cases = vec![
            ("asn", Some("65001"), Setting::Asn(65001)),
            (
                "router-id",
                Some("1.2.3.4"),
                Setting::RouterId("1.2.3.4".parse().unwrap()),
            ),
            (
                "cluster-id",
                Some("10.0.0.1"),
                Setting::ClusterId("10.0.0.1".parse().unwrap()),
            ),
            ("port", Some("179"), Setting::Port(179)),
            ("ttl-min", Some("254"), Setting::TtlMin(254)),
            ("multihop", Some("false"), Setting::Multihop(false)),
            ("multihop", Some("true"), Setting::Multihop(true)),
            (
                "local-addr",
                Some("2001:db8::1"),
                Setting::LocalAddr("2001:db8::1".parse().unwrap()),
            ),
            ("hold-time", Some("90"), Setting::HoldTime(90)),
            ("next-hop-self", Some("true"), Setting::NextHopSelf(true)),
            ("passive", Some("false"), Setting::Passive(false)),
            ("rr-client", Some("true"), Setting::RrClient(true)),
            ("rs-client", Some("true"), Setting::RsClient(true)),
            (
                "extended-next-hop",
                Some("true"),
                Setting::ExtendedNextHop(true),
            ),
            (
                "graceful-shutdown",
                Some("true"),
                Setting::GracefulShutdown(true),
            ),
            (
                "addr",
                Some("fe80::1%eth0"),
                Setting::Address("fe80::1%eth0".to_string()),
            ),
            (
                "md5-key-file",
                Some("/etc/bgp/x.key"),
                Setting::Md5KeyFile("/etc/bgp/x.key".to_string()),
            ),
            (
                "listen-addr",
                Some("[::]:179"),
                Setting::ListenAddr("[::]:179".to_string()),
            ),
        ];
        for (key, value, expected) in cases {
            let got = Setting::parse(key, value).unwrap();
            assert_eq!(got, expected, "for ({:?}, {:?})", key, value);
        }
    }

    #[test]
    fn test_setting_parse_originate_rejected() {
        // originate is multi-token (`originate <prefix> nexthop <addr>`) and
        // is parsed by parse_bgp_body, not Setting::parse. Single-value form
        // surfaces a clear hint.
        let err = Setting::parse("originate", Some("10.0.0.0/24")).unwrap_err();
        assert!(
            err.contains("originate <prefix> nexthop <addr>"),
            "expected hint message, got: {}",
            err
        );
    }

    #[test]
    fn test_setting_parse_errors() {
        let cases = vec![
            ("asn", None, "asn requires a value"),
            ("asn", Some("true"), "invalid asn 'true'"),
            ("asn", Some("foo"), "invalid asn 'foo'"),
            ("router-id", Some("300.0.0.0"), "invalid router-id"),
            ("port", Some("99999"), "invalid port"),
            ("next-hop-self", Some("yes"), "invalid next-hop-self 'yes'"),
            ("next-hop-self", None, "next-hop-self requires a value"),
            ("multihop", Some("yes"), "invalid multihop 'yes'"),
            ("multihop", None, "multihop requires a value"),
            ("weird-key", Some("x"), "unknown setting 'weird-key'"),
            ("weird-key", None, "unknown setting 'weird-key'"),
        ];
        for (key, value, expected) in cases {
            let err = Setting::parse(key, value).unwrap_err();
            assert!(
                err.contains(expected),
                "for ({:?}, {:?}): expected {:?} in {:?}",
                key,
                value,
                expected,
                err
            );
        }
    }

    #[test]
    fn test_display_round_trip() {
        let cases = vec![
            // minimal config
            "service bgp {\n  asn 65001\n  router-id 1.1.1.1\n}",
            // top-level service settings
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}",
            // peer settings
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    md5-key-file /etc/bgp/peer1.key
    next-hop-self true
    port 1179
    ttl-min 254
  }

  peer upstream {
    addr 10.0.0.1
    remote-as 65000
    passive true
    rr-client true
  }
}",
            // peer family directives (export/import policy, max-prefix, add-path-send)
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    family ipv4 unicast {
      export policy mine-only
      max-prefix 1000 action discard
      add-path-send all
    }

    family ipv6 unicast {
      import policy allow-all
    }
  }
}",
            // originate + shorthand-form policy + bare prefix-list
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}",
            // bmp-server and rpki-cache blocks
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  bmp-server 127.0.0.1:1790 {
    statistics-timeout 60
  }

  rpki-cache 10.0.0.1:323 {
    preference 1
    transport ssh
    ssh-username rtr-user
    ssh-private-key-file /etc/bgp/rtr.key
    retry-interval 60
  }
}",
            // statement-form policy with typed match/set clauses
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  policy mine-only {
    statement allow-customers {
      match prefix-set my-prefixes
      match neighbor-set my-neighbors all
      match as-path-set transit-as invert
      match community-set well-known
      match has-asn 65000
      match rpki valid
      match afi-safi ipv4-unicast
      set local-pref 200
      set med remove
      set community add 65001:100 65001:200
      set ext-community remove rt:65001:1
      set large-community replace 65001:1:1
      set rpki-state valid
      accept
    }
    default reject
  }
}",
            // prefix-list masklength range variants
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  prefix-list ranged {
    10.0.0.0/8 exact
    172.16.0.0/12 ge 16
    192.168.0.0/16 ge 24 le 28
    fd00::/8
  }
}",
            // named set blocks + bgp-ls
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  neighbor-set my-neighbors {
    10.0.0.1
    10.0.0.2
  }

  as-path-set transit-as {
    \"_65000_\"
    \"^65001$\"
  }

  community-set well-known {
    65001:100
  }

  ext-community-set rt-set {
    rt:65001:1
  }

  large-community-set lc-set {
    65001:1:1
  }

  bgp-ls {
    instance-id 0
  }
}",
            // tunnel-set and tunnel policy clauses
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  tunnel-set edge-tunnels {
    tunnel ip-in-ip {
      endpoint 2001:db8::1
      color 10
      protocol ipv6
      ds 46
    }
    tunnel ip-in-ip {
      endpoint next-hop
    }
    tunnel vxlan {
      endpoint 10.0.0.20
      vn-id 100
      mac aa:bb:cc:00:00:01
      udp-port 4790
      label-handling payload
      label 16
      label-index 5
      srgb 16000-23999
      srgb 100000-100009
    }
    tunnel l2tpv3 {
      endpoint 10.0.0.30
      session-id 9
      cookie 0xdead
    }
    tunnel mpls-in-gre {
      endpoint 10.0.0.40
      key 42
      protocol mpls
    }
  }

  policy p {
    statement {
      match tunnel-encap
      match tunnel-type ip-in-ip
      match tunnel-color 10
      set tunnel-encap edge-tunnels
      accept
    }
    statement {
      set tunnel-encap remove-type ip-in-ip
      reject
    }
  }
}",
            // telemetry variants
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    json {}
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    cloudwatch-emf {
      namespace Ggrt/Bgp
    }
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    json {}
    prometheus {}
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    prometheus {
      listen 0.0.0.0:9273
    }
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    prometheus {
      max-connections 8
      idle-timeout 5
      max-connection-age 30
    }
  }
}",
        ];
        for input in cases {
            let root =
                parse(input).unwrap_or_else(|err| panic!("parse failed for {:?}: {}", input, err));
            let serialized = root.to_string();
            let reparsed = parse(&serialized).unwrap_or_else(|err| {
                panic!(
                    "reparse failed for {:?}:\nserialized:\n{}\nerror: {}",
                    input, serialized, err
                )
            });
            assert_eq!(
                root, reparsed,
                "round-trip mismatch for input {:?}\nserialized:\n{}",
                input, serialized
            );
        }
    }

    #[test]
    fn test_display_format() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    remote-as 65002
  }
}";
        let root = parse(input).unwrap();
        assert_eq!(root.to_string(), input);
    }

    #[test]
    fn test_parse_invalid_afi_safi_rejected_at_parse_time() {
        let cases = vec![
            (
                "service bgp { peer x { family ipvv4 unicast { } } }",
                "invalid afi 'ipvv4'",
            ),
            (
                "service bgp { peer x { family ipv4 unicorn { } } }",
                "invalid safi 'unicorn'",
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

    #[test]
    fn test_parse_invalid_settings_carry_line() {
        // Errors from Setting::parse are wrapped with the keyword's line by the
        // recursive-descent parser.
        let cases = vec![
            ("service bgp { asn }", "asn requires a value"),
            ("service bgp { asn true }", "invalid asn 'true'"),
            ("service bgp { weird-key x }", "unknown setting 'weird-key'"),
            (
                "service bgp { peer x { weird-key x } }",
                "unknown setting 'weird-key'",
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

    #[test]
    fn test_parse_restart_block_errors() {
        let cases = [
            (
                "service bgp { peer x { graceful-restart { }\n graceful-restart { } } }",
                "duplicate 'graceful-restart' block",
            ),
            (
                "service bgp { graceful-restart { }\n graceful-restart { } }",
                "duplicate 'graceful-restart' block",
            ),
            (
                "service bgp { graceful-restart { restart-time 120 } }",
                "unknown graceful-restart directive 'restart-time'",
            ),
            (
                "service bgp { graceful-restart { selection-deferral-time 70000 } }",
                "invalid selection-deferral-time '70000'",
            ),
            (
                "service bgp { peer x { graceful-restart { selection-deferral-time 120 } } }",
                "unknown graceful-restart directive 'selection-deferral-time'",
            ),
            (
                "service bgp { selection-deferral-time 120 }",
                "unknown setting 'selection-deferral-time'",
            ),
            (
                "service bgp { peer x { graceful-restart { weird 1 } } }",
                "unknown graceful-restart directive 'weird'",
            ),
            (
                "service bgp { peer x { graceful-restart { restart-time 70000 } } }",
                "invalid restart-time '70000'",
            ),
            (
                "service bgp { peer x { max-prefix 1\n max-prefix 2 } }",
                "duplicate 'max-prefix'",
            ),
            (
                "service bgp { peer x { add-path-send some } }",
                "add-path-send must be 'all' or 'disabled'",
            ),
            (
                "service bgp { llgr { }\n llgr { } }",
                "duplicate 'llgr' block",
            ),
            (
                "service bgp { llgr { stale-time x } }",
                "invalid stale-time 'x'",
            ),
            (
                "service bgp { llgr { family ipv4 } }",
                "family requires safi",
            ),
            (
                "service bgp { bgp-ls { max-ls-entries -1 } }",
                "invalid max-ls-entries '-1'",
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

    #[test]
    fn test_parse_bmp_server() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  bmp-server 127.0.0.1:1790 {
    statistics-timeout 60
  }

  bmp-server [::1]:1790 {
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.bmp_servers().count(), 2);
        assert_eq!(body.bmp_servers().next().unwrap().addr, "127.0.0.1:1790");
        assert_eq!(
            body.bmp_servers().next().unwrap().statistics_timeout(),
            Some(60)
        );
        assert_eq!(body.bmp_servers().nth(1).unwrap().addr, "[::1]:1790");
        assert_eq!(
            body.bmp_servers().nth(1).unwrap().statistics_timeout(),
            None
        );
    }

    #[test]
    fn test_parse_rpki_cache() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  rpki-cache 127.0.0.1:323 {
    preference 1
    transport tcp
    refresh-interval 3600
  }

  rpki-cache 10.0.0.1:323 {
    preference 2
    transport ssh
    ssh-username rtr-user
    ssh-private-key-file /etc/bgp/rtr.key
    ssh-known-hosts-file /etc/bgp/known_hosts
    retry-interval 60
    expire-interval 7200
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.rpki_caches().count(), 2);

        let first = body.rpki_caches().next().unwrap();
        assert_eq!(first.addr, "127.0.0.1:323");
        assert_eq!(first.preference(), Some(1));
        assert_eq!(first.transport(), Some(TransportType::Tcp));
        assert_eq!(first.refresh_interval(), Some(3600));

        let second = body.rpki_caches().nth(1).unwrap();
        assert_eq!(second.preference(), Some(2));
        assert_eq!(second.transport(), Some(TransportType::Ssh));
        assert_eq!(second.ssh_username(), Some("rtr-user"));
        assert_eq!(second.ssh_private_key_file(), Some("/etc/bgp/rtr.key"));
        assert_eq!(second.retry_interval(), Some(60));
        assert_eq!(second.expire_interval(), Some(7200));
    }

    #[test]
    fn test_parse_telemetry() {
        // (block, json, cloudwatch-emf namespace, prometheus listen)
        let cases = [
            ("telemetry {\n  json {}\n}", true, None, None),
            (
                "telemetry {\n  cloudwatch-emf {\n    namespace Ggrt/Bgp\n  }\n}",
                false,
                Some("Ggrt/Bgp"),
                None,
            ),
            ("telemetry {\n}", false, None, None),
            ("telemetry {\n  prometheus {}\n}", false, None, Some(None)),
            (
                "telemetry {\n  json {}\n  prometheus {\n    listen 0.0.0.0:9273\n  }\n}",
                true,
                None,
                Some(Some("0.0.0.0:9273")),
            ),
            (
                "telemetry {\n  cloudwatch-emf {\n    namespace X\n  }\n  prometheus {}\n}",
                false,
                Some("X"),
                Some(None),
            ),
        ];
        for (block_text, json, namespace, prometheus) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n\n  {}\n}}",
                block_text
            );
            let root = parse(&input).unwrap();
            let telemetry = root.bgp().unwrap().telemetry().unwrap();
            assert_eq!(telemetry.json(), json, "input: {}", input);
            assert_eq!(
                telemetry
                    .cloudwatch_emf()
                    .and_then(CloudwatchEmfBlock::namespace),
                namespace,
                "input: {}",
                input
            );
            assert_eq!(
                telemetry.prometheus().map(PrometheusBlock::listen),
                prometheus,
                "input: {}",
                input
            );
        }
    }

    #[test]
    fn test_parse_telemetry_errors() {
        let cases = [
            (
                "telemetry {\n  json {}\n  cloudwatch-emf {\n    namespace X\n  }\n}",
                "'json' and 'cloudwatch-emf' are mutually exclusive",
            ),
            (
                "telemetry {\n  json {}\n  prometheus {}\n  cloudwatch-emf {\n    namespace X\n  }\n}",
                "'json' and 'cloudwatch-emf' are mutually exclusive",
            ),
            (
                "telemetry {\n  prometheus {}\n  prometheus {}\n}",
                "duplicate 'prometheus' block",
            ),
            (
                "telemetry {\n  prometheus {\n    weird 1\n  }\n}",
                "unknown prometheus directive 'weird'",
            ),
            (
                "telemetry {\n  prometheus {\n    idle-timeout soon\n  }\n}",
                "invalid idle-timeout 'soon'",
            ),
            (
                "telemetry {\n  cloudwatch-emf {\n  }\n}",
                "cloudwatch-emf requires 'namespace'",
            ),
            (
                "telemetry {\n}\n  telemetry {\n}",
                "duplicate 'telemetry' block",
            ),
            (
                "telemetry {\n  weird 1\n}",
                "unknown telemetry directive 'weird'",
            ),
            (
                "telemetry {\n  json {\n    weird 1\n  }\n}",
                "unknown json directive 'weird'",
            ),
            (
                "telemetry {\n  cloudwatch-emf {\n    weird 1\n  }\n}",
                "unknown cloudwatch-emf directive 'weird'",
            ),
            (
                "telemetry {\n  json {}\n  json {}\n}",
                "duplicate 'json' block",
            ),
        ];
        for (block_text, expected_message) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n  {}\n}}",
                block_text
            );
            let err = parse(&input).unwrap_err();
            assert!(
                err.message.contains(expected_message),
                "input: {} got: {}",
                input,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_bmp_server_unknown_directive() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n bmp-server 127.0.0.1:1 { weird 1 } }")
                .unwrap_err();
        assert!(
            err.message.contains("unknown bmp-server directive 'weird'"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn test_parse_rpki_cache_unknown_directive() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n rpki-cache 127.0.0.1:1 { weird 1 } }")
                .unwrap_err();
        assert!(
            err.message.contains("unknown rpki-cache directive 'weird'"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn test_parse_rpki_cache_invalid_transport() {
        let err = parse(
            "service bgp { asn 1\n router-id 1.1.1.1\n rpki-cache 127.0.0.1:1 { transport foo } }",
        )
        .unwrap_err();
        assert!(
            err.message.contains("invalid transport 'foo'"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn test_parse_trailing_tokens_rejected() {
        let cases = vec![
            (
                "service bgp { asn 65001 junk }",
                "unexpected trailing token",
            ),
            (
                "service bgp { peer 10.0.0.1 { remote-as 65001 junk } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { peer x { family ipv4 unicast { export policy p extra } } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { policy p { default reject extra } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { prefix-list p { 10.0.0.0/24 extra } }",
                "unexpected trailing token",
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

    pub(in crate::conf) fn sample_for(kind: ValueKind) -> &'static str {
        match kind {
            ValueKind::Asn => "65001",
            ValueKind::Ipv4 => "1.2.3.4",
            ValueKind::IpAddr => "1.2.3.4",
            ValueKind::PeerAddr => "fe80::1%eth0",
            ValueKind::AddrPort => "127.0.0.1:179",
            ValueKind::LogLevel => "debug",
            ValueKind::String => "value",
            ValueKind::Prefix => "10.0.0.0/24",
            ValueKind::Afi => "ipv4",
            ValueKind::Safi => "unicast",
            ValueKind::U8 => "100",
            ValueKind::U16 => "1179",
            ValueKind::U32 => "4096",
            ValueKind::U64 => "90",
            ValueKind::Bool => "true",
            ValueKind::Transport => "tcp",
            ValueKind::PolicyName => "mine-only",
            ValueKind::SetName => "my-prefixes",
            ValueKind::Action => "accept",
        }
    }

    #[test]
    fn test_top_key_parity() {
        for &key in BgpKey::all() {
            let value = sample_for(key.value_kind());
            let parsed = Setting::parse(key.as_str(), Some(value));
            assert!(
                parsed.is_ok(),
                "BgpKey::{:?} ({}) failed to parse value {:?}: {:?}",
                key,
                key.as_str(),
                value,
                parsed.err()
            );
        }
    }

    #[test]
    fn test_top_key_round_trip_through_grammar() {
        for &key in BgpKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  {} {}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("BgpKey::{:?} grammar parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert!(
                body.settings()
                    .any(|s| s.to_string().starts_with(key.as_str())),
                "BgpKey::{:?} ({}) not present after round-trip",
                key,
                key.as_str()
            );
        }
    }

    #[test]
    fn test_bmp_server_key_round_trip() {
        for &key in BmpServerKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  bmp-server 127.0.0.1:1790 {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("BmpServerKey::{:?} parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert_eq!(body.bmp_servers().next().unwrap().addr, "127.0.0.1:1790");
        }
    }

    #[test]
    fn test_rpki_cache_key_round_trip() {
        for &key in RpkiCacheKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  rpki-cache 127.0.0.1:323 {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("RpkiCacheKey::{:?} parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert_eq!(body.rpki_caches().next().unwrap().addr, "127.0.0.1:323");
        }
    }

    #[test]
    fn test_bgp_ls_key_round_trip() {
        for &key in BgpLsKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  bgp-ls {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("BgpLsKey::{:?} parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert!(body.bgp_ls().is_some());
        }
    }

    #[test]
    fn test_print_round_trips_or_parse_rejects() {
        // (input, parses). Accepted configs must print to text that parses
        // back to the same config.
        let cases = [
            ("service bgp { community-set \"\" {} }", true),
            ("service bgp { peer \"\" {} }", true),
            ("service bgp { sys-descr \"\" }", true),
            ("service bgp { peer p { addr \"\" } }", true),
            ("service bgp { policy \"\" { match \"\" \"\" } }", true),
            ("service bgp { policy p { default \"a{b}\" } }", true),
            ("service bgp { prefix-list m {\n\"\"\n} }", true),
            ("service bgp { neighbor-set \"a b\" {\n\"\"\n} }", true),
            ("service bgp { community-set \"x y\" {\n\"1 2\"\n} }", true),
            ("service bgp { ext-community-set e {\n\"#\"\n} }", true),
            ("service bgp { large-community-set l {\n\"}\"\n} }", true),
            ("service bgp { as-path-set m {\n\"\"\n} }", true),
            (
                "service bgp { peer \"a b\" { addr \"c d\"\nmd5-key-file \"e f\" } }",
                true,
            ),
            (
                "service bgp { policy p { statement { match prefix \"\"\nmatch community \"a b\" } } }",
                true,
            ),
            ("service bgp {\nlisten-addr \"ttt}\n}", false),
            ("service bgp {\npolicy p {\nmatch p \"\n}\n}", false),
            ("service bgp {\ncommunity-set e {\"\n}\n}", false),
            ("service bgp { as-path-set m {C\"} }", false),
            ("service bgp { community-set e\"{#} }", false),
            ("service bgp { policy \x00 {} }", false),
            ("service bgp { neighbor-set \u{2000}\x01 {} }", false),
        ];
        for (input, parses) in cases {
            let root = match parse(input) {
                Ok(root) => root,
                Err(err) => {
                    assert!(!parses, "for {:?}: {}", input, err);
                    continue;
                }
            };
            assert!(parses, "for {:?}: parsed", input);
            let printed = root.to_string();
            assert_eq!(
                parse(&printed),
                Ok(root),
                "for {:?}, printed:\n{}",
                input,
                printed
            );
        }
    }
}
