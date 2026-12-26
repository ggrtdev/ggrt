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

//! The `telemetry` block.

use crate::conf::lang::{
    parse_err, parse_items, stmts, stmts_mut, write_block, Item, ParseError, Token,
};
use crate::conf::lang_bgp::{check_once, check_once_block, open_block, parse_scalar, quote_word};
use std::fmt;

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

pub(super) fn parse_telemetry_block(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::lang::parse;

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
}
