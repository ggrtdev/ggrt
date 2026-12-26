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

//! `bmp-server` blocks.

use crate::conf::lang::{parse_err, parse_items, stmts, write_block, Item, ParseError, Token};
use crate::conf::lang_bgp::{check_once, parse_scalar, quote_word, ValueKind};
use std::fmt;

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

pub(super) fn parse_bmp_server_block(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::lang::parse;
    use crate::conf::lang_bgp::tests::sample_for;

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
}
