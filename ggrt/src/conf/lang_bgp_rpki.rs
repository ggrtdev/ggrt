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

//! `rpki-cache` blocks.

use crate::conf::bgp::TransportType;
use crate::conf::lang::{
    expect_word, finish_statement, parse_err, parse_items, stmts, write_block, Item, ParseError,
    Token,
};
use crate::conf::lang_bgp::{check_once, parse_value, quote_word, ValueKind};
use std::fmt;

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

pub(super) fn parse_rpki_cache_block(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::lang::parse;
    use crate::conf::lang_bgp::tests::sample_for;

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
}
