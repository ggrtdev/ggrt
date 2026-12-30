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

//! Edits of the candidate config: `set` and `unset`.

use crate::parser::{Command, EntryRange};
use crate::shell::Shell;
use ggrt::conf::bgp::{Afi, Safi};
use ggrt::conf::lang::{lines, push_block, push_stmt, remove_stmts, set_stmt, Item, Root, Service};
use ggrt::conf::lang_bgp::{
    BgpKey, BgpLsBlock, BgpLsKey, BgpLsStmt, BgpServiceBody, BgpSetting, BgpStmt, BmpServerBlock,
    BmpServerKey, BmpServerStmt, CloudwatchEmfBlock, CloudwatchEmfStmt, FamilyDirective,
    FamilyDirectiveKey, FilterAction, JsonBlock, MasklengthRange, OriginateRoute, PeerBlock,
    PeerKey, PeerSetting, PeerStmt, PolicyBlock, PolicyRule, PreferCurrentPathBlock,
    PreferCurrentPathKey, PreferCurrentPathStmt, PrefixListBlock, PrefixListEntry, PrometheusBlock,
    PrometheusStmt, RpkiCacheBlock, RpkiCacheKey, RpkiCacheStmt, ServerGracefulRestartBlock,
    ServerGracefulRestartKey, ServerGracefulRestartStmt, StatementBlock, TelemetryBlock,
    TelemetryStmt,
};
use ggrt::conf::lang_krib::{KribKey, KribServiceBody, KribStmt};
use std::str::FromStr;

/// Apply one set/unset command to the candidate.
pub fn apply_edit(shell: &mut Shell, cmd: Command, args: &[String]) -> Result<(), String> {
    match cmd {
        Command::SetTop(key) => apply_set_top(shell, key, &args[0])?,
        Command::SetTopOriginate => apply_set_top_originate(shell, &args[0], &args[1])?,
        Command::SetPeer(key) => apply_set_peer(shell, key, &args[0], &args[1])?,
        Command::SetPeerFamily(directive) => {
            apply_set_peer_family(shell, directive, &args[0], &args[1], &args[2], &args[3])?
        }
        Command::SetPolicyMatch => apply_set_policy_match(shell, &args[0], &args[1], &args[2])?,
        Command::SetPolicyDefault => apply_set_policy_default(shell, &args[0], &args[1])?,
        Command::SetPrefixListEntry(range) => {
            apply_set_prefix_list_entry(shell, &args[0], prefix_list_entry(range, &args[1..])?)?
        }
        Command::SetBmpServer(key) => apply_set_bmp_server(shell, key, &args[0], &args[1])?,
        Command::SetRpkiCache(key) => apply_set_rpki_cache(shell, key, &args[0], &args[1])?,
        Command::SetBgpLs(key) => apply_set_bgp_ls(shell, key, &args[0])?,
        Command::SetGracefulRestart(key) => apply_set_graceful_restart(shell, key, &args[0])?,
        Command::SetPreferCurrentPath(key) => apply_set_prefer_current_path(shell, key, &args[0])?,
        Command::SetTelemetryJson => apply_set_telemetry_json(shell)?,
        Command::SetTelemetryCloudwatchEmf => apply_set_telemetry_cloudwatch_emf(shell, &args[0])?,
        Command::SetTelemetryPrometheus => apply_set_telemetry_prometheus(shell)?,
        Command::SetTelemetryPrometheusListen => {
            apply_set_telemetry_prometheus_listen(shell, &args[0])?
        }
        Command::SetKrib(key) => apply_set_krib(shell, key, &args[0])?,

        Command::UnsetTop(key) => apply_unset_top(shell, key)?,
        Command::UnsetTopOriginate => apply_unset_top_originate(shell, &args[0])?,
        Command::UnsetPeer => apply_unset_peer(shell, &args[0])?,
        Command::UnsetPeerSetting(key) => apply_unset_peer_setting(shell, key, &args[0])?,
        Command::UnsetPeerFamily => apply_unset_peer_family(shell, &args[0], &args[1], &args[2])?,
        Command::UnsetPeerFamilyDirective(directive) => {
            apply_unset_peer_family_directive(shell, directive, &args[0], &args[1], &args[2])?
        }
        Command::UnsetPolicy => apply_unset_policy(shell, &args[0])?,
        Command::UnsetPrefixList => apply_unset_prefix_list(shell, &args[0])?,
        Command::UnsetPrefixListEntry(range) => {
            apply_unset_prefix_list_entry(shell, &args[0], &prefix_list_entry(range, &args[1..])?)?
        }
        Command::UnsetBmpServer => apply_unset_bmp_server(shell, &args[0])?,
        Command::UnsetBmpServerSetting(key) => {
            apply_unset_bmp_server_setting(shell, key, &args[0])?
        }
        Command::UnsetRpkiCache => apply_unset_rpki_cache(shell, &args[0])?,
        Command::UnsetRpkiCacheSetting(key) => {
            apply_unset_rpki_cache_setting(shell, key, &args[0])?
        }
        Command::UnsetBgpLs => apply_unset_bgp_ls(shell)?,
        Command::UnsetBgpLsSetting(key) => apply_unset_bgp_ls_setting(shell, key)?,
        Command::UnsetGracefulRestart => apply_unset_graceful_restart(shell)?,
        Command::UnsetGracefulRestartSetting(key) => {
            apply_unset_graceful_restart_setting(shell, key)?
        }
        Command::UnsetPreferCurrentPath => apply_unset_prefer_current_path(shell)?,
        Command::UnsetPreferCurrentPathSetting(key) => {
            apply_unset_prefer_current_path_setting(shell, key)?
        }
        Command::UnsetTelemetry => apply_unset_telemetry(shell)?,
        Command::UnsetTelemetryJson => apply_unset_telemetry_json(shell)?,
        Command::UnsetTelemetryCloudwatchEmf => apply_unset_telemetry_cloudwatch_emf(shell)?,
        Command::UnsetTelemetryPrometheus => apply_unset_telemetry_prometheus(shell)?,
        Command::UnsetTelemetryPrometheusListen => apply_unset_telemetry_prometheus_listen(shell)?,
        Command::UnsetKrib(key) => apply_unset_krib(shell, key)?,
        _ => return Err(format!("{:?} is not a config edit", cmd)),
    }
    Ok(())
}

pub fn apply_set_top(shell: &mut Shell, key: BgpKey, value: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let setting = BgpSetting::parse(key.as_str(), Some(value))?;
    set_stmt(
        &mut body.items,
        BgpStmt::Setting(setting),
        |stmt| matches!(stmt, BgpStmt::Setting(old) if key.matches(old)),
    );
    Ok(())
}

pub fn apply_set_top_originate(
    shell: &mut Shell,
    prefix: &str,
    nexthop: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let route = OriginateRoute {
        prefix: prefix.to_string(),
        nexthop: nexthop.to_string(),
        ..Default::default()
    };
    let stmt = BgpStmt::Setting(BgpSetting::Originate(Box::new(route)));
    set_stmt(&mut body.items, stmt, |stmt| is_originate(stmt, prefix));
    Ok(())
}

pub fn apply_set_peer(
    shell: &mut Shell,
    key: PeerKey,
    peer_name: &str,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let setting = PeerSetting::parse(key.as_str(), Some(value))?;
    peer_mut(body, peer_name)?.set(key, setting);
    Ok(())
}

pub fn apply_set_peer_family(
    shell: &mut Shell,
    directive: FamilyDirectiveKey,
    peer_name: &str,
    afi_str: &str,
    safi_str: &str,
    name: &str,
) -> Result<(), String> {
    let afi = parse_afi(afi_str)?;
    let safi = parse_safi(safi_str)?;
    let body = bgp_body_mut(shell)?;
    let family = peer_mut(body, peer_name)?
        .family_mut(afi, safi)
        .ok_or_else(|| format!("family {} {} not found", afi_str, safi_str))?;
    let new = match directive {
        FamilyDirectiveKey::ExportPolicy => FamilyDirective::ExportPolicy(name.to_string()),
        FamilyDirectiveKey::ImportPolicy => FamilyDirective::ImportPolicy(name.to_string()),
    };
    set_stmt(&mut family.items, new, |old| directive.matches(old));
    Ok(())
}

pub fn apply_set_policy_match(
    shell: &mut Shell,
    name: &str,
    set: &str,
    action: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let policy = policy_mut(body, name)?;
    let rule = PolicyRule::Match {
        set_name: set.to_string(),
        action: action.to_string(),
    };
    set_stmt(
        &mut policy.items,
        rule,
        |rule| matches!(rule, PolicyRule::Match { set_name, .. } if set_name == set),
    );
    Ok(())
}

pub fn apply_set_policy_default(shell: &mut Shell, name: &str, action: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let policy = policy_mut(body, name)?;
    let filter_action: FilterAction = action.parse()?;
    let rule = PolicyRule::Default(StatementBlock::from(filter_action));
    set_stmt(&mut policy.items, rule, |rule| {
        matches!(rule, PolicyRule::Default(_))
    });
    Ok(())
}

pub fn apply_set_prefix_list_entry(
    shell: &mut Shell,
    name: &str,
    entry: PrefixListEntry,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let plist = prefix_list_mut(body, name)?;
    if !plist.prefixes().any(|have| *have == entry) {
        push_stmt(&mut plist.items, entry);
    }
    Ok(())
}

pub fn apply_set_bmp_server(
    shell: &mut Shell,
    key: BmpServerKey,
    addr: &str,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let bmp = bmp_server_mut(body, addr)?;
    let stmt = match key {
        BmpServerKey::StatisticsTimeout => {
            BmpServerStmt::StatisticsTimeout(parse_value::<u64>(key.as_str(), value)?)
        }
    };
    set_stmt(&mut bmp.items, stmt, |_| true);
    Ok(())
}

pub fn apply_set_rpki_cache(
    shell: &mut Shell,
    key: RpkiCacheKey,
    addr: &str,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let rpki = rpki_cache_mut(body, addr)?;
    let stmt = RpkiCacheStmt::parse(key, value)?;
    set_stmt(&mut rpki.items, stmt, |old| old.key() == key);
    Ok(())
}

pub fn apply_set_bgp_ls(shell: &mut Shell, key: BgpLsKey, value: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let stmt = match key {
        BgpLsKey::InstanceId => BgpLsStmt::InstanceId(parse_value(key.as_str(), value)?),
        BgpLsKey::MaxLsEntries => BgpLsStmt::MaxLsEntries(parse_value(key.as_str(), value)?),
    };
    if body.bgp_ls().is_none() {
        push_block(&mut body.items, BgpStmt::BgpLs(BgpLsBlock::default()));
    }
    let block = body
        .bgp_ls_blocks_mut()
        .next()
        .ok_or_else(|| "bgp-ls not found".to_string())?;
    set_stmt(&mut block.items, stmt, |old| old.key() == key);
    Ok(())
}

pub fn apply_set_graceful_restart(
    shell: &mut Shell,
    key: ServerGracefulRestartKey,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let stmt = match key {
        ServerGracefulRestartKey::SelectionDeferralTime => {
            ServerGracefulRestartStmt::SelectionDeferralTime(parse_value(key.as_str(), value)?)
        }
    };
    if body.graceful_restart().is_none() {
        push_block(
            &mut body.items,
            BgpStmt::GracefulRestart(ServerGracefulRestartBlock::default()),
        );
    }
    let block = body
        .graceful_restart_mut()
        .ok_or_else(|| "graceful-restart not found".to_string())?;
    set_stmt(&mut block.items, stmt, |old| old.key() == key);
    Ok(())
}

pub fn apply_set_prefer_current_path(
    shell: &mut Shell,
    key: PreferCurrentPathKey,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let value = parse_value(key.as_str(), value)?;
    let stmt = match key {
        PreferCurrentPathKey::Ebgp => PreferCurrentPathStmt::Ebgp(value),
        PreferCurrentPathKey::Ibgp => PreferCurrentPathStmt::Ibgp(value),
    };
    if body.prefer_current_path().is_none() {
        push_block(
            &mut body.items,
            BgpStmt::PreferCurrentPath(PreferCurrentPathBlock::default()),
        );
    }
    let block = body
        .prefer_current_path_mut()
        .ok_or_else(|| "prefer-current-path not found".to_string())?;
    set_stmt(&mut block.items, stmt, |old| old.key() == key);
    Ok(())
}

pub fn apply_set_telemetry_json(shell: &mut Shell) -> Result<(), String> {
    let telemetry = telemetry_mut(bgp_body_mut(shell)?)?;
    if telemetry.cloudwatch_emf().is_some() {
        return Err(
            "json and cloudwatch-emf are mutually exclusive; unset telemetry cloudwatch-emf first"
                .into(),
        );
    }
    if !telemetry.json() {
        push_stmt(
            &mut telemetry.items,
            TelemetryStmt::Json(JsonBlock::default()),
        );
    }
    Ok(())
}

pub fn apply_set_telemetry_cloudwatch_emf(
    shell: &mut Shell,
    namespace: &str,
) -> Result<(), String> {
    let telemetry = telemetry_mut(bgp_body_mut(shell)?)?;
    if telemetry.json() {
        return Err(
            "json and cloudwatch-emf are mutually exclusive; unset telemetry json first".into(),
        );
    }
    let emf = CloudwatchEmfBlock {
        items: lines([CloudwatchEmfStmt::Namespace(namespace.to_string())]),
    };
    set_stmt(
        &mut telemetry.items,
        TelemetryStmt::CloudwatchEmf(emf),
        |stmt| matches!(stmt, TelemetryStmt::CloudwatchEmf(_)),
    );
    Ok(())
}

pub fn apply_set_telemetry_prometheus(shell: &mut Shell) -> Result<(), String> {
    prometheus_mut(bgp_body_mut(shell)?)?;
    Ok(())
}

pub fn apply_set_telemetry_prometheus_listen(shell: &mut Shell, addr: &str) -> Result<(), String> {
    let prometheus = prometheus_mut(bgp_body_mut(shell)?)?;
    set_stmt(
        &mut prometheus.items,
        PrometheusStmt::Listen(addr.to_string()),
        |_| true,
    );
    Ok(())
}

pub fn apply_set_krib(shell: &mut Shell, key: KribKey, value: &str) -> Result<(), String> {
    let stmt = KribStmt::parse(key, value)?;
    let body = krib_body_mut(shell)?;
    set_stmt(&mut body.items, stmt, |old| old.key() == key);
    Ok(())
}

pub fn apply_unset_krib(shell: &mut Shell, key: KribKey) -> Result<(), String> {
    let candidate = shell
        .candidate
        .as_mut()
        .ok_or_else(|| "no candidate config".to_string())?;
    let removed = candidate
        .config
        .krib_mut()
        .is_some_and(|body| remove_stmts(&mut body.items, |stmt| stmt.key() == key));
    if !removed {
        return Err(format!("{} not set", key.as_str()));
    }
    Ok(())
}

pub fn apply_unset_top(shell: &mut Shell, key: BgpKey) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BgpStmt::Setting(old) if key.matches(old)),
    );
    if !removed {
        return Err(format!("{} not set", key.as_str()));
    }
    Ok(())
}

pub fn apply_unset_top_originate(shell: &mut Shell, prefix: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| is_originate(stmt, prefix)) {
        return Err(format!("originate {} not set", prefix));
    }
    Ok(())
}

pub fn apply_unset_peer(shell: &mut Shell, peer_name: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BgpStmt::Peer(peer) if peer.name == peer_name),
    );
    if !removed {
        return Err(format!("peer {} not found", peer_name));
    }
    Ok(())
}

pub fn apply_unset_peer_setting(
    shell: &mut Shell,
    key: PeerKey,
    peer_name: &str,
) -> Result<(), String> {
    let peer = find_peer_mut(bgp_body_mut(shell)?, peer_name)?;
    if !peer.unset(key) {
        return Err(format!("{} not set on peer {}", key.as_str(), peer_name));
    }
    Ok(())
}

pub fn apply_unset_peer_family(
    shell: &mut Shell,
    peer_name: &str,
    afi_str: &str,
    safi_str: &str,
) -> Result<(), String> {
    let afi = parse_afi(afi_str)?;
    let safi = parse_safi(safi_str)?;
    let peer = find_peer_mut(bgp_body_mut(shell)?, peer_name)?;
    let removed = remove_stmts(
        &mut peer.items,
        |stmt| matches!(stmt, PeerStmt::Family(family) if family.afi == afi && family.safi == safi),
    );
    if !removed {
        return Err(format!(
            "family {} {} not set on peer {}",
            afi_str, safi_str, peer_name
        ));
    }
    Ok(())
}

pub fn apply_unset_peer_family_directive(
    shell: &mut Shell,
    directive: FamilyDirectiveKey,
    peer_name: &str,
    afi_str: &str,
    safi_str: &str,
) -> Result<(), String> {
    let afi = parse_afi(afi_str)?;
    let safi = parse_safi(safi_str)?;
    let peer = find_peer_mut(bgp_body_mut(shell)?, peer_name)?;
    let family = peer
        .families_mut()
        .find(|family| family.afi == afi && family.safi == safi)
        .ok_or_else(|| {
            format!(
                "family {} {} not set on peer {}",
                afi_str, safi_str, peer_name
            )
        })?;
    if !remove_stmts(&mut family.items, |old| directive.matches(old)) {
        return Err(format!(
            "{} policy not set on peer {} family {} {}",
            directive.as_str(),
            peer_name,
            afi_str,
            safi_str
        ));
    }
    Ok(())
}

pub fn apply_unset_policy(shell: &mut Shell, name: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BgpStmt::Policy(policy) if policy.name == name),
    );
    if !removed {
        return Err(format!("policy {} not found", name));
    }
    Ok(())
}

pub fn apply_unset_prefix_list(shell: &mut Shell, name: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BgpStmt::PrefixList(plist) if plist.name == name),
    );
    if !removed {
        return Err(format!("prefix-list {} not found", name));
    }
    Ok(())
}

pub fn apply_unset_prefix_list_entry(
    shell: &mut Shell,
    name: &str,
    entry: &PrefixListEntry,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let plist = body
        .prefix_lists_mut()
        .find(|plist| plist.name == name)
        .ok_or_else(|| format!("prefix-list {} not found", name))?;
    if remove_stmts(&mut plist.items, |have| have == entry) {
        return Ok(());
    }
    let mut message = format!("prefix {} not in prefix-list {}", entry, name);
    let same_prefix: Vec<String> = plist
        .prefixes()
        .filter(|have| have.prefix == entry.prefix)
        .map(|have| have.to_string())
        .collect();
    if !same_prefix.is_empty() {
        message.push_str(&format!(", it has: {}", same_prefix.join(", ")));
    }
    Err(message)
}

pub fn apply_unset_bmp_server(shell: &mut Shell, addr: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BgpStmt::BmpServer(bmp) if bmp.addr == addr),
    );
    if !removed {
        return Err(format!("bmp-server {} not found", addr));
    }
    Ok(())
}

pub fn apply_unset_bmp_server_setting(
    shell: &mut Shell,
    key: BmpServerKey,
    addr: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let bmp = body
        .bmp_servers_mut()
        .find(|bmp| bmp.addr == addr)
        .ok_or_else(|| format!("bmp-server {} not found", addr))?;
    let removed = remove_stmts(&mut bmp.items, |stmt| match (key, stmt) {
        (BmpServerKey::StatisticsTimeout, BmpServerStmt::StatisticsTimeout(_)) => true,
    });
    if !removed {
        return Err(format!("{} not set on bmp-server {}", key.as_str(), addr));
    }
    Ok(())
}

pub fn apply_unset_rpki_cache(shell: &mut Shell, addr: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BgpStmt::RpkiCache(rpki) if rpki.addr == addr),
    );
    if !removed {
        return Err(format!("rpki-cache {} not found", addr));
    }
    Ok(())
}

pub fn apply_unset_rpki_cache_setting(
    shell: &mut Shell,
    key: RpkiCacheKey,
    addr: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let rpki = body
        .rpki_caches_mut()
        .find(|rpki| rpki.addr == addr)
        .ok_or_else(|| format!("rpki-cache {} not found", addr))?;
    if !remove_stmts(&mut rpki.items, |stmt| stmt.key() == key) {
        return Err(format!("{} not set on rpki-cache {}", key.as_str(), addr));
    }
    Ok(())
}

pub fn apply_unset_bgp_ls(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| matches!(stmt, BgpStmt::BgpLs(_))) {
        return Err("bgp-ls not set".into());
    }
    Ok(())
}

pub fn apply_unset_bgp_ls_setting(shell: &mut Shell, key: BgpLsKey) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let block = body
        .bgp_ls_blocks_mut()
        .next()
        .ok_or_else(|| "bgp-ls not set".to_string())?;
    if !remove_stmts(&mut block.items, |stmt| stmt.key() == key) {
        return Err(format!("bgp-ls {} not set", key.as_str()));
    }
    Ok(())
}

pub fn apply_unset_graceful_restart(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| {
        matches!(stmt, BgpStmt::GracefulRestart(_))
    }) {
        return Err("graceful-restart not set".into());
    }
    Ok(())
}

pub fn apply_unset_graceful_restart_setting(
    shell: &mut Shell,
    key: ServerGracefulRestartKey,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let block = body
        .graceful_restart_mut()
        .ok_or_else(|| "graceful-restart not set".to_string())?;
    if !remove_stmts(&mut block.items, |stmt| stmt.key() == key) {
        return Err(format!("graceful-restart {} not set", key.as_str()));
    }
    Ok(())
}

pub fn apply_unset_prefer_current_path(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| {
        matches!(stmt, BgpStmt::PreferCurrentPath(_))
    }) {
        return Err("prefer-current-path not set".into());
    }
    Ok(())
}

pub fn apply_unset_prefer_current_path_setting(
    shell: &mut Shell,
    key: PreferCurrentPathKey,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let block = body
        .prefer_current_path_mut()
        .ok_or_else(|| "prefer-current-path not set".to_string())?;
    if !remove_stmts(&mut block.items, |stmt| stmt.key() == key) {
        return Err(format!("prefer-current-path {} not set", key.as_str()));
    }
    Ok(())
}

pub fn apply_unset_telemetry(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| {
        matches!(stmt, BgpStmt::Telemetry(_))
    }) {
        return Err("telemetry not set".into());
    }
    Ok(())
}

pub fn apply_unset_telemetry_json(shell: &mut Shell) -> Result<(), String> {
    unset_telemetry_stmt(shell, "json", |stmt| matches!(stmt, TelemetryStmt::Json(_)))
}

pub fn apply_unset_telemetry_cloudwatch_emf(shell: &mut Shell) -> Result<(), String> {
    unset_telemetry_stmt(shell, "cloudwatch-emf", |stmt| {
        matches!(stmt, TelemetryStmt::CloudwatchEmf(_))
    })
}

pub fn apply_unset_telemetry_prometheus(shell: &mut Shell) -> Result<(), String> {
    unset_telemetry_stmt(shell, "prometheus", |stmt| {
        matches!(stmt, TelemetryStmt::Prometheus(_))
    })
}

pub fn apply_unset_telemetry_prometheus_listen(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = body
        .telemetry_blocks_mut()
        .flat_map(|telemetry| telemetry.prometheus_blocks_mut())
        .any(|prometheus| remove_stmts(&mut prometheus.items, |_| true));
    if !removed {
        return Err("telemetry prometheus listen not set".into());
    }
    Ok(())
}

/// Remove the statements of the `telemetry` block that match `remove`.
fn unset_telemetry_stmt(
    shell: &mut Shell,
    what: &str,
    remove: impl Fn(&TelemetryStmt) -> bool,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = body
        .telemetry_blocks_mut()
        .any(|telemetry| remove_stmts(&mut telemetry.items, &remove));
    if !removed {
        return Err(format!("telemetry {} not set", what));
    }
    Ok(())
}

fn bgp_body_mut(shell: &mut Shell) -> Result<&mut BgpServiceBody, String> {
    let candidate = &mut shell
        .candidate
        .as_mut()
        .ok_or_else(|| "no candidate config".to_string())?
        .config;
    if candidate.bgp().is_none() {
        push_service(candidate, Service::Bgp(BgpServiceBody::default()));
    }
    candidate
        .bgp_mut()
        .ok_or_else(|| "no service bgp block".to_string())
}

fn krib_body_mut(shell: &mut Shell) -> Result<&mut KribServiceBody, String> {
    let candidate = &mut shell
        .candidate
        .as_mut()
        .ok_or_else(|| "no candidate config".to_string())?
        .config;
    if candidate.krib().is_none() {
        push_service(candidate, Service::Krib(KribServiceBody::default()));
    }
    candidate
        .krib_mut()
        .ok_or_else(|| "no service krib block".to_string())
}

/// Add a service block on a line of its own.
fn push_service(config: &mut Root, service: Service) {
    if !matches!(config.items.last(), None | Some(Item::Newline)) {
        config.items.push(Item::Newline);
    }
    config.items.push(Item::Stmt(service));
    config.items.push(Item::Newline);
}

fn is_originate(stmt: &BgpStmt, prefix: &str) -> bool {
    matches!(stmt, BgpStmt::Setting(BgpSetting::Originate(route)) if route.prefix == prefix)
}

fn find_peer_mut<'a>(
    body: &'a mut BgpServiceBody,
    peer_name: &str,
) -> Result<&'a mut PeerBlock, String> {
    body.peers_mut()
        .find(|peer| peer.name == peer_name)
        .ok_or_else(|| format!("peer {} not found", peer_name))
}

/// The `peer` block named `peer_name`, added if there is none.
fn peer_mut<'a>(
    body: &'a mut BgpServiceBody,
    peer_name: &str,
) -> Result<&'a mut PeerBlock, String> {
    if !body.peers().any(|peer| peer.name == peer_name) {
        let peer = PeerBlock {
            name: peer_name.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BgpStmt::Peer(peer));
    }
    find_peer_mut(body, peer_name)
}

/// The `policy` block named `name`, added if there is none.
fn policy_mut<'a>(body: &'a mut BgpServiceBody, name: &str) -> Result<&'a mut PolicyBlock, String> {
    if !body.policies().any(|policy| policy.name == name) {
        let policy = PolicyBlock {
            name: name.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BgpStmt::Policy(policy));
    }
    body.policies_mut()
        .find(|policy| policy.name == name)
        .ok_or_else(|| format!("policy {} not found", name))
}

/// The prefix-list entry for `args`: the prefix, then the masklengths of `range`.
fn prefix_list_entry(range: EntryRange, args: &[String]) -> Result<PrefixListEntry, String> {
    let range = match range {
        EntryRange::Plain => None,
        EntryRange::Exact => Some(MasklengthRange::Exact),
        EntryRange::Ge => Some(MasklengthRange::Range {
            ge: Some(parse_value("ge", &args[1])?),
            le: None,
        }),
        EntryRange::Le => Some(MasklengthRange::Range {
            ge: None,
            le: Some(parse_value("le", &args[1])?),
        }),
        EntryRange::GeLe => Some(MasklengthRange::Range {
            ge: Some(parse_value("ge", &args[1])?),
            le: Some(parse_value("le", &args[2])?),
        }),
    };
    Ok(PrefixListEntry {
        prefix: args[0].clone(),
        range,
    })
}

/// The `prefix-list` block named `name`, added if there is none.
fn prefix_list_mut<'a>(
    body: &'a mut BgpServiceBody,
    name: &str,
) -> Result<&'a mut PrefixListBlock, String> {
    if !body.prefix_lists().any(|plist| plist.name == name) {
        let plist = PrefixListBlock {
            name: name.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BgpStmt::PrefixList(plist));
    }
    body.prefix_lists_mut()
        .find(|plist| plist.name == name)
        .ok_or_else(|| format!("prefix-list {} not found", name))
}

/// The `bmp-server` block for `addr`, added if there is none.
fn bmp_server_mut<'a>(
    body: &'a mut BgpServiceBody,
    addr: &str,
) -> Result<&'a mut BmpServerBlock, String> {
    if !body.bmp_servers().any(|bmp| bmp.addr == addr) {
        let bmp = BmpServerBlock {
            addr: addr.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BgpStmt::BmpServer(bmp));
    }
    body.bmp_servers_mut()
        .find(|bmp| bmp.addr == addr)
        .ok_or_else(|| format!("bmp-server {} not found", addr))
}

/// The `rpki-cache` block for `addr`, added if there is none.
fn rpki_cache_mut<'a>(
    body: &'a mut BgpServiceBody,
    addr: &str,
) -> Result<&'a mut RpkiCacheBlock, String> {
    if !body.rpki_caches().any(|rpki| rpki.addr == addr) {
        let rpki = RpkiCacheBlock {
            addr: addr.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BgpStmt::RpkiCache(rpki));
    }
    body.rpki_caches_mut()
        .find(|rpki| rpki.addr == addr)
        .ok_or_else(|| format!("rpki-cache {} not found", addr))
}

/// The `telemetry` block, added if there is none.
fn telemetry_mut(body: &mut BgpServiceBody) -> Result<&mut TelemetryBlock, String> {
    if body.telemetry().is_none() {
        push_block(
            &mut body.items,
            BgpStmt::Telemetry(TelemetryBlock::default()),
        );
    }
    body.telemetry_blocks_mut()
        .next()
        .ok_or_else(|| "telemetry not found".to_string())
}

/// The `prometheus` block of `telemetry`, added if there is none.
fn prometheus_mut(body: &mut BgpServiceBody) -> Result<&mut PrometheusBlock, String> {
    let telemetry = telemetry_mut(body)?;
    if telemetry.prometheus().is_none() {
        push_stmt(
            &mut telemetry.items,
            TelemetryStmt::Prometheus(PrometheusBlock::default()),
        );
    }
    telemetry
        .prometheus_blocks_mut()
        .next()
        .ok_or_else(|| "telemetry prometheus not found".to_string())
}

fn parse_afi(s: &str) -> Result<Afi, String> {
    Afi::from_str(s).map_err(|e| format!("invalid afi '{}': {}", s, e))
}

fn parse_safi(s: &str) -> Result<Safi, String> {
    Safi::from_str(s).map_err(|e| format!("invalid safi '{}': {}", s, e))
}

fn parse_value<T>(key: &str, value: &str) -> Result<T, String>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    value
        .parse::<T>()
        .map_err(|e| format!("invalid {} '{}': {}", key, value, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_configure::tests::setup_bgp;
    use ggrt::conf::bgp::{Asn, HoldTime, TransportType};
    use ggrt::conf::lang_bgp::PolicyStatementStmt;

    fn plain_entry(prefix: &str) -> PrefixListEntry {
        PrefixListEntry {
            prefix: prefix.to_string(),
            range: None,
        }
    }

    #[test]
    fn test_apply_set_top() {
        let mut shell = setup_bgp();

        apply_set_top(&mut shell, BgpKey::Asn, "65001").unwrap();
        apply_set_top(&mut shell, BgpKey::RouterId, "1.2.3.4").unwrap();
        apply_set_top(&mut shell, BgpKey::HoldTime, "120").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body
            .settings()
            .any(|setting| setting == &BgpSetting::Asn(Asn::new(65001).unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &BgpSetting::RouterId("1.2.3.4".parse().unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &BgpSetting::HoldTime(HoldTime::new(120).unwrap())));
    }

    #[test]
    fn test_apply_set_top_replaces() {
        let mut shell = setup_bgp();

        apply_set_top(&mut shell, BgpKey::Asn, "65001").unwrap();
        apply_set_top(&mut shell, BgpKey::Asn, "65002").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let asns: Vec<_> = body
            .settings()
            .filter(|s| matches!(s, BgpSetting::Asn(_)))
            .collect();
        assert_eq!(asns.len(), 1);
        assert!(body
            .settings()
            .any(|setting| setting == &BgpSetting::Asn(Asn::new(65002).unwrap())));
    }

    #[test]
    fn test_apply_set_top_originate_replaces_in_place() {
        let mut shell = setup_bgp();

        apply_set_top_originate(&mut shell, "10.0.0.0/24", "192.168.1.1").unwrap();
        apply_set_top_originate(&mut shell, "10.0.1.0/24", "192.168.1.1").unwrap();
        // Same prefix, different nexthop -- last write wins.
        apply_set_top_originate(&mut shell, "10.0.0.0/24", "192.168.1.2").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let originates: Vec<_> = body
            .settings()
            .filter_map(|s| match s {
                BgpSetting::Originate(r) => Some((r.prefix.clone(), r.nexthop.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            originates,
            vec![
                ("10.0.0.0/24".to_string(), "192.168.1.2".to_string()),
                ("10.0.1.0/24".to_string(), "192.168.1.1".to_string()),
            ]
        );
    }

    #[test]
    fn test_apply_set_peer_creates_block() {
        let mut shell = setup_bgp();

        apply_set_peer(&mut shell, PeerKey::RemoteAs, "spine1", "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::Address, "spine1", "fe80::2%eth0").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.peers().count(), 1);
        let peer = body.peers().next().unwrap();
        assert_eq!(peer.name, "spine1");
        assert!(peer
            .settings()
            .any(|setting| setting == &PeerSetting::RemoteAs(Asn::new(65001).unwrap())));
        assert!(peer
            .settings()
            .any(|setting| setting == &PeerSetting::Address("fe80::2%eth0".into())));
    }

    #[test]
    fn test_apply_set_peer_replaces_setting() {
        let mut shell = setup_bgp();

        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65002").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let peer = body.peers().next().unwrap();
        let asns: Vec<_> = peer
            .settings()
            .filter(|s| matches!(s, PeerSetting::RemoteAs(_)))
            .collect();
        assert_eq!(asns.len(), 1);
        assert!(peer
            .settings()
            .any(|setting| setting == &PeerSetting::RemoteAs(Asn::new(65002).unwrap())));
    }

    #[test]
    fn test_apply_set_peer_family_directive() {
        let mut shell = setup_bgp();

        apply_set_peer_family(
            &mut shell,
            FamilyDirectiveKey::ExportPolicy,
            "10.0.0.1",
            "ipv4",
            "unicast",
            "mine-only",
        )
        .unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let peer = body.peers().next().unwrap();
        assert_eq!(peer.families().count(), 1);
        assert_eq!(peer.families().next().unwrap().afi, Afi::Ipv4);
        assert_eq!(peer.families().next().unwrap().safi, Safi::Unicast);
        assert!(matches!(
            peer.families().next().unwrap().directives().next().unwrap(),
            FamilyDirective::ExportPolicy(name) if name == "mine-only"
        ));
    }

    #[test]
    fn test_apply_set_policy_match_then_default() {
        let mut shell = setup_bgp();

        apply_set_policy_match(&mut shell, "mine-only", "my-prefixes", "accept").unwrap();
        apply_set_policy_default(&mut shell, "mine-only", "reject").unwrap();
        // Replace match for same set:
        apply_set_policy_match(&mut shell, "mine-only", "my-prefixes", "reject").unwrap();
        // New match for different set is appended:
        apply_set_policy_match(&mut shell, "mine-only", "other", "accept").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.policies().count(), 1);
        let policy = body.policies().next().unwrap();
        assert_eq!(policy.rules().count(), 3);
        assert!(policy.rules().any(|r| matches!(r,
            PolicyRule::Match { set_name, action } if set_name == "my-prefixes" && action == "reject")));
        assert!(policy.rules().any(|r| matches!(r,
            PolicyRule::Match { set_name, action } if set_name == "other" && action == "accept")));
        assert!(policy.rules().any(|r| matches!(r,
            PolicyRule::Default(blk) if blk.filter_action() == Some(FilterAction::Reject))));
    }

    #[test]
    fn test_apply_set_policy_default_replaces_block() {
        let mut shell = setup_bgp();
        let body = bgp_body_mut(&mut shell).unwrap();
        let blk = StatementBlock {
            name: None,
            items: lines([PolicyStatementStmt::FilterAction(FilterAction::Accept)]),
        };
        policy_mut(body, "filter").unwrap().items = lines([PolicyRule::Default(blk)]);

        apply_set_policy_default(&mut shell, "filter", "reject").unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(
            body.policies().next().unwrap().to_string(),
            "policy filter {\n  default reject\n}"
        );
    }

    #[test]
    fn test_apply_set_prefix_list_appends_dedups() {
        let mut shell = setup_bgp();

        apply_set_prefix_list_entry(&mut shell, "p", plain_entry("10.0.0.0/24")).unwrap();
        apply_set_prefix_list_entry(&mut shell, "p", plain_entry("10.0.1.0/24")).unwrap();
        apply_set_prefix_list_entry(&mut shell, "p", plain_entry("10.0.0.0/24")).unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let prefixes: Vec<&str> = body
            .prefix_lists()
            .next()
            .unwrap()
            .prefixes()
            .map(|e| e.prefix.as_str())
            .collect();
        assert_eq!(prefixes, vec!["10.0.0.0/24", "10.0.1.0/24"]);
    }

    #[test]
    fn test_apply_set_bmp_server() {
        let mut shell = setup_bgp();

        apply_set_bmp_server(
            &mut shell,
            BmpServerKey::StatisticsTimeout,
            "127.0.0.1:1790",
            "60",
        )
        .unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.bmp_servers().next().unwrap().addr, "127.0.0.1:1790");
        assert_eq!(
            body.bmp_servers().next().unwrap().statistics_timeout(),
            Some(60)
        );
    }

    #[test]
    fn test_apply_set_rpki_cache_partial_update() {
        let mut shell = setup_bgp();

        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Preference, "127.0.0.1:323", "1").unwrap();
        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Transport, "127.0.0.1:323", "ssh").unwrap();
        apply_set_rpki_cache(
            &mut shell,
            RpkiCacheKey::SshUsername,
            "127.0.0.1:323",
            "rtr",
        )
        .unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let rpki = body.rpki_caches().next().unwrap();
        assert_eq!(rpki.preference(), Some(1));
        assert!(matches!(rpki.transport(), Some(TransportType::Ssh)));
        assert_eq!(rpki.ssh_username(), Some("rtr"));
        assert!(rpki.ssh_private_key_file().is_none());
    }

    #[test]
    fn test_apply_set_bgp_ls() {
        let mut shell = setup_bgp();

        apply_set_bgp_ls(&mut shell, BgpLsKey::InstanceId, "99").unwrap();
        apply_set_bgp_ls(&mut shell, BgpLsKey::MaxLsEntries, "100").unwrap();
        apply_set_bgp_ls(&mut shell, BgpLsKey::InstanceId, "7").unwrap();
        let bgp_ls = bgp_body_mut(&mut shell).unwrap().bgp_ls().unwrap().clone();
        assert_eq!(bgp_ls.instance_id(), Some(7));
        assert_eq!(bgp_ls.max_ls_entries(), Some(100));

        apply_unset_bgp_ls_setting(&mut shell, BgpLsKey::InstanceId).unwrap();
        let bgp_ls = bgp_body_mut(&mut shell).unwrap().bgp_ls().unwrap().clone();
        assert_eq!(bgp_ls.instance_id(), None);
        assert_eq!(bgp_ls.max_ls_entries(), Some(100));
    }

    #[test]
    fn test_apply_set_telemetry() {
        let mut shell = setup_bgp();

        apply_set_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_prometheus(&mut shell).unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let telemetry = body.telemetry().unwrap();
        assert!(telemetry.json());
        assert_eq!(
            telemetry.prometheus().map(PrometheusBlock::listen),
            Some(None)
        );

        // json blocks cloudwatch-emf and vice versa.
        let err = apply_set_telemetry_cloudwatch_emf(&mut shell, "Ggrt/Bgp").unwrap_err();
        assert!(err.contains("mutually exclusive"));

        apply_unset_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_cloudwatch_emf(&mut shell, "Ggrt/Bgp").unwrap();
        let err = apply_set_telemetry_json(&mut shell).unwrap_err();
        assert!(err.contains("mutually exclusive"));

        let body = bgp_body_mut(&mut shell).unwrap();
        let telemetry = body.telemetry().unwrap();
        assert!(!telemetry.json());
        assert_eq!(
            telemetry.cloudwatch_emf().unwrap().namespace(),
            Some("Ggrt/Bgp")
        );
    }

    fn prometheus_listen(shell: &mut Shell) -> Option<String> {
        let body = bgp_body_mut(shell).unwrap();
        let telemetry = body.telemetry().unwrap();
        telemetry.prometheus().unwrap().listen().map(str::to_string)
    }

    #[test]
    fn test_apply_set_telemetry_prometheus_listen() {
        let mut shell = setup_bgp();

        apply_set_telemetry_prometheus_listen(&mut shell, "0.0.0.0:9273").unwrap();
        assert_eq!(
            prometheus_listen(&mut shell).as_deref(),
            Some("0.0.0.0:9273")
        );

        // Bare `telemetry prometheus` keeps the configured listen.
        apply_set_telemetry_prometheus(&mut shell).unwrap();
        assert_eq!(
            prometheus_listen(&mut shell).as_deref(),
            Some("0.0.0.0:9273")
        );

        apply_unset_telemetry_prometheus_listen(&mut shell).unwrap();
        assert!(prometheus_listen(&mut shell).is_none());
    }

    #[test]
    fn test_apply_unset_telemetry() {
        let mut shell = setup_bgp();

        apply_set_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_prometheus(&mut shell).unwrap();

        apply_unset_telemetry_prometheus(&mut shell).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.telemetry().unwrap().prometheus().is_none());

        apply_unset_telemetry(&mut shell).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.telemetry().is_none());

        for err in [
            apply_unset_telemetry(&mut shell),
            apply_unset_telemetry_json(&mut shell),
            apply_unset_telemetry_cloudwatch_emf(&mut shell),
            apply_unset_telemetry_prometheus(&mut shell),
            apply_unset_telemetry_prometheus_listen(&mut shell),
        ] {
            assert!(err.is_err(), "expected unset error");
        }
    }

    #[test]
    fn test_apply_unset_top() {
        let mut shell = setup_bgp();
        apply_set_top(&mut shell, BgpKey::Asn, "65001").unwrap();

        apply_unset_top(&mut shell, BgpKey::Asn).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(!body.settings().any(|s| matches!(s, BgpSetting::Asn(_))));

        let err = apply_unset_top(&mut shell, BgpKey::Asn).unwrap_err();
        assert!(err.contains("not set"));
    }

    #[test]
    fn test_apply_unset_peer_removes_block() {
        let mut shell = setup_bgp();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65001").unwrap();

        apply_unset_peer(&mut shell, "10.0.0.1").unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.peers().next().is_none());

        let err = apply_unset_peer(&mut shell, "10.0.0.1").unwrap_err();
        assert!(err.contains("not found"));
    }

    #[test]
    fn test_apply_unset_peer_setting() {
        let mut shell = setup_bgp();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::Address, "10.0.0.1", "10.0.0.1").unwrap();

        apply_unset_peer_setting(&mut shell, PeerKey::Address, "10.0.0.1").unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        let peer = body.peers().next().unwrap();
        assert!(peer
            .settings()
            .any(|setting| setting == &PeerSetting::RemoteAs(Asn::new(65001).unwrap())));
        assert!(!peer
            .settings()
            .any(|s| matches!(s, PeerSetting::Address(_))));
    }

    #[test]
    fn test_apply_unset_policy() {
        let mut shell = setup_bgp();
        apply_set_policy_default(&mut shell, "p", "reject").unwrap();
        apply_unset_policy(&mut shell, "p").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.policies().next().is_none());
    }

    #[test]
    fn test_apply_unset_prefix_list_entry() {
        let mut shell = setup_bgp();
        apply_set_prefix_list_entry(&mut shell, "p", plain_entry("10.0.0.0/24")).unwrap();
        apply_set_prefix_list_entry(&mut shell, "p", plain_entry("10.0.1.0/24")).unwrap();

        apply_unset_prefix_list_entry(&mut shell, "p", &plain_entry("10.0.0.0/24")).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        let prefixes: Vec<&str> = body
            .prefix_lists()
            .next()
            .unwrap()
            .prefixes()
            .map(|e| e.prefix.as_str())
            .collect();
        assert_eq!(prefixes, vec!["10.0.1.0/24"]);

        let args = ["10.0.1.0/24", "26"].map(String::from);
        let ranged = prefix_list_entry(EntryRange::Ge, &args).unwrap();
        assert_eq!(
            apply_unset_prefix_list_entry(&mut shell, "p", &ranged),
            Err("prefix 10.0.1.0/24 ge 26 not in prefix-list p, it has: 10.0.1.0/24".to_string())
        );
    }

    #[test]
    fn test_apply_unset_rpki_cache_setting() {
        let mut shell = setup_bgp();
        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Preference, "127.0.0.1:323", "1").unwrap();
        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Transport, "127.0.0.1:323", "tcp").unwrap();

        apply_unset_rpki_cache_setting(&mut shell, RpkiCacheKey::Transport, "127.0.0.1:323")
            .unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.rpki_caches().next().unwrap().preference(), Some(1));
        assert!(body.rpki_caches().next().unwrap().transport().is_none());
    }

    #[test]
    fn test_apply_graceful_restart() {
        let mut shell = setup_bgp();
        let key = ServerGracefulRestartKey::SelectionDeferralTime;
        let deferral_time = |shell: &mut Shell| {
            let block = bgp_body_mut(shell).unwrap().graceful_restart().cloned();
            block.map(|block| block.selection_deferral_time())
        };
        assert!(apply_set_graceful_restart(&mut shell, key, "70000").is_err());
        assert_eq!(deferral_time(&mut shell), None);
        for (value, expected) in [("300", 300), ("60", 60)] {
            apply_set_graceful_restart(&mut shell, key, value).unwrap();
            assert_eq!(deferral_time(&mut shell), Some(Some(expected)));
        }
        apply_unset_graceful_restart_setting(&mut shell, key).unwrap();
        assert_eq!(deferral_time(&mut shell), Some(None));
        assert!(apply_unset_graceful_restart_setting(&mut shell, key).is_err());
        apply_unset_graceful_restart(&mut shell).unwrap();
        assert_eq!(deferral_time(&mut shell), None);
        assert!(apply_unset_graceful_restart(&mut shell).is_err());
    }

    #[test]
    fn test_apply_prefer_current_path() {
        let mut shell = setup_bgp();
        let settings = |shell: &mut Shell| {
            let block = bgp_body_mut(shell).unwrap().prefer_current_path().cloned();
            block.map(|block| (block.ebgp(), block.ibgp()))
        };
        let (ebgp, ibgp) = (PreferCurrentPathKey::Ebgp, PreferCurrentPathKey::Ibgp);

        assert!(apply_set_prefer_current_path(&mut shell, ebgp, "maybe").is_err());
        assert_eq!(settings(&mut shell), None);
        apply_set_prefer_current_path(&mut shell, ebgp, "false").unwrap();
        assert_eq!(settings(&mut shell), Some((Some(false), None)));
        apply_set_prefer_current_path(&mut shell, ibgp, "true").unwrap();
        assert_eq!(settings(&mut shell), Some((Some(false), Some(true))));

        apply_unset_prefer_current_path_setting(&mut shell, ebgp).unwrap();
        assert_eq!(settings(&mut shell), Some((None, Some(true))));
        assert!(apply_unset_prefer_current_path_setting(&mut shell, ebgp).is_err());
        apply_unset_prefer_current_path(&mut shell).unwrap();
        assert_eq!(settings(&mut shell), None);
        assert!(apply_unset_prefer_current_path(&mut shell).is_err());
    }

    #[test]
    fn test_apply_unset_bgp_ls() {
        let mut shell = setup_bgp();
        apply_set_bgp_ls(&mut shell, BgpLsKey::InstanceId, "5").unwrap();

        apply_unset_bgp_ls(&mut shell).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.bgp_ls().is_none());
    }

    #[test]
    fn test_apply_unset_not_found_errors() {
        let mut shell = setup_bgp();

        for err in [
            apply_unset_top(&mut shell, BgpKey::Asn),
            apply_unset_peer(&mut shell, "10.0.0.1"),
            apply_unset_policy(&mut shell, "p"),
            apply_unset_prefix_list(&mut shell, "p"),
            apply_unset_bmp_server(&mut shell, "127.0.0.1:1790"),
            apply_unset_rpki_cache(&mut shell, "127.0.0.1:323"),
            apply_unset_bgp_ls(&mut shell),
        ] {
            assert!(err.is_err(), "expected unset error");
        }
    }
}
