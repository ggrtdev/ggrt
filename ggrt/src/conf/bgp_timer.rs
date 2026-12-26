// Copyright 2026 ggrt Authors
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

//! Timer values with a limited range.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Hold Time in seconds: 0 or at least 3 (RFC 4271 Section 4.2). 0 turns the
/// Hold and Keepalive timers off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct HoldTime(u16);

impl HoldTime {
    /// None if `secs` is 1 or 2.
    pub fn new(secs: u16) -> Option<Self> {
        (!matches!(secs, 1 | 2)).then_some(HoldTime(secs))
    }

    pub fn get(self) -> u16 {
        self.0
    }

    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl Default for HoldTime {
    fn default() -> Self {
        HoldTime(180)
    }
}

impl fmt::Display for HoldTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl TryFrom<u16> for HoldTime {
    type Error = String;

    fn try_from(secs: u16) -> Result<Self, String> {
        HoldTime::new(secs).ok_or_else(|| "must be 0 or at least 3".to_string())
    }
}

impl From<HoldTime> for u16 {
    fn from(hold_time: HoldTime) -> u16 {
        hold_time.0
    }
}

impl FromStr for HoldTime {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let secs: u16 = text.parse().map_err(|err| format!("{err}"))?;
        secs.try_into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hold_time_range() {
        // (text, parsed seconds or None if rejected)
        let cases = [
            ("0", Some(0)),
            ("1", None),
            ("2", None),
            ("3", Some(3)),
            ("65535", Some(65535)),
            ("65536", None),
            ("abc", None),
        ];
        for (text, want) in cases {
            let parsed = text.parse::<HoldTime>().ok();
            assert_eq!(parsed.map(HoldTime::get), want, "{text}");
            assert_eq!(parsed.map(|val| val.to_string()), want.map(|_| text.into()));
        }
    }
}
