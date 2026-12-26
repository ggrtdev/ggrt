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

/// Restart Time in seconds, 12 bits (RFC 4724 Section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct RestartTime(u16);

impl RestartTime {
    pub const MAX: u16 = 0x0FFF;

    /// None if `secs` is over `MAX`.
    pub fn new(secs: u16) -> Option<Self> {
        (secs <= Self::MAX).then_some(RestartTime(secs))
    }

    pub fn get(self) -> u16 {
        self.0
    }

    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl Default for RestartTime {
    fn default() -> Self {
        RestartTime(120)
    }
}

/// Long-lived Stale Time in seconds, 24 bits (RFC 9494 Section 3).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct StaleTime(u32);

impl StaleTime {
    pub const MAX: u32 = 0xFF_FFFF;

    /// None if `secs` is over `MAX`.
    pub fn new(secs: u32) -> Option<Self> {
        (secs <= Self::MAX).then_some(StaleTime(secs))
    }

    pub fn get(self) -> u32 {
        self.0
    }

    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// Converts a type to and from its integer and text. `$range` completes the
/// error message.
macro_rules! impl_secs {
    ($name:ident, $int:ty, $range:expr) => {
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl TryFrom<$int> for $name {
            type Error = String;

            fn try_from(secs: $int) -> Result<Self, String> {
                $name::new(secs).ok_or_else(|| format!("must be {}", $range))
            }
        }

        impl From<$name> for $int {
            fn from(secs: $name) -> $int {
                secs.0
            }
        }

        impl FromStr for $name {
            type Err = String;

            fn from_str(text: &str) -> Result<Self, String> {
                let secs: $int = text.parse().map_err(|err| format!("{err}"))?;
                secs.try_into()
            }
        }
    };
}

impl_secs!(HoldTime, u16, "0 or at least 3");
impl_secs!(RestartTime, u16, format!("at most {}", RestartTime::MAX));
impl_secs!(StaleTime, u32, format!("at most {}", StaleTime::MAX));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ranges() {
        let hold = |text: &str| text.parse::<HoldTime>().map(|secs| secs.to_string());
        let restart = |text: &str| text.parse::<RestartTime>().map(|secs| secs.to_string());
        let stale = |text: &str| text.parse::<StaleTime>().map(|secs| secs.to_string());
        // (name, text, parsed, whether it is accepted)
        let cases = [
            ("hold", "0", hold("0"), true),
            ("hold", "1", hold("1"), false),
            ("hold", "2", hold("2"), false),
            ("hold", "3", hold("3"), true),
            ("hold", "65535", hold("65535"), true),
            ("hold", "65536", hold("65536"), false),
            ("hold", "abc", hold("abc"), false),
            ("restart", "0", restart("0"), true),
            ("restart", "4095", restart("4095"), true),
            ("restart", "4096", restart("4096"), false),
            ("stale", "0", stale("0"), true),
            ("stale", "16777215", stale("16777215"), true),
            ("stale", "16777216", stale("16777216"), false),
        ];
        for (name, text, parsed, ok) in cases {
            assert_eq!(parsed.ok().as_deref(), ok.then_some(text), "{name} {text}");
        }
    }
}
