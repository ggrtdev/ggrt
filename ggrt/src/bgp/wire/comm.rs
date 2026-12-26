// Copyright 2025 bgpgg Authors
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

use std::fmt;
use std::str::FromStr;

/// A community (RFC 1997): the ASN in the high 16 bits, a local value in the
/// low 16.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Community(pub u32);

impl Community {
    pub const fn new(asn: u16, value: u16) -> Self {
        Community((asn as u32) << 16 | value as u32)
    }

    pub const fn asn(self) -> u16 {
        (self.0 >> 16) as u16
    }

    pub const fn value(self) -> u16 {
        self.0 as u16
    }
}

/// Writes `AA:NN`.
impl fmt::Display for Community {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.asn(), self.value())
    }
}

/// Parses `AA:NN` or a decimal number.
impl FromStr for Community {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if let Ok(number) = text.parse::<u32>() {
            return Ok(Community(number));
        }
        let Some((high, low)) = text.split_once(':') else {
            return Err(format!(
                "invalid community format '{}' (expected '65000:100' or decimal)",
                text
            ));
        };
        let high: u16 = high
            .parse()
            .map_err(|_| format!("invalid high part '{}' in community", high))?;
        let low: u16 = low
            .parse()
            .map_err(|_| format!("invalid low part '{}' in community", low))?;
        Ok(Community::new(high, low))
    }
}

pub const NO_EXPORT: Community = Community(0xFFFFFF01);
pub const NO_ADVERTISE: Community = Community(0xFFFFFF02);
pub const NO_EXPORT_SUBCONFED: Community = Community(0xFFFFFF03);
/// RFC 8326: well-known community for graceful BGP session shutdown
pub const GRACEFUL_SHUTDOWN: Community = Community(0xFFFF0000);
/// RFC 9494: route was retained during Long-Lived Graceful Restart
pub const LLGR_STALE: Community = Community(0xFFFF0006);
/// RFC 9494: do not retain this route during Long-Lived Graceful Restart
pub const NO_LLGR: Community = Community(0xFFFF0007);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_comm_parts() {
        // (community, number, ASN, value)
        let cases = [
            (Community::new(1, 100), 0x00010064, 1, 100),
            (Community::new(65001, 200), 0xFDE900C8, 65001, 200),
            (Community::new(0, 1), 0x00000001, 0, 1),
            (Community::new(65535, 65535), 0xFFFFFFFF, 65535, 65535),
            (NO_EXPORT, 0xFFFFFF01, 0xFFFF, 0xFF01),
        ];
        for (comm, number, asn, value) in cases {
            assert_eq!((comm.0, comm.asn(), comm.value()), (number, asn, value));
        }
    }

    #[test]
    fn test_parse_comm() {
        let cases = [
            ("65536", Some(Community(65536))),
            ("65000:100", Some(Community::new(65000, 100))),
            ("invalid", None),
            ("65000:", None),
            (":100", None),
            ("65536:1", None),
            ("1:2:3", None),
        ];
        for (text, want) in cases {
            assert_eq!(text.parse().ok(), want, "{text}");
        }
        assert_eq!(Community::new(65000, 100).to_string(), "65000:100");
    }
}
