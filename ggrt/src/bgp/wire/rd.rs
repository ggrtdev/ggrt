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

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Length of a Route Distinguisher in bytes.
pub const RD_LEN: usize = 8;

/// Route Distinguisher (RFC 4364 Section 4.2), as on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct RouteDistinguisher(pub [u8; RD_LEN]);

impl fmt::Display for RouteDistinguisher {
    /// Types 0-2 as `admin:assigned`, others as hex. A type 2 with a 2-octet
    /// AS is hex too, as type 0 has the same text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [type_high, type_low, value @ ..] = self.0;
        match u16::from_be_bytes([type_high, type_low]) {
            0 => write!(
                f,
                "{}:{}",
                u16::from_be_bytes([value[0], value[1]]),
                u32::from_be_bytes([value[2], value[3], value[4], value[5]])
            ),
            1 => write!(
                f,
                "{}:{}",
                Ipv4Addr::new(value[0], value[1], value[2], value[3]),
                u16::from_be_bytes([value[4], value[5]])
            ),
            2 if value[..2] != [0, 0] => write!(
                f,
                "{}:{}",
                u32::from_be_bytes([value[0], value[1], value[2], value[3]]),
                u16::from_be_bytes([value[4], value[5]])
            ),
            _ => {
                write!(f, "0x")?;
                self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }
    }
}

impl FromStr for RouteDistinguisher {
    type Err = String;

    /// The text that `Display` writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_rd(text).ok_or_else(|| {
            format!(
                "invalid route distinguisher '{text}' (must be '<asn>:<number>', \
                 '<ipv4>:<number>', or '0x' and 16 hex digits)"
            )
        })
    }
}

fn parse_rd(text: &str) -> Option<RouteDistinguisher> {
    if let Some(hex) = text.strip_prefix("0x") {
        if hex.len() != 2 * RD_LEN || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let value = u64::from_str_radix(hex, 16).ok()?;
        return Some(RouteDistinguisher(value.to_be_bytes()));
    }
    let (admin, assigned) = text.split_once(':')?;
    let (rd_type, value) = if let Ok(addr) = admin.parse::<Ipv4Addr>() {
        let assigned: u16 = assigned.parse().ok()?;
        (1u16, [&addr.octets()[..], &assigned.to_be_bytes()].concat())
    } else if let Ok(asn) = admin.parse::<u16>() {
        let assigned: u32 = assigned.parse().ok()?;
        (
            0,
            [&asn.to_be_bytes()[..], &assigned.to_be_bytes()].concat(),
        )
    } else {
        let asn: u32 = admin.parse().ok()?;
        let assigned: u16 = assigned.parse().ok()?;
        (
            2,
            [&asn.to_be_bytes()[..], &assigned.to_be_bytes()].concat(),
        )
    };
    let bytes = [&rd_type.to_be_bytes()[..], &value].concat();
    bytes.try_into().ok().map(RouteDistinguisher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rd_text() {
        let cases = [
            ([0, 0, 0xfd, 0xe8, 0, 0, 0, 100], "65000:100"),
            ([0, 1, 192, 0, 2, 1, 0, 7], "192.0.2.1:7"),
            ([0, 2, 0, 1, 0, 0, 0, 5], "65536:5"),
            ([0, 2, 0, 0, 0xfd, 0xe8, 0, 100], "0x00020000fde80064"),
            ([0, 3, 1, 2, 3, 4, 5, 6], "0x0003010203040506"),
        ];
        for (raw, text) in cases {
            let rd = RouteDistinguisher(raw);
            assert_eq!(rd.to_string(), text, "{raw:?}");
            assert_eq!(text.parse(), Ok(rd), "{text}");
        }
        let invalid = [
            "",
            "65000",
            "65000:",
            ":100",
            "65000:4294967296",
            "65536:65536",
            "192.0.2.1:65536",
            "4294967296:1",
            "0x0003",
            "0x+003010203040506",
        ];
        for text in invalid {
            assert!(text.parse::<RouteDistinguisher>().is_err(), "{text}");
        }
    }
}
