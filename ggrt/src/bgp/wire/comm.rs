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

/// Helper functions for BGP community values.
/// RFC 1997: community = (ASN << 16) | value
/// Create a community value from ASN and local value (ASN:value format).
pub const fn from_asn_value(asn: u16, value: u16) -> u32 {
    ((asn as u32) << 16) | (value as u32)
}

/// Extract ASN from a community value (high 16 bits).
pub const fn asn(comm: u32) -> u16 {
    (comm >> 16) as u16
}

/// Extract local value from a community value (low 16 bits).
pub const fn value(comm: u32) -> u16 {
    comm as u16
}

/// Parse an `AA:NN` or decimal community.
pub fn parse_comm(value: &str) -> Result<u32, String> {
    if let Ok(number) = value.parse::<u32>() {
        return Ok(number);
    }
    let Some((high, low)) = value.split_once(':') else {
        return Err(format!(
            "invalid community format '{}' (expected '65000:100' or decimal)",
            value
        ));
    };
    let high: u16 = high
        .parse()
        .map_err(|_| format!("invalid high part '{}' in community", high))?;
    let low: u16 = low
        .parse()
        .map_err(|_| format!("invalid low part '{}' in community", low))?;
    Ok(u32::from(high) << 16 | u32::from(low))
}

/// The `AA:NN` form of a community.
pub fn format_comm(comm: u32) -> String {
    format!("{}:{}", asn(comm), value(comm))
}

pub const NO_EXPORT: u32 = 0xFFFFFF01;
pub const NO_ADVERTISE: u32 = 0xFFFFFF02;
pub const NO_EXPORT_SUBCONFED: u32 = 0xFFFFFF03;
/// RFC 8326: well-known community for graceful BGP session shutdown
pub const GRACEFUL_SHUTDOWN: u32 = 0xFFFF0000;
/// RFC 9494: route was retained during Long-Lived Graceful Restart
pub const LLGR_STALE: u32 = 0xFFFF0006;
/// RFC 9494: do not retain this route during Long-Lived Graceful Restart
pub const NO_LLGR: u32 = 0xFFFF0007;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_comm_from_asn_value() {
        assert_eq!(from_asn_value(1, 100), 0x00010064);
        assert_eq!(from_asn_value(65001, 200), 0xFDE900C8);
        assert_eq!(from_asn_value(0, 1), 0x00000001);
        assert_eq!(from_asn_value(65535, 65535), 0xFFFFFFFF);
    }

    #[test]
    fn test_comm_asn() {
        assert_eq!(asn(0x00010064), 1);
        assert_eq!(asn(0xFDE900C8), 65001);
        assert_eq!(asn(NO_EXPORT), 0xFFFF);
        assert_eq!(asn(NO_ADVERTISE), 0xFFFF);
    }

    #[test]
    fn test_comm_value() {
        assert_eq!(value(0x00010064), 100);
        assert_eq!(value(0xFDE900C8), 200);
        assert_eq!(value(NO_EXPORT), 0xFF01);
        assert_eq!(value(NO_ADVERTISE), 0xFF02);
    }

    #[test]
    fn test_comm_roundtrip() {
        let test_cases = [(1, 100), (65001, 200), (0, 1), (65535, 65535)];
        for (test_asn, test_value) in test_cases {
            let comm = from_asn_value(test_asn, test_value);
            assert_eq!(asn(comm), test_asn);
            assert_eq!(value(comm), test_value);
        }
    }

    #[test]
    fn test_parse_comm() {
        let cases = [
            ("65536", Some(65536)),
            ("65000:100", Some((65000 << 16) | 100)),
            ("invalid", None),
            ("65000:", None),
            (":100", None),
            ("65536:1", None),
            ("1:2:3", None),
        ];
        for (text, expected) in cases {
            assert_eq!(parse_comm(text).ok(), expected, "{}", text);
        }
        assert_eq!(format_comm((65000 << 16) | 100), "65000:100");
    }
}
