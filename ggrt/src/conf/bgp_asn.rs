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

//! AS numbers.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

/// Stands for a 4-byte ASN in a 2-byte field (RFC 6793 Section 9).
pub const AS_TRANS: u16 = 23456;

/// An AS number. AS 0 is reserved (RFC 7607 Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Asn(NonZeroU32);

impl Asn {
    /// AS 65000, for a config that sets none.
    pub(super) const DEFAULT: Asn = Asn(NonZeroU32::MIN.saturating_add(64999));

    /// None if `asn` is 0.
    pub fn new(asn: u32) -> Option<Self> {
        NonZeroU32::new(asn).map(Asn)
    }

    pub fn get(self) -> u32 {
        self.0.get()
    }

    /// None if it needs 4 bytes.
    pub fn as_u16(self) -> Option<u16> {
        self.get().try_into().ok()
    }

    pub fn is_as_trans(self) -> bool {
        self.get() == u32::from(AS_TRANS)
    }

    /// The 2-byte form: itself, or AS_TRANS if it needs 4 bytes.
    pub fn to_2byte(self) -> u16 {
        self.as_u16().unwrap_or(AS_TRANS)
    }

    /// Like `to_2byte`, but still an ASN.
    pub fn with_as_trans(self) -> Asn {
        Asn::new(self.to_2byte().into()).unwrap_or(self)
    }
}

impl fmt::Display for Asn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl TryFrom<u32> for Asn {
    type Error = String;

    fn try_from(asn: u32) -> Result<Self, String> {
        Asn::new(asn).ok_or_else(|| "AS 0 is reserved".to_string())
    }
}

impl From<Asn> for u32 {
    fn from(asn: Asn) -> u32 {
        asn.get()
    }
}

impl FromStr for Asn {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let asn: u32 = text.parse().map_err(|err| format!("{err}"))?;
        asn.try_into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_asn() {
        // (text, whether it is accepted, 2-byte form)
        let cases = [
            ("0", false, None),
            ("1", true, Some(1)),
            ("65535", true, Some(65535)),
            ("65536", true, None),
            ("4294967295", true, None),
            ("4294967296", false, None),
            ("abc", false, None),
        ];
        for (text, ok, two_byte) in cases {
            let asn = text.parse::<Asn>().ok();
            assert_eq!(
                asn.map(|asn| asn.to_string()).as_deref(),
                ok.then_some(text)
            );
            assert_eq!(asn.and_then(Asn::as_u16), two_byte, "{text}");
            if let Some(asn) = asn {
                assert_eq!(asn.to_2byte(), two_byte.unwrap_or(AS_TRANS), "{text}");
            }
        }
    }
}
