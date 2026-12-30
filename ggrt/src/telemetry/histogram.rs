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

//! Histogram of durations.

use std::time::Duration;

/// Upper bounds of the buckets, in milliseconds. Longer durations count only
/// in the total.
pub const BUCKET_BOUNDS_MS: [f64; 14] = [
    0.1, 0.5, 1.0, 5.0, 10.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0,
];

/// Durations seen since start, counted per bucket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Histogram {
    /// Per bound, how many durations are at most that long and longer than
    /// the bound before.
    buckets: [u64; BUCKET_BOUNDS_MS.len()],
    count: u64,
    sum: Duration,
}

impl Histogram {
    pub fn observe(&mut self, duration: Duration) {
        let millis = duration.as_secs_f64() * 1000.0;
        let bucket = BUCKET_BOUNDS_MS.iter().position(|bound| millis <= *bound);
        if let Some(bucket) = bucket.and_then(|idx| self.buckets.get_mut(idx)) {
            *bucket += 1;
        }
        self.count += 1;
        self.sum = self.sum.saturating_add(duration);
    }

    /// Each bound in milliseconds, with how many durations are at most that
    /// long.
    pub fn cumulative_buckets(&self) -> impl Iterator<Item = (f64, u64)> + '_ {
        let counts = self.buckets.iter().scan(0, |total, count| {
            *total += count;
            Some(*total)
        });
        BUCKET_BOUNDS_MS.into_iter().zip(counts)
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn sum_ms(&self) -> f64 {
        self.sum.as_secs_f64() * 1000.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_histogram() {
        // (duration in microseconds, the first bucket it counts in)
        let cases = [
            (0, Some(0.1)),
            (100, Some(0.1)),
            (101, Some(0.5)),
            (7_000, Some(10.0)),
            (30_000_000, Some(30000.0)),
            (30_000_001, None),
        ];
        let mut all = Histogram::default();
        for (micros, expected) in cases {
            let mut histogram = Histogram::default();
            histogram.observe(Duration::from_micros(micros));
            all.observe(Duration::from_micros(micros));
            let first = histogram
                .cumulative_buckets()
                .find(|(_, count)| *count == 1)
                .map(|(bound, _)| bound);
            assert_eq!(first, expected, "{} us", micros);
        }
        assert_eq!(all.count(), 6);
        assert_eq!(all.sum_ms(), 60_007.202);
        let counts: Vec<u64> = all.cumulative_buckets().map(|(_, count)| count).collect();
        assert_eq!(counts, [2, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5]);
    }
}
