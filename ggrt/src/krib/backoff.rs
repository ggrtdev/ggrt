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

//! Backoff for what the kernel refused.

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::time::Duration;

use tokio::time::Instant;

/// How long to wait after the first failure. Doubles each time.
const RETRY_MIN_DELAY_SECS: u64 = 1;
pub(super) const RETRY_MAX_DELAY_SECS: u64 = 32;

/// When to try again, and how long that wait is.
#[derive(Clone, Copy)]
struct Retry {
    at: Instant,
    delay: Duration,
}

/// Items that failed, each with its own delay.
pub struct Backoff<K> {
    retries: HashMap<K, Retry>,
    /// Those that wait, by when their wait is over.
    waiting: BTreeSet<(Instant, K)>,
}

impl<K> Default for Backoff<K> {
    fn default() -> Self {
        Backoff {
            retries: HashMap::new(),
            waiting: BTreeSet::new(),
        }
    }
}

impl<K: Clone + Eq + Hash + Ord> Backoff<K> {
    /// The item failed: it waits, longer than the last time. If it waits already,
    /// nothing changes.
    pub fn failed(&mut self, item: K) {
        let now = Instant::now();
        let last = self.retries.get(&item).copied();
        if last.is_some_and(|retry| retry.at > now) {
            return;
        }
        let mut delay = Duration::from_secs(RETRY_MIN_DELAY_SECS);
        if let Some(last) = last {
            self.waiting.remove(&(last.at, item.clone()));
            delay = (last.delay * 2).min(Duration::from_secs(RETRY_MAX_DELAY_SECS));
        }
        let at = now + delay;
        self.retries.insert(item.clone(), Retry { at, delay });
        self.waiting.insert((at, item));
    }

    /// Forgets that the item failed.
    pub fn clear(&mut self, item: &K) {
        if let Some(retry) = self.retries.remove(item) {
            self.waiting.remove(&(retry.at, item.clone()));
        }
        if self.retries.is_empty() {
            // Emptied, it keeps its space.
            self.retries = HashMap::new();
        }
    }

    pub fn contains(&self, item: &K) -> bool {
        self.retries.contains_key(item)
    }

    /// Takes the items whose wait is over. If one fails again, it waits longer.
    pub fn take_due(&mut self) -> Vec<K> {
        let now = Instant::now();
        let mut due = Vec::new();
        while self.waiting.first().is_some_and(|(at, _)| *at <= now) {
            due.extend(self.waiting.pop_first().map(|(_, item)| item));
        }
        due
    }

    /// When the next wait is over. None if nothing waits.
    pub fn next_due(&self) -> Option<Instant> {
        self.waiting.first().map(|(at, _)| *at)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::advance;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn test_backoff() {
        let mut backoff = Backoff::default();
        backoff.failed("old");
        // (seconds to wait, what is due then and fails again)
        let steps = [
            (1, vec!["old"]),
            (1, vec![]),
            (1, vec!["old"]),
            (4, vec!["old"]),
            (8, vec!["old"]),
            (16, vec!["old"]),
            (31, vec![]),
            (1, vec!["old"]),
            (32, vec!["old"]),
        ];
        for (idx, (secs, expected)) in steps.into_iter().enumerate() {
            advance(Duration::from_secs(secs)).await;
            let due = backoff.take_due();
            assert_eq!(due, expected, "step {}", idx);
            for item in due {
                backoff.failed(item);
                // Waits already.
                backoff.failed(item);
            }
        }

        // Each item has its own delay.
        backoff.failed("new");
        advance(Duration::from_secs(1)).await;
        assert_eq!(backoff.take_due(), ["new"]);
        advance(Duration::from_secs(31)).await;
        assert_eq!(backoff.take_due(), ["old"]);

        backoff.failed("old");
        backoff.clear(&"old");
        assert!(backoff.next_due().is_none());
        backoff.failed("old");
        let min_delay = Duration::from_secs(RETRY_MIN_DELAY_SECS);
        assert_eq!(backoff.next_due(), Some(Instant::now() + min_delay));
    }
}
