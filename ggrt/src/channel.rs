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

//! Channels that keep both ends together.

use tokio::sync::mpsc;

/// Both ends of a bounded channel.
pub(crate) struct BoundedChannel<T> {
    pub(crate) tx: mpsc::Sender<T>,
    pub(crate) rx: mpsc::Receiver<T>,
}

impl<T> BoundedChannel<T> {
    pub(crate) fn new(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity);
        Self { tx, rx }
    }
}

/// Both ends of an unbounded channel.
pub(crate) struct UnboundedChannel<T> {
    pub(crate) tx: mpsc::UnboundedSender<T>,
    pub(crate) rx: mpsc::UnboundedReceiver<T>,
}

impl<T> UnboundedChannel<T> {
    pub(crate) fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx }
    }
}
