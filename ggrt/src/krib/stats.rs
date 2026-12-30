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

//! What krib counts and times for metrics.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::kernel::KernelError;
use crate::telemetry::Histogram;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouteFamily {
    Ipv4,
    Ipv6,
}

impl RouteFamily {
    /// The family as a metric dimension value.
    pub fn name(self) -> &'static str {
        match self {
            RouteFamily::Ipv4 => "Ipv4",
            RouteFamily::Ipv6 => "Ipv6",
        }
    }
}

/// A kind of write to the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WriteOp {
    /// Also replaces a route.
    AddRoute,
    DeleteRoute,
    /// Creates or replaces a group, and its missing next hops.
    WriteNextHopGroup,
    DeleteNextHopGroup,
}

impl WriteOp {
    /// The op as a metric dimension value.
    pub fn name(self) -> &'static str {
        match self {
            WriteOp::AddRoute => "AddRoute",
            WriteOp::DeleteRoute => "DeleteRoute",
            WriteOp::WriteNextHopGroup => "WriteNextHopGroup",
            WriteOp::DeleteNextHopGroup => "DeleteNextHopGroup",
        }
    }
}

/// What a full read of the kernel reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadType {
    Interfaces,
    Routes,
    NextHopGroups,
}

impl ReadType {
    /// The type as a metric dimension value.
    pub fn name(self) -> &'static str {
        match self {
            ReadType::Interfaces => "Interfaces",
            ReadType::Routes => "Routes",
            ReadType::NextHopGroups => "NextHopGroups",
        }
    }
}

/// Counts and durations since start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KribCounters {
    /// Failed writes, per op and error reason.
    pub write_failures: BTreeMap<(WriteOp, &'static str), u64>,
    /// Routes written to the kernel or deleted from it.
    pub route_writes: BTreeMap<WriteOp, u64>,
    /// From the first change until nothing was left to write.
    pub convergence: Histogram,
    /// How long ops waited until krib handled them.
    pub op_wait: Histogram,
    /// Per batch.
    pub kernel_writes: BTreeMap<WriteOp, Histogram>,
    pub kernel_reads: BTreeMap<ReadType, Histogram>,
}

impl KribCounters {
    pub(super) fn add_failure(&mut self, op: WriteOp, err: &KernelError) {
        *self.write_failures.entry((op, err.reason())).or_default() += 1;
    }

    pub(super) fn add_route_writes(&mut self, op: WriteOp, results: &[Result<(), KernelError>]) {
        let written = results.iter().filter(|result| result.is_ok()).count();
        *self.route_writes.entry(op).or_default() += written as u64;
    }

    pub(super) fn add_write_time(&mut self, op: WriteOp, duration: Duration) {
        self.kernel_writes.entry(op).or_default().observe(duration);
    }

    /// Adds the time since `started`, if the read worked.
    pub(super) fn add_read<T>(
        &mut self,
        read_type: ReadType,
        started: Instant,
        result: &Result<T, KernelError>,
    ) {
        if result.is_ok() {
            let reads = self.kernel_reads.entry(read_type).or_default();
            reads.observe(started.elapsed());
        }
    }
}

/// krib's metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KribStats {
    /// Our routes per family and state, zeros included.
    pub routes: BTreeMap<(RouteFamily, &'static str), usize>,
    /// Next hops in use per state, zeros included.
    pub nhs: BTreeMap<&'static str, usize>,
    pub counters: KribCounters,
}
