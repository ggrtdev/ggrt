// Copyright 2027 ggrt Authors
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

//! Runs a task on its own thread.

use std::future::Future;
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio::task::{spawn_blocking, JoinHandle};

/// A task on a thread of its own, so that it doesn't stall the tasks on the
/// runtime workers while it is busy. Its sockets, timers and spawned tasks stay
/// on the current runtime.
pub(crate) struct TaskThread {
    stop: Arc<Notify>,
    thread: JoinHandle<()>,
}

impl TaskThread {
    pub(crate) fn spawn(task: impl Future<Output = ()> + Send + 'static) -> Self {
        let runtime = Handle::current();
        let stop = Arc::new(Notify::new());
        let stopped = stop.clone();
        let thread = spawn_blocking(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = stopped.notified() => {}
                    _ = task => {}
                }
            });
        });
        Self { stop, thread }
    }

    /// Waits for the task to end.
    pub(crate) async fn wait(mut self) {
        let _ = (&mut self.thread).await;
    }
}

/// A runtime waits for this thread when it shuts down, and the task may never end
/// on its own: stop it here.
impl Drop for TaskThread {
    fn drop(&mut self) {
        self.stop.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use std::time::Duration;
    use tokio::runtime::Builder as RuntimeBuilder;
    use tokio::time::sleep;

    #[test]
    fn test_stops() {
        // (name, worker threads, whether the future finishes by itself)
        let tests = [
            ("finishes, current thread", 0, true),
            ("finishes, multi thread", 2, true),
            ("runtime dropped, current thread", 0, false),
            ("runtime dropped, multi thread", 2, false),
        ];
        for (name, workers, finishes) in tests {
            let runtime = match workers {
                0 => RuntimeBuilder::new_current_thread().enable_all().build(),
                _ => RuntimeBuilder::new_multi_thread()
                    .worker_threads(workers)
                    .enable_all()
                    .build(),
            }
            .unwrap();
            let alive = Arc::new(());
            let held = alive.clone();
            let future = async move {
                let _held = held;
                sleep(Duration::from_millis(10)).await;
                if !finishes {
                    pending::<()>().await;
                }
            };
            runtime.block_on(async {
                let task = tokio::spawn(TaskThread::spawn(future).wait());
                if finishes {
                    task.await.unwrap();
                }
            });
            drop(runtime);
            assert_eq!(Arc::strong_count(&alive), 1, "{name}: still running");
        }
    }
}
