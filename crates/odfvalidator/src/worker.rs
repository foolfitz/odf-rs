//! A validator: one worker thread that runs every validation of the handle.
//!
//! [`Validator::new`] starts the worker, with a stack of
//! [`WORKER_STACK_BYTES`]. Every [`Validator::validate`] call hands its job
//! to the worker and waits for the report, so validation never runs on the
//! calling thread. The worker keeps the embedded catalog and the schemas it
//! compiled, keyed by (version, role), for as long as the validator lives:
//! those hold `Rc`s, and never leave the worker.
//!
//! The handle is `Send` and `Sync`. Calls on one validator from several
//! threads at the same time run one after another on its worker, in the
//! order they arrive.

use crate::conformance::{SchemaCache, report_for_job};
use crate::quiet::{catch_in_quiet_scope, install_quiet_hook};
use crate::{Canceller, ConformanceOptions, ConformanceReport};
use odf_package::limits::ExecutionControl;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::mpsc::SyncSender;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

/// The stack size of each validator's worker thread: 8 MiB, the size the
/// evidence for the XML depth and attribute limits was produced with.
pub const WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;

/// The worker thread's name.
const WORKER_NAME: &str = "odfvalidator";

/// The cause of the undetermined report (`ODF_VALIDATOR_FAILURE`) a call
/// gets when the validator's worker thread is gone.
pub const CAUSE_WORKER_UNAVAILABLE: &str = "WORKER_UNAVAILABLE";

/// The cause [`crate::conformance_report`] gives a path it cannot open.
const CAUSE_SOURCE_OPEN_FAILED: &str = "SOURCE_OPEN_FAILED";

/// The cause of the undetermined report (`ODF_VALIDATOR_FAILURE`) for a
/// panic the worker caught; the same cause the report gives a panic in the
/// schema engine.
const CAUSE_VALIDATOR_PANIC: &str = "VALIDATOR_PANIC";

/// Test-only. With the `panic-injection` feature (and in this crate's own
/// tests), a validation of a path ending in this suffix panics on the
/// worker. Never enable the feature in a build that ships.
#[cfg(any(test, feature = "panic-injection"))]
pub const PANIC_INJECTION_SUFFIX: &str = ".odfv-inject-panic";

/// A validator and its worker thread.
///
/// Creating the first validator installs the quiet panic hook
/// ([`crate::quiet`]) on the creating thread; a panic the worker catches
/// prints nothing while that hook stays installed. If Rust code later
/// replaces the process panic hook, caught panics reach the new hook and
/// may print.
#[derive(Debug)]
pub struct Validator {
    /// `None` only while dropping.
    requests: Option<Sender<Request>>,
    /// `None` only while dropping.
    worker: Option<JoinHandle<()>>,
    canceller: Arc<Canceller>,
    #[cfg(test)]
    probe: Arc<Probe>,
}

enum Request {
    Validate(Job),
    /// How many schemas the worker holds compiled.
    #[cfg(test)]
    CompiledCount(SyncSender<usize>),
    /// Runs on the worker in turn, as a job does: for example a gate that
    /// holds the worker while calls queue behind it.
    #[cfg(test)]
    Run(Box<dyn FnOnce() + Send>),
}

#[derive(Debug)]
struct Job {
    path: PathBuf,
    options: ConformanceOptions,
    /// Started on the calling thread when the call entered.
    control: ExecutionControl,
    reply: ReplySender,
    #[cfg(test)]
    probe: Arc<Probe>,
}

/// Test only: the order in which a validator's jobs were queued and
/// started, recorded by the calling thread right after the job is in the
/// queue, and by the worker as the job starts.
#[cfg(test)]
#[derive(Debug, Default)]
struct Probe {
    events: Mutex<Vec<(Stage, PathBuf)>>,
    changed: Condvar,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Queued,
    Started,
}

#[cfg(test)]
impl Probe {
    fn record(&self, stage: Stage, path: &Path) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((stage, path.to_path_buf()));
        self.changed.notify_all();
    }

    /// Waits until `count` jobs have been queued.
    fn wait_queued(&self, count: usize) {
        let mut events = self.events.lock().unwrap();
        while events
            .iter()
            .filter(|(stage, _)| *stage == Stage::Queued)
            .count()
            < count
        {
            events = self.changed.wait(events).unwrap();
        }
    }

    /// The paths of the jobs that started, in the order they did.
    fn started(&self) -> Vec<PathBuf> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(stage, _)| *stage == Stage::Started)
            .map(|(_, path)| path.clone())
            .collect()
    }
}

/// A job's one reply. The caller waits on a condition variable rather than
/// on a channel: a channel's blocking receive makes the standard library
/// create a thread handle for the waiting thread, and on a thread Rust did
/// not start (a C host's) that handle is never freed.
#[derive(Debug, Default)]
struct Reply {
    state: Mutex<ReplyState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
enum ReplyState {
    #[default]
    Waiting,
    Ready(ConformanceReport),
    /// The worker dropped the job without answering.
    Abandoned,
}

impl Reply {
    fn state(&self) -> MutexGuard<'_, ReplyState> {
        // Nothing panics while the lock is held, but a poisoned state is
        // still a valid one.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for the worker's answer; `None` if it dropped the job.
    fn wait(&self) -> Option<ConformanceReport> {
        let mut state = self.state();
        while matches!(*state, ReplyState::Waiting) {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        match std::mem::replace(&mut *state, ReplyState::Abandoned) {
            ReplyState::Ready(report) => Some(report),
            ReplyState::Waiting | ReplyState::Abandoned => None,
        }
    }
}

/// The worker's end of a [`Reply`]. Dropped without [`Self::send`], it
/// wakes the caller with no answer.
#[derive(Debug)]
struct ReplySender(Arc<Reply>);

impl ReplySender {
    fn send(self, report: ConformanceReport) {
        *self.0.state() = ReplyState::Ready(report);
    }
}

impl Drop for ReplySender {
    fn drop(&mut self) {
        let mut state = self.0.state();
        if matches!(*state, ReplyState::Waiting) {
            *state = ReplyState::Abandoned;
        }
        drop(state);
        self.0.changed.notify_all();
    }
}

impl Validator {
    /// Starts a validator and its worker thread.
    ///
    /// # Errors
    ///
    /// The worker thread could not be started.
    pub fn new() -> io::Result<Self> {
        Self::with_stack(WORKER_STACK_BYTES)
    }

    fn with_stack(stack_bytes: usize) -> io::Result<Self> {
        // Here, on the creating thread, never on the worker: see
        // [`crate::quiet`].
        install_quiet_hook();
        let canceller = Arc::new(Canceller::new());
        let (requests, received) = mpsc::channel();
        let worker = {
            let canceller = Arc::clone(&canceller);
            thread::Builder::new()
                .name(WORKER_NAME.to_owned())
                .stack_size(stack_bytes)
                .spawn(move || serve(&received, &canceller))?
        };
        Ok(Self {
            requests: Some(requests),
            worker: Some(worker),
            canceller,
            #[cfg(test)]
            probe: Arc::default(),
        })
    }

    /// [`crate::conformance_report`] on the worker, with the schemas it
    /// keeps; the same report. The deadline counts from entry into this
    /// call, so time spent waiting behind another call on this validator
    /// counts. If the worker is gone, the report is undetermined with cause
    /// [`CAUSE_WORKER_UNAVAILABLE`].
    #[must_use]
    pub fn validate(&self, path: &Path, options: &ConformanceOptions) -> ConformanceReport {
        let control = ExecutionControl::new(options.deadline);
        // A relative path names a file in the calling thread's working
        // directory as it is now, so it is made absolute here and not on
        // the worker later. Only the working directory is read. A path
        // that cannot be made absolute gets what a path that cannot be
        // opened gets.
        let Ok(path) = std::path::absolute(path) else {
            return ConformanceReport::validator_failure(CAUSE_SOURCE_OPEN_FAILED);
        };
        let reply = Arc::new(Reply::default());
        let job = Job {
            path,
            options: *options,
            control,
            reply: ReplySender(Arc::clone(&reply)),
            #[cfg(test)]
            probe: Arc::clone(&self.probe),
        };
        #[cfg(test)]
        let queued = job.path.clone();
        // An unbounded queue: sending never blocks. A job that cannot be
        // sent is dropped here, which abandons its reply.
        match &self.requests {
            Some(requests) => {
                let _sent = requests.send(Request::Validate(job)).is_ok();
                #[cfg(test)]
                if _sent {
                    self.probe.record(Stage::Queued, &queued);
                }
            }
            None => drop(job),
        }
        reply
            .wait()
            .unwrap_or_else(|| ConformanceReport::validator_failure(CAUSE_WORKER_UNAVAILABLE))
    }

    /// Cancels the validation running on the worker, if any; calls waiting
    /// behind it are not affected. A cancel while nothing runs has no
    /// effect and is not remembered. Safe to call from any thread.
    pub fn cancel(&self) {
        self.canceller.cancel();
    }

    /// How many schemas the worker holds compiled.
    #[cfg(test)]
    fn compiled_count(&self) -> Option<usize> {
        let (reply, answer) = mpsc::sync_channel(1);
        self.requests
            .as_ref()?
            .send(Request::CompiledCount(reply))
            .ok()?;
        answer.recv().ok()
    }

    /// Runs `work` on the worker in turn, as a job.
    #[cfg(test)]
    fn run_on_worker(&self, work: impl FnOnce() + Send + 'static) {
        if let Some(requests) = &self.requests {
            let _ = requests.send(Request::Run(Box::new(work)));
        }
    }
}

impl Drop for Validator {
    /// Closes the queue, so the worker ends once it has answered every
    /// queued call, and waits for it.
    fn drop(&mut self) {
        drop(self.requests.take());
        if let Some(worker) = self.worker.take() {
            // The worker catches each job's panic; an error here means it
            // ended anyway, and there is nothing left to release.
            let _ = worker.join();
        }
    }
}

/// The worker's loop: one job at a time, in the order they arrive, until
/// the validator closes the queue.
fn serve(requests: &Receiver<Request>, canceller: &Canceller) {
    let mut schemas = SchemaCache::default();
    for request in requests {
        match request {
            Request::Validate(job) => {
                let report = catch_in_quiet_scope(|| job.run(canceller, &mut schemas))
                    .unwrap_or_else(|| {
                        // The cache may hold whatever the panic left; the
                        // next job starts from nothing.
                        schemas = SchemaCache::default();
                        ConformanceReport::validator_failure(CAUSE_VALIDATOR_PANIC)
                    });
                job.reply.send(report);
            }
            #[cfg(test)]
            Request::CompiledCount(reply) => {
                let _ = reply.send(schemas.compiled_count());
            }
            #[cfg(test)]
            Request::Run(work) => work(),
        }
    }
}

impl Job {
    fn run(&self, canceller: &Canceller, schemas: &mut SchemaCache) -> ConformanceReport {
        #[cfg(test)]
        self.probe.record(Stage::Started, &self.path);
        #[cfg(any(test, feature = "panic-injection"))]
        if self
            .path
            .to_str()
            .is_some_and(|path| path.ends_with(PANIC_INJECTION_SUFFIX))
        {
            panic!("injected panic");
        }
        report_for_job(&self.path, &self.options, &self.control, canceller, schemas)
    }
}

#[cfg(test)]
mod tests;
