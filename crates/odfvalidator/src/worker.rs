//! A validator: one worker thread that runs every validation of the handle.
//!
//! [`Validator::new`] starts the worker, with a stack of
//! [`WORKER_STACK_BYTES`]. Every [`Validator::validate`] call opens the
//! source on the calling thread and checks that it is a regular file, as
//! [`crate::conformance_report`] does first, then hands the open file to the
//! worker and waits for the report: reading and validating never run on the
//! calling thread. The worker keeps the embedded catalog and the schemas it
//! compiled, keyed by (version, role), for as long as the validator lives:
//! those hold `Rc`s, and never leave the worker.
//!
//! The handle is `Send` and `Sync`. Calls on one validator from several
//! threads at the same time open their sources on their own threads, then
//! run one after another on its worker, in the order they arrive there. A
//! caller blocked in its open does not hold up later calls.

use crate::conformance::{SchemaCache, open_source, report_for_job};
use crate::quiet::catch_quietly;
use crate::{Canceller, ConformanceOptions, ConformanceReport};
use odf_package::limits::ExecutionControl;
use std::fs::File;
use std::io;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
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
/// Creating or using a validator does not touch the process panic hook. A
/// panic the worker catches is answered with an undetermined report (cause
/// `VALIDATOR_PANIC`); it prints nothing only while the quiet hook
/// is installed, which a host does once with [`crate::quiet::install`].
/// Without it, the process panic hook runs for the caught panic and may
/// print. If Rust code later replaces the process panic hook, caught panics
/// reach the new hook and may print.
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
    work: Work,
    reply: ReplySender,
}

/// What the worker runs for a job. The worker drops it, and so closes the
/// source, before it sends the reply.
#[derive(Debug)]
struct Work {
    source: Source,
    options: ConformanceOptions,
    /// Started on the calling thread when the call entered.
    control: ExecutionControl,
    #[cfg(test)]
    tag: Tag,
    /// Declared after `source`: fields drop in order, so this records
    /// [`Stage::Closed`] once the source is closed.
    #[cfg(test)]
    _closed: RecordClosed,
}

/// What a job reads.
#[derive(Debug)]
enum Source {
    /// Opened on the calling thread, and checked to be a regular file.
    File(File),
    /// A path that ends in [`PANIC_INJECTION_SUFFIX`]: the worker panics.
    #[cfg(any(test, feature = "panic-injection"))]
    InjectedPanic,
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
    /// The job's source was dropped.
    Closed,
    /// The worker sent the job's report.
    Replied,
}

/// Test only: a job's probe and the path the caller gave, to tell jobs
/// apart.
#[cfg(test)]
#[derive(Debug, Clone)]
struct Tag {
    probe: Arc<Probe>,
    path: PathBuf,
}

#[cfg(test)]
impl Tag {
    fn record(&self, stage: Stage) {
        self.probe.record(stage, &self.path);
    }
}

/// Test only: records [`Stage::Closed`] when dropped.
#[cfg(test)]
#[derive(Debug)]
struct RecordClosed(Tag);

#[cfg(test)]
impl Drop for RecordClosed {
    fn drop(&mut self) {
        self.0.record(Stage::Closed);
    }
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

    /// Waits until `stage` has been recorded for `path`, then returns the
    /// stages recorded for `path`, in order.
    fn wait_for(&self, stage: Stage, path: &Path) -> Vec<Stage> {
        let mut events = self.events.lock().unwrap();
        while !events.contains(&(stage, path.to_path_buf())) {
            events = self.changed.wait(events).unwrap();
        }
        events
            .iter()
            .filter(|(_, recorded)| recorded == path)
            .map(|(stage, _)| *stage)
            .collect()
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
struct ReplySender {
    reply: Arc<Reply>,
    #[cfg(test)]
    tag: Tag,
}

impl ReplySender {
    fn send(self, report: ConformanceReport) {
        #[cfg(test)]
        self.tag.record(Stage::Replied);
        *self.reply.state() = ReplyState::Ready(report);
    }
}

impl Drop for ReplySender {
    fn drop(&mut self) {
        let mut state = self.reply.state();
        if matches!(*state, ReplyState::Waiting) {
            *state = ReplyState::Abandoned;
        }
        drop(state);
        self.reply.changed.notify_all();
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

    /// [`crate::conformance_report`], with the schemas the worker keeps; the
    /// same report. The source is opened and checked to be a regular file
    /// here, on the calling thread, so a relative path means what it means
    /// to the caller at entry, and a FIFO without a writer blocks the caller
    /// in the open. The worker reads the open file. The deadline counts from
    /// entry into this call, so time spent waiting behind another call on
    /// this validator counts. A source that cannot be opened gets the
    /// open-failure report first, worker or no worker; only a source that
    /// opened and then finds the worker gone gets an undetermined report
    /// with cause [`CAUSE_WORKER_UNAVAILABLE`].
    #[must_use]
    pub fn validate(&self, path: &Path, options: &ConformanceOptions) -> ConformanceReport {
        let control = ExecutionControl::new(options.deadline);
        let source = match injected_panic(path) {
            Some(source) => source,
            // Here, as the free function does first: the path means what it
            // means to the caller now, and a FIFO without a writer blocks the
            // caller, not the worker's queue.
            None => match open_source(path) {
                Ok(file) => Source::File(file),
                Err(report) => return report,
            },
        };
        let reply = Arc::new(Reply::default());
        #[cfg(test)]
        let tag = Tag {
            probe: Arc::clone(&self.probe),
            path: path.to_path_buf(),
        };
        let job = Job {
            work: Work {
                source,
                options: *options,
                control,
                #[cfg(test)]
                tag: tag.clone(),
                #[cfg(test)]
                _closed: RecordClosed(tag.clone()),
            },
            reply: ReplySender {
                reply: Arc::clone(&reply),
                #[cfg(test)]
                tag: tag.clone(),
            },
        };
        // An unbounded queue: sending never blocks. A job that cannot be
        // sent is dropped here, which abandons its reply.
        match &self.requests {
            Some(requests) => {
                let _sent = requests.send(Request::Validate(job)).is_ok();
                #[cfg(test)]
                if _sent {
                    tag.record(Stage::Queued);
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
            Request::Validate(Job { work, reply }) => {
                let report =
                    catch_quietly(|| work.run(canceller, &mut schemas)).unwrap_or_else(|| {
                        // The cache may hold whatever the panic left; the
                        // next job starts from nothing.
                        schemas = SchemaCache::default();
                        ConformanceReport::validator_failure(CAUSE_VALIDATOR_PANIC)
                    });
                // The source is closed before the caller has the report, on
                // every route: the caller may open its next source at once.
                drop(work);
                reply.send(report);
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

/// With the `panic-injection` feature (and in this crate's tests), a path
/// ending in [`PANIC_INJECTION_SUFFIX`] is not opened: its job panics on the
/// worker.
#[cfg(any(test, feature = "panic-injection"))]
fn injected_panic(path: &Path) -> Option<Source> {
    path.to_str()
        .is_some_and(|path| path.ends_with(PANIC_INJECTION_SUFFIX))
        .then_some(Source::InjectedPanic)
}

#[cfg(not(any(test, feature = "panic-injection")))]
fn injected_panic(_path: &Path) -> Option<Source> {
    None
}

impl Work {
    fn run(&self, canceller: &Canceller, schemas: &mut SchemaCache) -> ConformanceReport {
        #[cfg(test)]
        self.tag.record(Stage::Started);
        match &self.source {
            Source::File(file) => {
                report_for_job(file, &self.options, &self.control, canceller, schemas)
            }
            #[cfg(any(test, feature = "panic-injection"))]
            Source::InjectedPanic => panic!("injected panic"),
        }
    }
}

#[cfg(test)]
mod tests;
