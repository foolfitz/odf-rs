//! C ABI of the `odfvalidator` product.
//!
//! The declarations live in the hand-written `include/odfvalidator.h`; keep
//! the two in step. This crate only marshals between C and
//! [`odfvalidator`]: it opens no file and reads no document content.
//!
//! Guards every entry point keeps:
//!
//! - **No unwinding across the boundary.** Each entry point runs inside
//!   [`guard`], which catches a panic and answers with a fixed fallback (an
//!   undetermined report, NULL, or 0).
//! - **Quiet panics without taking over the host's hook.** The first guarded
//!   call installs, once, a panic hook that wraps whatever hook was there
//!   before. It stays silent only while the panicking thread is inside a
//!   guarded call and forwards every other panic to the previous hook.
//! - **One thread per validator.** A validator records the thread that
//!   created it. Every call on it from another thread, except
//!   [`odfv_cancel`], is refused without touching anything else.

use odfvalidator::{
    Canceller, Conformance, ValidationDiagnostic, ValidationResponse, ValidationSeverity, Verdict,
};
use std::any::Any;
use std::cell::Cell;
use std::ffi::{CStr, CString, OsString, c_char, c_int};
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Once, OnceLock};
use std::time::Duration;

// The values of the header's `#define`s; keep the two in step.

pub const ODFV_STATUS_UNDETERMINED: c_int = 0;
pub const ODFV_STATUS_VALID: c_int = 1;
pub const ODFV_STATUS_INVALID: c_int = 2;

pub const ODFV_UNDETERMINED_NONE: c_int = 0;
pub const ODFV_UNDETERMINED_OTHER: c_int = 1;
/// Never produced in this version.
pub const ODFV_UNDETERMINED_NOT_ODF: c_int = 2;

pub const ODFV_CONFORMANCE_STRICT: c_int = 0;
pub const ODFV_CONFORMANCE_EXTENDED: c_int = 1;

/// The only `force_version` supported in this version.
pub const ODFV_FORCE_VERSION_NONE: c_int = 0;
pub const ODFV_FORCE_VERSION_1_1: c_int = 11;
pub const ODFV_FORCE_VERSION_1_2: c_int = 12;
pub const ODFV_FORCE_VERSION_1_3: c_int = 13;
pub const ODFV_FORCE_VERSION_1_4: c_int = 14;

pub const ODFV_SEVERITY_ERROR: c_int = 0;
pub const ODFV_SEVERITY_WARNING: c_int = 1;

/// Every diagnostic gets this region in this version.
pub const ODFV_REGION_OTHER: c_int = 0;
pub const ODFV_REGION_MANIFEST: c_int = 1;
pub const ODFV_REGION_MIMETYPE: c_int = 2;

/// Development-only: the repository root whose `schemas/` the transitional
/// validator reads. Removed once the schemas are embedded.
const SCHEMA_ROOT_VARIABLE: &str = "ODFVALIDATOR_DEV_SCHEMA_ROOT";

/// Causes of the undetermined reports this crate produces itself, all with
/// `ODF_VALIDATOR_FAILURE`.
const CAUSE_VALIDATOR_NULL: &str = "VALIDATOR_NULL";
const CAUSE_WRONG_THREAD: &str = "WRONG_THREAD";
const CAUSE_PATH_NULL: &str = "PATH_NULL";
const CAUSE_PATH_NOT_UTF8: &str = "PATH_NOT_UTF8";
const CAUSE_CONFORMANCE_UNSUPPORTED: &str = "CONFORMANCE_UNSUPPORTED";
const CAUSE_FORCE_VERSION_UNSUPPORTED: &str = "FORCE_VERSION_UNSUPPORTED";
/// The same cause `odf-validation` gives a panic it catches itself.
const CAUSE_PANIC: &str = "VALIDATOR_PANIC";

#[cfg(feature = "panic-injection")]
const PANIC_INJECTION_SUFFIX: &str = ".odfv-inject-panic";

/// `odfv_validator` in C.
pub struct Validator {
    owner: u64,
    schema_root: Option<PathBuf>,
    /// The only field another thread may touch (through [`odfv_cancel`]).
    /// It is `Sync`.
    canceller: Canceller,
    /// Not `Send` or `Sync`: the handle belongs to its creating thread.
    _thread_bound: PhantomData<*const ()>,
}

impl Validator {
    /// Takes the value of `ODFVALIDATOR_DEV_SCHEMA_ROOT`. Only an absolute
    /// path counts; an unset, empty, or relative value means no schema root,
    /// so nothing ever resolves against the current directory.
    fn from_schema_root_variable(value: Option<OsString>) -> Self {
        Self {
            owner: current_thread_token(),
            schema_root: value.map(PathBuf::from).filter(|path| path.is_absolute()),
            canceller: Canceller::new(),
            _thread_bound: PhantomData,
        }
    }
}

/// `odfv_report` in C. Plain owned data; the strings the getters hand out
/// are borrowed from it.
pub struct Report {
    response: ValidationResponse,
    status: c_int,
    odf_version: Option<CString>,
    mimetype: Option<CString>,
    diagnostics: Vec<DiagnosticText>,
}

struct DiagnosticText {
    code: CString,
    message: CString,
    part: Option<CString>,
    cause: Option<CString>,
    line: u32,
    column: u32,
    severity: c_int,
}

/// `odfv_diagnostic` in C. Field order and types match the header.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct OdfvDiagnostic {
    pub code: *const c_char,
    pub message: *const c_char,
    pub part: *const c_char,
    pub cause: *const c_char,
    pub line: u32,
    pub column: u32,
    pub severity: c_int,
    pub region: c_int,
}

/// A C string from report text. An interior NUL would end the string early
/// in C, so it becomes U+FFFD instead.
fn c_string(text: &str) -> CString {
    CString::new(text.replace('\0', "\u{FFFD}")).unwrap_or_default()
}

impl DiagnosticText {
    fn new(diagnostic: &ValidationDiagnostic) -> Self {
        Self {
            code: c_string(diagnostic.code.as_str()),
            message: c_string(&diagnostic.message),
            part: diagnostic.part.as_deref().map(c_string),
            cause: diagnostic.cause.as_deref().map(c_string),
            line: diagnostic.line.unwrap_or(0),
            column: diagnostic.column.unwrap_or(0),
            severity: match diagnostic.severity {
                ValidationSeverity::Error => ODFV_SEVERITY_ERROR,
                ValidationSeverity::Warning => ODFV_SEVERITY_WARNING,
            },
        }
    }

    fn view(&self) -> OdfvDiagnostic {
        OdfvDiagnostic {
            code: self.code.as_ptr(),
            message: self.message.as_ptr(),
            part: optional_ptr(self.part.as_ref()),
            cause: optional_ptr(self.cause.as_ref()),
            line: self.line,
            column: self.column,
            severity: self.severity,
            // The transitional validator does not classify diagnostics.
            region: ODFV_REGION_OTHER,
        }
    }
}

fn optional_ptr(value: Option<&CString>) -> *const c_char {
    value.map_or(ptr::null(), |text| text.as_ptr())
}

impl Report {
    fn new(response: ValidationResponse) -> Self {
        let status = match odfvalidator::verdict(&response) {
            Verdict::Valid => ODFV_STATUS_VALID,
            Verdict::Invalid => ODFV_STATUS_INVALID,
            Verdict::Undetermined => ODFV_STATUS_UNDETERMINED,
        };
        let report = response.report.as_ref();
        Self {
            status,
            odf_version: report.map(|report| c_string(&report.odf_version)),
            mimetype: report.map(|report| c_string(&report.package_media_type)),
            diagnostics: odfvalidator::diagnostics(&response)
                .map(DiagnosticText::new)
                .collect(),
            response,
        }
    }

    fn boxed(response: ValidationResponse) -> *mut Report {
        Box::into_raw(Box::new(Self::new(response)))
    }
}

static NEXT_THREAD_TOKEN: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// How many guarded calls the current thread is inside.
    static QUIET_DEPTH: Cell<u32> = const { Cell::new(0) };
    /// A number no other thread of this process ever gets. Used instead of
    /// `std::thread::current().id()`, which on a thread Rust did not start
    /// allocates a handle that is never freed (valgrind: "possibly lost").
    static THREAD_TOKEN: u64 = NEXT_THREAD_TOKEN.fetch_add(1, Ordering::Relaxed);
}

fn current_thread_token() -> u64 {
    THREAD_TOKEN.with(|token| *token)
}

static QUIET_HOOK: Once = Once::new();

/// Installs, once per process, a panic hook that wraps the previous one.
fn install_quiet_hook() {
    QUIET_HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let quiet = QUIET_DEPTH
                .try_with(|depth| depth.get() > 0)
                .unwrap_or(false);
            if !quiet {
                previous(info);
            }
        }));
    });
}

struct QuietScope;

impl QuietScope {
    fn enter() -> Self {
        let _ = QUIET_DEPTH.try_with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for QuietScope {
    fn drop(&mut self) {
        let _ = QUIET_DEPTH.try_with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Runs `body`; if it panics, returns `fallback()` instead. Nothing unwinds
/// out of this function except a panic inside `fallback` itself, and every
/// fallback in this crate is a fixed value or a fixed report.
fn guard<T>(fallback: impl FnOnce() -> T, body: impl FnOnce() -> T) -> T {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        install_quiet_hook();
        let _quiet = QuietScope::enter();
        body()
    }));
    match outcome {
        Ok(value) => value,
        Err(payload) => {
            drop_payload(payload);
            fallback()
        }
    }
}

/// A payload whose destructor panics must not unwind out either.
fn drop_payload(payload: Box<dyn Any + Send>) {
    let _quiet = QuietScope::enter();
    if let Err(nested) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
        std::mem::forget(nested);
    }
}

/// Whether `validator` belongs to the calling thread.
///
/// # Safety
///
/// `validator` is non-null and points to a live [`Validator`].
unsafe fn on_owner_thread(validator: *const Validator) -> bool {
    // SAFETY: the caller guarantees a live validator. This reads the `Copy`
    // field in place and forms no reference to the validator, so it is sound
    // even when the calling thread is not the owner.
    let owner = unsafe { (*validator).owner };
    owner == current_thread_token()
}

/// Creates a validator bound to the calling thread.
///
/// Reads `ODFVALIDATOR_DEV_SCHEMA_ROOT` once, here; see
/// [`Validator::from_schema_root_variable`]. Returns NULL only if creation
/// itself fails.
#[unsafe(no_mangle)]
pub extern "C" fn odfv_validator_new() -> *mut Validator {
    guard(ptr::null_mut, || {
        let variable = std::env::var_os(SCHEMA_ROOT_VARIABLE);
        Box::into_raw(Box::new(Validator::from_schema_root_variable(variable)))
    })
}

/// Frees `validator` if the calling thread owns it. Returns whether it did.
///
/// # Safety
///
/// As for [`odfv_validator_free`].
unsafe fn release(validator: *mut Validator) -> bool {
    if validator.is_null() {
        return false;
    }
    // SAFETY: non-null and live by the caller's contract.
    if !unsafe { on_owner_thread(validator) } {
        // Refused: freeing it here could race with its owner. Leaking it
        // is the only safe answer.
        return false;
    }
    // SAFETY: created by `Box::into_raw` in `odfv_validator_new`, not yet
    // freed, and no `odfv_cancel` runs concurrently (caller's contract).
    drop(unsafe { Box::from_raw(validator) });
    true
}

/// Frees a validator. NULL is a no-op. A call from a thread other than the
/// creating one does nothing (the validator is leaked, not freed).
///
/// # Safety
///
/// `validator` is NULL or a handle from [`odfv_validator_new`] that has not
/// been freed. No [`odfv_cancel`] call on it may run concurrently, or start
/// afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_validator_free(validator: *mut Validator) {
    guard(
        || (),
        || {
            // SAFETY: forwarded from this function's contract.
            unsafe { release(validator) };
        },
    );
}

/// Cancels the validation running on `validator`, if any. The only function
/// that may be called from a thread other than the validator's own.
///
/// Sound because it forms a reference to the `canceller` field only, never
/// to the whole validator, and that field is `Sync` (a mutex around the
/// running call's flag). The owning thread only ever forms shared
/// references to the validator while it is alive, so the two never alias a
/// unique borrow. Freeing deallocates that field, which is why this call
/// must not race with [`odfv_validator_free`].
///
/// A cancel while no validation runs has no effect and is not remembered.
/// It takes effect at the next deadline check. It takes a mutex, so it is
/// not async-signal-safe.
///
/// # Safety
///
/// `validator` is NULL or a live handle from [`odfv_validator_new`], and
/// [`odfv_validator_free`] on it does not run concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_cancel(validator: *mut Validator) {
    guard(
        || (),
        || {
            if validator.is_null() {
                return;
            }
            // SAFETY: live by the caller's contract; a shared reference to
            // the `Sync` field only, as explained above.
            let canceller = unsafe { &(*validator).canceller };
            canceller.cancel();
        },
    );
}

/// # Safety
///
/// As for [`odfv_validate_path`].
unsafe fn validate(
    validator: *mut Validator,
    utf8_path: *const c_char,
    conformance: c_int,
    force_version: c_int,
    deadline_ms: u32,
) -> ValidationResponse {
    if validator.is_null() {
        return odfvalidator::validator_failure(CAUSE_VALIDATOR_NULL);
    }
    // SAFETY: non-null and live by the caller's contract.
    if !unsafe { on_owner_thread(validator) } {
        return odfvalidator::validator_failure(CAUSE_WRONG_THREAD);
    }
    // SAFETY: live, and this is the owning thread. Only shared references
    // are formed; a concurrent `odfv_cancel` forms a shared reference to the
    // `Sync` canceller field.
    let validator = unsafe { &*validator };
    if utf8_path.is_null() {
        return odfvalidator::validator_failure(CAUSE_PATH_NULL);
    }
    // SAFETY: non-null and NUL-terminated by the caller's contract.
    let Ok(path) = unsafe { CStr::from_ptr(utf8_path) }.to_str() else {
        return odfvalidator::validator_failure(CAUSE_PATH_NOT_UTF8);
    };
    let conformance = match conformance {
        ODFV_CONFORMANCE_STRICT => Conformance::Strict,
        ODFV_CONFORMANCE_EXTENDED => Conformance::Extended,
        _ => return odfvalidator::validator_failure(CAUSE_CONFORMANCE_UNSUPPORTED),
    };
    if force_version != ODFV_FORCE_VERSION_NONE {
        return odfvalidator::validator_failure(CAUSE_FORCE_VERSION_UNSUPPORTED);
    }
    #[cfg(feature = "panic-injection")]
    if path.ends_with(PANIC_INJECTION_SUFFIX) {
        panic!("injected panic");
    }
    let deadline = if deadline_ms == 0 {
        odfvalidator::default_deadline()
    } else {
        Duration::from_millis(u64::from(deadline_ms))
    };
    odfvalidator::validate_path(
        Path::new(path),
        validator.schema_root.as_deref(),
        conformance,
        deadline,
        &validator.canceller,
    )
}

/// Validates the file at `utf8_path`. Always returns a report (free it with
/// [`odfv_report_free`]); every failure, including a caught panic, is an
/// undetermined report whose diagnostics say why.
///
/// `conformance` is `ODFV_CONFORMANCE_STRICT` or `_EXTENDED`. Only
/// `ODFV_FORCE_VERSION_NONE` is supported for `force_version`; any other
/// value is answered with an undetermined report, cause
/// `FORCE_VERSION_UNSUPPORTED`. `deadline_ms` is a time budget counted from
/// entry, 0 meaning the fixed default; it is checked between steps, so the
/// schema run on one XML part is not interrupted.
///
/// # Safety
///
/// `validator` is NULL or a live handle from [`odfv_validator_new`];
/// `utf8_path` is NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_validate_path(
    validator: *mut Validator,
    utf8_path: *const c_char,
    conformance: c_int,
    force_version: c_int,
    deadline_ms: u32,
) -> *mut Report {
    guard(
        || Report::boxed(odfvalidator::validator_failure(CAUSE_PANIC)),
        || {
            // SAFETY: forwarded from this function's contract.
            let response = unsafe {
                validate(
                    validator,
                    utf8_path,
                    conformance,
                    force_version,
                    deadline_ms,
                )
            };
            Report::boxed(response)
        },
    )
}

/// The report behind `report`, or `None` for NULL.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`]; the
/// returned reference does not outlive it.
unsafe fn report_ref<'a>(report: *const Report) -> Option<&'a Report> {
    // SAFETY: by the caller's contract.
    unsafe { report.as_ref() }
}

/// `ODFV_STATUS_*`. NULL gives `ODFV_STATUS_UNDETERMINED`.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_status(report: *const Report) -> c_int {
    guard(
        || ODFV_STATUS_UNDETERMINED,
        || {
            // SAFETY: forwarded from this function's contract.
            unsafe { report_ref(report) }.map_or(ODFV_STATUS_UNDETERMINED, |report| report.status)
        },
    )
}

/// `ODFV_UNDETERMINED_*`: `ODFV_UNDETERMINED_OTHER` whenever the status is
/// undetermined (including NULL and a caught panic), otherwise
/// `ODFV_UNDETERMINED_NONE`. Never `ODFV_UNDETERMINED_NOT_ODF` in this
/// version.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_undetermined_kind(report: *const Report) -> c_int {
    guard(
        || ODFV_UNDETERMINED_OTHER,
        || {
            // SAFETY: forwarded from this function's contract.
            let status = unsafe { report_ref(report) }
                .map_or(ODFV_STATUS_UNDETERMINED, |report| report.status);
            if status == ODFV_STATUS_UNDETERMINED {
                ODFV_UNDETERMINED_OTHER
            } else {
                ODFV_UNDETERMINED_NONE
            }
        },
    )
}

/// The ODF version the root document declares, as the validator resolved
/// it, for example `1.3`. NULL if it was not established (in this version:
/// whenever the report is undetermined). Borrowed from the report.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_odf_version(report: *const Report) -> *const c_char {
    guard(ptr::null, || {
        // SAFETY: forwarded from this function's contract.
        unsafe { report_ref(report) }.map_or(ptr::null(), |report| {
            optional_ptr(report.odf_version.as_ref())
        })
    })
}

/// The package media type. NULL if it was not established (in this version:
/// whenever the report is undetermined). Borrowed from the report.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_mimetype(report: *const Report) -> *const c_char {
    guard(ptr::null, || {
        // SAFETY: forwarded from this function's contract.
        unsafe { report_ref(report) }
            .map_or(ptr::null(), |report| optional_ptr(report.mimetype.as_ref()))
    })
}

/// The generator text from the root document's `meta.xml`. **Always NULL in
/// this version**: the transitional validator does not read it.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_generator(report: *const Report) -> *const c_char {
    guard(ptr::null, || {
        let _ = report;
        ptr::null()
    })
}

/// The number of diagnostics. NULL gives 0.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_diagnostic_count(report: *const Report) -> usize {
    guard(
        || 0,
        || {
            // SAFETY: forwarded from this function's contract.
            unsafe { report_ref(report) }.map_or(0, |report| report.diagnostics.len())
        },
    )
}

/// Fills `*out` with diagnostic `index`. Returns 0, or -1 (leaving `*out`
/// untouched) for a NULL argument or an index out of range. The strings are
/// borrowed from the report.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`]; `out` is
/// NULL or valid for writing one `odfv_diagnostic`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_diagnostic(
    report: *const Report,
    index: usize,
    out: *mut OdfvDiagnostic,
) -> c_int {
    guard(
        || -1,
        || {
            // SAFETY: forwarded from this function's contract.
            let Some(report) = (unsafe { report_ref(report) }) else {
                return -1;
            };
            let Some(diagnostic) = report.diagnostics.get(index) else {
                return -1;
            };
            if out.is_null() {
                return -1;
            }
            // SAFETY: non-null and writable by the caller's contract.
            unsafe { out.write(diagnostic.view()) };
            0
        },
    )
}

/// The whole report as JSON, for debugging. Free it with
/// [`odfv_string_free`]. NULL gives NULL. The format is not part of the
/// interface.
///
/// # Safety
///
/// `report` is NULL or a live report from [`odfv_validate_path`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_to_json(report: *const Report) -> *mut c_char {
    guard(ptr::null_mut, || {
        // SAFETY: forwarded from this function's contract.
        unsafe { report_ref(report) }.map_or(ptr::null_mut(), |report| {
            c_string(&odfvalidator::to_json(&report.response)).into_raw()
        })
    })
}

/// Frees a report. NULL is a no-op.
///
/// # Safety
///
/// `report` is NULL or a report from [`odfv_validate_path`] that has not
/// been freed. Strings borrowed from it are invalid afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_report_free(report: *mut Report) {
    guard(
        || (),
        || {
            if !report.is_null() {
                // SAFETY: created by `Box::into_raw` and not yet freed.
                drop(unsafe { Box::from_raw(report) });
            }
        },
    );
}

/// Frees a string from [`odfv_report_to_json`]. NULL is a no-op.
///
/// # Safety
///
/// `text` is NULL or a string from [`odfv_report_to_json`] that has not been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn odfv_string_free(text: *mut c_char) {
    guard(
        || (),
        || {
            if !text.is_null() {
                // SAFETY: created by `CString::into_raw` and not yet freed.
                drop(unsafe { CString::from_raw(text) });
            }
        },
    );
}

static VERSION: OnceLock<CString> = OnceLock::new();

/// `odfvalidator <version>; engine <engine>`. Only the first field is part of
/// the interface; it matches the header's `ODFV_VERSION`. Static; never
/// freed.
#[unsafe(no_mangle)]
pub extern "C" fn odfv_version() -> *const c_char {
    guard(
        || c"odfvalidator".as_ptr(),
        || {
            VERSION
                .get_or_init(|| c_string(&odfvalidator::version_string()))
                .as_ptr()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn repository_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn fixture(relative: &str) -> CString {
        let path = repository_root().join("fixtures").join(relative);
        CString::new(path.to_str().unwrap()).unwrap()
    }

    const VALID: &str = "corpus/CORPUS-ODT-MIN.odt";

    fn validator(schema_root: Option<OsString>) -> *mut Validator {
        Box::into_raw(Box::new(Validator::from_schema_root_variable(schema_root)))
    }

    fn with_schemas() -> *mut Validator {
        validator(Some(repository_root().into_os_string()))
    }

    /// Validates and returns (status, every diagnostic's code and cause).
    fn check(
        validator: *mut Validator,
        path: &CStr,
        conformance: c_int,
        force_version: c_int,
    ) -> (c_int, Vec<(String, Option<String>)>) {
        // SAFETY: test-owned live validator and a valid C string.
        let report =
            unsafe { odfv_validate_path(validator, path.as_ptr(), conformance, force_version, 0) };
        assert!(!report.is_null());
        // SAFETY: a live report from `odfv_validate_path`.
        let status = unsafe { odfv_report_status(report) };
        // SAFETY: as above.
        let kind = unsafe { odfv_report_undetermined_kind(report) };
        let expected_kind = if status == ODFV_STATUS_UNDETERMINED {
            ODFV_UNDETERMINED_OTHER
        } else {
            ODFV_UNDETERMINED_NONE
        };
        assert_eq!(kind, expected_kind, "status {status}");
        // SAFETY: as above.
        let count = unsafe { odfv_report_diagnostic_count(report) };
        let mut diagnostics = Vec::new();
        for index in 0..count {
            let mut out = OdfvDiagnostic {
                code: ptr::null(),
                message: ptr::null(),
                part: ptr::null(),
                cause: ptr::null(),
                line: 0,
                column: 0,
                severity: -1,
                region: -1,
            };
            // SAFETY: as above; `out` is a local.
            let filled = unsafe { odfv_report_diagnostic(report, index, &mut out) };
            assert_eq!(filled, 0);
            assert_eq!(out.region, ODFV_REGION_OTHER);
            // SAFETY: borrowed C strings of the live report.
            let code = unsafe { CStr::from_ptr(out.code) }
                .to_str()
                .unwrap()
                .to_owned();
            let cause = (!out.cause.is_null()).then(|| {
                // SAFETY: as above.
                unsafe { CStr::from_ptr(out.cause) }
                    .to_str()
                    .unwrap()
                    .to_owned()
            });
            diagnostics.push((code, cause));
        }
        // SAFETY: freed once.
        unsafe { odfv_report_free(report) };
        (status, diagnostics)
    }

    fn undetermined_with(code: &str, cause: &str) -> (c_int, Vec<(String, Option<String>)>) {
        (
            ODFV_STATUS_UNDETERMINED,
            vec![(code.to_owned(), Some(cause.to_owned()))],
        )
    }

    /// A validator pointer that a test hands to another thread on purpose.
    struct Smuggled(*mut Validator);
    // SAFETY: the tests only use it to exercise the cross-thread guards.
    unsafe impl Send for Smuggled {}

    #[test]
    fn missing_schema_root_variable_is_undetermined() {
        // Unset, empty, and relative values all mean "no schema root".
        for value in [None, Some(""), Some("relative/root")] {
            let validator = validator(value.map(OsString::from));
            assert_eq!(
                check(validator, &fixture(VALID), ODFV_CONFORMANCE_STRICT, 0),
                undetermined_with("ODF_SCHEMA_ASSET_MISSING", "SCHEMA_ROOT_UNSET"),
                "{value:?}"
            );
            // SAFETY: created above on this thread.
            unsafe { odfv_validator_free(validator) };
        }
    }

    #[test]
    fn valid_fixture_is_valid_with_metadata() {
        let validator = with_schemas();
        let path = fixture(VALID);
        // SAFETY: live validator, valid C string.
        let report =
            unsafe { odfv_validate_path(validator, path.as_ptr(), ODFV_CONFORMANCE_STRICT, 0, 0) };
        // SAFETY: live report.
        unsafe {
            assert_eq!(odfv_report_status(report), ODFV_STATUS_VALID);
            assert_eq!(CStr::from_ptr(odfv_report_odf_version(report)), c"1.4");
            assert_eq!(
                CStr::from_ptr(odfv_report_mimetype(report)),
                c"application/vnd.oasis.opendocument.text"
            );
            assert!(odfv_report_generator(report).is_null());
            assert_eq!(odfv_report_diagnostic_count(report), 0);
            let json = odfv_report_to_json(report);
            assert!(
                CStr::from_ptr(json)
                    .to_str()
                    .unwrap()
                    .starts_with(r#"{"protocolVersion":"validation-v1","ok":true,"#)
            );
            odfv_string_free(json);
            odfv_report_free(report);
            odfv_validator_free(validator);
        }
    }

    #[test]
    fn call_from_another_thread_does_not_proceed() {
        let validator = with_schemas();
        let smuggled = Smuggled(validator);
        let (foreign_check, foreign_free) = thread::spawn(move || {
            let smuggled = smuggled;
            let checked = check(smuggled.0, &fixture(VALID), ODFV_CONFORMANCE_STRICT, 0);
            // SAFETY: live; the owner is not freeing it concurrently.
            let freed = unsafe { release(smuggled.0) };
            (checked, freed)
        })
        .join()
        .unwrap();
        assert_eq!(
            foreign_check,
            undetermined_with("ODF_VALIDATOR_FAILURE", "WRONG_THREAD")
        );
        assert!(!foreign_free);
        // Still alive and usable on its own thread.
        assert_eq!(
            check(validator, &fixture(VALID), ODFV_CONFORMANCE_STRICT, 0),
            (ODFV_STATUS_VALID, Vec::new())
        );
        // SAFETY: owner thread, not yet freed.
        assert!(unsafe { release(validator) });
    }

    #[test]
    fn cancel_from_another_thread_while_idle_is_not_remembered() {
        let validator = with_schemas();
        let smuggled = Smuggled(validator);
        thread::spawn(move || {
            let smuggled = smuggled;
            // SAFETY: live; not freed concurrently.
            unsafe { odfv_cancel(smuggled.0) };
        })
        .join()
        .unwrap();
        assert_eq!(
            check(validator, &fixture(VALID), ODFV_CONFORMANCE_STRICT, 0),
            (ODFV_STATUS_VALID, Vec::new())
        );
        // SAFETY: owner thread, not yet freed.
        unsafe { odfv_validator_free(validator) };
    }

    #[test]
    fn cancel_from_another_thread_stops_a_running_validation() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let validator = with_schemas();
        let done = Arc::new(AtomicBool::new(false));
        let smuggled = Smuggled(validator);
        let spinner = {
            let done = Arc::clone(&done);
            thread::spawn(move || {
                let smuggled = smuggled;
                while !done.load(Ordering::Acquire) {
                    // SAFETY: live; freed only after this thread is joined.
                    unsafe { odfv_cancel(smuggled.0) };
                }
            })
        };
        let result = check(
            validator,
            &fixture("corpus/CORPUS-LARGE.ods"),
            ODFV_CONFORMANCE_STRICT,
            0,
        );
        done.store(true, Ordering::Release);
        spinner.join().unwrap();
        assert_eq!(
            result,
            undetermined_with("ODF_VALIDATION_RESOURCE_LIMIT", "CANCELLED")
        );
        // SAFETY: owner thread; the cancelling thread has been joined.
        unsafe { odfv_validator_free(validator) };
    }

    #[test]
    fn unsupported_arguments_are_undetermined() {
        let validator = with_schemas();
        let valid = fixture(VALID);
        assert_eq!(
            check(
                validator,
                &valid,
                ODFV_CONFORMANCE_STRICT,
                ODFV_FORCE_VERSION_1_3
            ),
            undetermined_with("ODF_VALIDATOR_FAILURE", "FORCE_VERSION_UNSUPPORTED")
        );
        assert_eq!(
            check(validator, &valid, 7, 0),
            undetermined_with("ODF_VALIDATOR_FAILURE", "CONFORMANCE_UNSUPPORTED")
        );
        assert_eq!(
            check(validator, c"\xff\xfe.odt", ODFV_CONFORMANCE_STRICT, 0),
            undetermined_with("ODF_VALIDATOR_FAILURE", "PATH_NOT_UTF8")
        );
        // SAFETY: NULL arguments are part of the contract.
        let report =
            unsafe { odfv_validate_path(validator, ptr::null(), ODFV_CONFORMANCE_STRICT, 0, 0) };
        // SAFETY: live report.
        unsafe {
            assert_eq!(odfv_report_status(report), ODFV_STATUS_UNDETERMINED);
            odfv_report_free(report);
            odfv_validator_free(validator);
        }
        assert_eq!(
            check(ptr::null_mut(), &valid, ODFV_CONFORMANCE_STRICT, 0),
            undetermined_with("ODF_VALIDATOR_FAILURE", "VALIDATOR_NULL")
        );
    }

    #[test]
    fn null_report_getters_answer_fixed_values() {
        // SAFETY: NULL is part of every getter's contract.
        unsafe {
            assert_eq!(odfv_report_status(ptr::null()), ODFV_STATUS_UNDETERMINED);
            assert_eq!(
                odfv_report_undetermined_kind(ptr::null()),
                ODFV_UNDETERMINED_OTHER
            );
            assert!(odfv_report_odf_version(ptr::null()).is_null());
            assert!(odfv_report_mimetype(ptr::null()).is_null());
            assert_eq!(odfv_report_diagnostic_count(ptr::null()), 0);
            assert_eq!(odfv_report_diagnostic(ptr::null(), 0, ptr::null_mut()), -1);
            assert!(odfv_report_to_json(ptr::null()).is_null());
            odfv_report_free(ptr::null_mut());
            odfv_string_free(ptr::null_mut());
            odfv_validator_free(ptr::null_mut());
            odfv_cancel(ptr::null_mut());
        }
    }

    #[test]
    fn guard_turns_a_panic_into_the_fallback() {
        assert_eq!(guard(|| 7, || panic!("controlled test panic")), 7);
        assert_eq!(guard(|| 7, || 3), 3);
        // The scope is left on unwinding too.
        assert_eq!(QUIET_DEPTH.with(Cell::get), 0);
    }

    #[test]
    fn interior_nul_cannot_truncate_a_string() {
        assert_eq!(c_string("a\0b").to_str().unwrap(), "a\u{FFFD}b");
    }

    #[test]
    fn diagnostic_layout_matches_the_header() {
        // The C smoke test asserts the same numbers with offsetof.
        if cfg!(target_pointer_width = "64") {
            assert_eq!(std::mem::size_of::<OdfvDiagnostic>(), 48);
            assert_eq!(std::mem::offset_of!(OdfvDiagnostic, cause), 24);
            assert_eq!(std::mem::offset_of!(OdfvDiagnostic, line), 32);
            assert_eq!(std::mem::offset_of!(OdfvDiagnostic, severity), 40);
            assert_eq!(std::mem::offset_of!(OdfvDiagnostic, region), 44);
        }
    }

    #[test]
    fn version_names_this_crate_and_the_engine() {
        assert_eq!(env!("CARGO_PKG_VERSION"), odfvalidator::VERSION);
        // SAFETY: a static NUL-terminated string.
        let version = unsafe { CStr::from_ptr(odfv_version()) }.to_str().unwrap();
        assert_eq!(
            version,
            format!(
                "odfvalidator {}; engine {}",
                env!("CARGO_PKG_VERSION"),
                odfvalidator::ENGINE
            )
        );
    }

    #[test]
    fn header_version_matches_the_crate() {
        let header = include_str!("../include/odfvalidator.h");
        let line = format!("#define ODFV_VERSION \"{}\"", env!("CARGO_PKG_VERSION"));
        assert!(
            header.lines().any(|candidate| candidate == line),
            "the header does not contain `{line}`"
        );
    }

    #[cfg(not(feature = "panic-injection"))]
    #[test]
    fn magic_suffix_does_nothing_without_the_feature() {
        let validator = with_schemas();
        let path = CString::new("absent/file.odt.odfv-inject-panic").unwrap();
        assert_eq!(
            check(validator, &path, ODFV_CONFORMANCE_STRICT, 0),
            undetermined_with("ODF_VALIDATOR_FAILURE", "SOURCE_OPEN_FAILED")
        );
        // SAFETY: owner thread, not yet freed.
        unsafe { odfv_validator_free(validator) };
    }

    #[cfg(feature = "panic-injection")]
    #[test]
    fn injected_panic_is_undetermined_and_the_validator_stays_usable() {
        let validator = with_schemas();
        let path = CString::new(format!("absent/file.odt{PANIC_INJECTION_SUFFIX}")).unwrap();
        assert_eq!(
            check(validator, &path, ODFV_CONFORMANCE_STRICT, 0),
            undetermined_with("ODF_VALIDATOR_FAILURE", "VALIDATOR_PANIC")
        );
        assert_eq!(
            check(validator, &fixture(VALID), ODFV_CONFORMANCE_STRICT, 0),
            (ODFV_STATUS_VALID, Vec::new())
        );
        // SAFETY: owner thread, not yet freed.
        unsafe { odfv_validator_free(validator) };
    }
}
