//! The validator handle: the same report as [`crate::conformance_report`],
//! on a worker thread that keeps its schemas.

use super::*;
use crate::{Conformance, OdfVersion, SchemaSelection, Status, conformance_report, to_json};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

const TEXT: &str = "application/vnd.oasis.opendocument.text";
const FOREIGN: &str = "urn:example:foreign";

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(relative)
}

fn options(conformance: Conformance, schema: SchemaSelection) -> ConformanceOptions {
    ConformanceOptions {
        conformance,
        schema,
        deadline: crate::default_deadline(),
    }
}

fn strict() -> ConformanceOptions {
    options(Conformance::Strict, SchemaSelection::Declared)
}

fn extended() -> ConformanceOptions {
    options(Conformance::Extended, SchemaSelection::Declared)
}

/// A package written to a temporary file, removed on drop.
struct Package(PathBuf);

impl Package {
    /// `mimetype` (stored, first), then `entries` (deflated).
    fn write(name: &str, entries: &[(String, String)]) -> Self {
        let path = std::env::temp_dir().join(format!(
            "odfvalidator-worker-{}-{name}.odt",
            std::process::id()
        ));
        let mut writer = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("mimetype", stored).unwrap();
        writer.write_all(TEXT.as_bytes()).unwrap();
        let deflated = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(name.as_str(), deflated).unwrap();
            writer.write_all(data.as_bytes()).unwrap();
        }
        writer.finish().unwrap();
        Self(path)
    }
}

impl Drop for Package {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A copy of a fixture in a temporary file, removed on drop.
fn copy_of(relative: &str, name: &str) -> Package {
    let path = std::env::temp_dir().join(format!(
        "odfvalidator-worker-{}-{name}.odt",
        std::process::id()
    ));
    std::fs::copy(fixture(relative), &path).unwrap();
    Package(path)
}

const NAMESPACES: &str = concat!(
    r#"xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" "#,
    r#"xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#
);

fn content(version: &str, body: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content {NAMESPACES} xmlns:x="{FOREIGN}" office:version="{version}"><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
    )
}

fn styles(version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles {NAMESPACES} office:version="{version}"/>"#
    )
}

fn file_entry(path: &str, media_type: &str) -> String {
    format!(
        r#"<manifest:file-entry manifest:full-path="{path}" manifest:media-type="{media_type}"/>"#
    )
}

/// ODF 1.1 has no `manifest:version`.
fn manifest(version: &str, extra: &str) -> String {
    let version_attribute = if version == "1.1" {
        String::new()
    } else {
        format!(r#" manifest:version="{version}""#)
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"{version_attribute}>{}{}{}{extra}</manifest:manifest>"#,
        file_entry("/", TEXT),
        file_entry("content.xml", "text/xml"),
        file_entry("styles.xml", "text/xml"),
    )
}

/// A text document of `version` whose `content.xml` body is `body`.
fn document_with(version: &str, body: &str) -> Vec<(String, String)> {
    vec![
        ("content.xml".to_owned(), content(version, body)),
        ("styles.xml".to_owned(), styles(version)),
        ("META-INF/manifest.xml".to_owned(), manifest(version, "")),
    ]
}

fn document(version: &str) -> Vec<(String, String)> {
    document_with(version, "<text:p>x</text:p>")
}

/// A root document of `version` with a text sub-document of `object` in
/// `Object 1/`.
fn with_object(version: &str, object: &str) -> Vec<(String, String)> {
    let listed = [
        file_entry("Object 1/", TEXT),
        file_entry("Object 1/content.xml", "text/xml"),
    ]
    .concat();
    vec![
        (
            "content.xml".to_owned(),
            content(version, "<text:p>x</text:p>"),
        ),
        ("styles.xml".to_owned(), styles(version)),
        (
            "META-INF/manifest.xml".to_owned(),
            manifest(version, &listed),
        ),
        (
            "Object 1/content.xml".to_owned(),
            content(object, "<text:p>y</text:p>"),
        ),
    ]
}

/// The schema asset of every validated part, in order.
fn assets(report: &ConformanceReport) -> Vec<&str> {
    report
        .parts
        .iter()
        .map(|part| part.schema_asset_id.as_str())
        .collect()
}

#[test]
fn a_validator_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Validator>();
}

#[test]
fn one_validator_gives_the_free_functions_report_for_a_mixed_sequence() {
    let packages = [
        ("1.1", Package::write("seq-1.1", &document("1.1"))),
        ("1.2", Package::write("seq-1.2", &document("1.2"))),
        ("1.3", Package::write("seq-1.3", &document("1.3"))),
        ("1.4", Package::write("seq-1.4", &document("1.4"))),
    ];
    let object = Package::write("seq-object", &with_object("1.3", "1.2"));
    let valid = fixture("corpus/CORPUS-ODT-MIN.odt");
    let forced = |version| options(Conformance::Strict, SchemaSelection::Force(version));
    // (path, options, expected status, expected schema assets). The
    // versions change from one call to the next, so a cache that ignores
    // the version hands a call the previous call's schema; the assets and
    // statuses pin what each call must use, so a cache that ignores the
    // role cannot pass by failing the same way on both paths.
    let mut sequence: Vec<(PathBuf, ConformanceOptions, Status, Vec<String>)> = Vec::new();
    for (version, package) in [&packages[3], &packages[1], &packages[0], &packages[2]] {
        let manifest = format!("odf-{version}-manifest-rng");
        let document = format!("odf-{version}-document-rng");
        let expected = vec![manifest, document.clone(), document];
        for mode in [strict(), extended()] {
            sequence.push((package.0.clone(), mode, Status::Valid, expected.clone()));
        }
    }
    let assets_of = |version: &str, documents: usize| {
        let mut expected = vec![format!("odf-{version}-manifest-rng")];
        expected.extend(std::iter::repeat_n(
            format!("odf-{version}-document-rng"),
            documents,
        ));
        expected
    };
    sequence.extend([
        (
            object.0.clone(),
            strict(),
            Status::Valid,
            [assets_of("1.3", 2), vec!["odf-1.2-document-rng".to_owned()]].concat(),
        ),
        (
            valid.clone(),
            forced(OdfVersion::V1_2),
            Status::Invalid,
            assets_of("1.2", 4),
        ),
        (
            valid.clone(),
            forced(OdfVersion::V1_1),
            Status::Invalid,
            assets_of("1.1", 4),
        ),
        (
            fixture("invalid/INVALID-CORRUPT-CRC.odt"),
            strict(),
            Status::Undetermined,
            Vec::new(),
        ),
        (
            fixture("invalid/INVALID-SCHEMA-ODT.odt"),
            strict(),
            Status::Invalid,
            assets_of("1.4", 4),
        ),
        (
            fixture("invalid/INVALID-SCHEMA-ODT.odt"),
            extended(),
            Status::Invalid,
            assets_of("1.4", 4),
        ),
    ]);
    let validator = Validator::new().unwrap();
    // Twice: the second pass finds every schema already compiled.
    for pass in 0..2 {
        for (path, options, status, expected) in &sequence {
            let fresh = conformance_report(path, options, &Canceller::new());
            let report = validator.validate(path, options);
            let label = format!("pass {pass}, {}, {options:?}", path.display());
            assert_eq!(to_json(&report), to_json(&fresh), "{label}");
            assert_eq!(report.status, *status, "{label}: {}", to_json(&report));
            assert_eq!(assets(&report), *expected, "{label}");
        }
    }
    // Four versions, two roles, each compiled once and kept.
    assert_eq!(validator.compiled_count(), Some(8));
}

#[test]
fn a_panic_on_the_worker_is_undetermined_and_empties_the_cache() {
    let validator = Validator::new().unwrap();
    let valid = fixture("corpus/CORPUS-ODT-MIN.odt");
    let first = validator.validate(&valid, &strict());
    assert_eq!(first.status, Status::Valid, "{}", to_json(&first));
    assert_eq!(validator.compiled_count(), Some(2));
    let path = PathBuf::from(format!("absent/file.odt{PANIC_INJECTION_SUFFIX}"));
    let report = validator.validate(&path, &strict());
    assert_eq!(
        to_json(&report),
        to_json(&ConformanceReport::validator_failure("VALIDATOR_PANIC"))
    );
    assert_eq!(validator.compiled_count(), Some(0));
    // The same validator goes on, with the same report as a fresh call.
    let next = validator.validate(&valid, &strict());
    assert_eq!(to_json(&next), to_json(&first));
    assert_eq!(validator.compiled_count(), Some(2));
}

/// A worker whose loop takes requests from `requests` and drops each job
/// without an answer.
fn silent_worker(requests: Receiver<Request>) -> JoinHandle<()> {
    thread::spawn(move || for _ in requests {})
}

#[test]
fn a_gone_worker_gives_worker_unavailable() {
    let unavailable = to_json(&ConformanceReport::validator_failure("WORKER_UNAVAILABLE"));
    let valid = fixture("corpus/CORPUS-ODT-MIN.odt");
    // The queue is closed: the job cannot be sent.
    let (requests, received) = mpsc::channel();
    drop(received);
    let closed = Validator {
        requests: Some(requests),
        worker: None,
        canceller: Arc::new(Canceller::new()),
        probe: Arc::default(),
    };
    assert_eq!(to_json(&closed.validate(&valid, &strict())), unavailable);
    // The job is taken but never answered.
    let (requests, received) = mpsc::channel();
    let dropped = Validator {
        requests: Some(requests),
        worker: Some(silent_worker(received)),
        canceller: Arc::new(Canceller::new()),
        probe: Arc::default(),
    };
    assert_eq!(to_json(&dropped.validate(&valid, &strict())), unavailable);
}

#[test]
fn a_worker_that_cannot_start_is_an_error() {
    // 64 TiB of stack: no thread can be created with it.
    assert!(Validator::with_stack(1 << 46).is_err());
}

/// Holds the worker until the returned sender is used or dropped.
fn hold(validator: &Validator) -> mpsc::Sender<()> {
    let (release, gate) = mpsc::channel::<()>();
    validator.run_on_worker(move || {
        let _ = gate.recv();
    });
    release
}

#[test]
fn calls_from_several_threads_run_one_after_another_in_arrival_order() {
    let validator = Validator::new().unwrap();
    // Eight files, to tell the jobs apart.
    let copies: Vec<Package> = (0..8)
        .map(|index| copy_of("corpus/CORPUS-ODT-MIN.odt", &format!("arrival-{index}")))
        .collect();
    let paths: Vec<PathBuf> = copies.iter().map(|copy| copy.0.clone()).collect();
    let release = hold(&validator);
    let reports = thread::scope(|scope| {
        let calls: Vec<_> = paths
            .iter()
            .enumerate()
            .map(|(index, path)| {
                let validator = &validator;
                let call = scope.spawn(move || validator.validate(path, &strict()));
                // This call is in the queue before the next one starts.
                validator.probe.wait_queued(index + 1);
                call
            })
            .collect();
        release.send(()).unwrap();
        calls
            .into_iter()
            .map(|call| call.join().unwrap())
            .collect::<Vec<_>>()
    });
    for report in &reports {
        assert_eq!(report.status, Status::Valid, "{}", to_json(report));
    }
    // The worker started them in the order they arrived.
    assert_eq!(validator.probe.started(), paths);
}

#[test]
fn the_deadline_counts_the_wait_behind_another_call() {
    let validator = Validator::new().unwrap();
    let large = fixture("corpus/CORPUS-LARGE.ods");
    let small = fixture("corpus/CORPUS-ODT-MIN.odt");
    let _ = validator.validate(&large, &strict());
    // Alone, the small document is well within its deadline.
    let budget = ConformanceOptions {
        deadline: Duration::from_millis(500),
        ..strict()
    };
    let alone = validator.validate(&small, &budget);
    assert_eq!(alone.status, Status::Valid, "{}", to_json(&alone));
    let slow_started = Instant::now();
    let (slow, waited) = thread::scope(|scope| {
        let slow = scope.spawn(|| validator.validate(&large, &strict()));
        thread::sleep(Duration::from_millis(100));
        let waited = scope.spawn(|| validator.validate(&small, &budget));
        (slow.join().unwrap(), waited.join().unwrap())
    });
    // The large document took longer than the small one's whole budget.
    assert!(slow_started.elapsed() > Duration::from_millis(600));
    assert_eq!(slow.status, Status::Valid, "{}", to_json(&slow));
    assert_eq!(waited.status, Status::Undetermined, "{}", to_json(&waited));
    assert_eq!(waited.diagnostics[0].code, "DEADLINE_EXCEEDED");
}

#[test]
fn a_job_whose_deadline_passed_in_the_queue_stops_before_its_source_is_read() {
    let validator = Validator::new().unwrap();
    let valid = fixture("corpus/CORPUS-ODT-MIN.odt");
    let missing = std::env::temp_dir().join(format!(
        "odfvalidator-worker-{}-absent-expired.odt",
        std::process::id()
    ));
    let budget = ConformanceOptions {
        deadline: Duration::from_millis(1),
        ..strict()
    };
    let release = hold(&validator);
    let report = thread::scope(|scope| {
        let call = scope.spawn(|| validator.validate(&valid, &budget));
        validator.probe.wait_queued(1);
        // The budget runs out while the job waits.
        thread::sleep(Duration::from_millis(20));
        release.send(()).unwrap();
        call.join().unwrap()
    });
    assert_eq!(report.status, Status::Undetermined, "{}", to_json(&report));
    assert_eq!(report.diagnostics.len(), 1, "{}", to_json(&report));
    assert_eq!(report.diagnostics[0].code, "DEADLINE_EXCEEDED");
    // The free function's report for the same document over its budget.
    let expired = ConformanceOptions {
        deadline: Duration::ZERO,
        ..strict()
    };
    let readable = conformance_report(&valid, &expired, &Canceller::new());
    assert_eq!(to_json(&report), to_json(&readable));
    // A source that cannot be opened is answered on the calling thread, as
    // the free function answers it, before any budget is looked at.
    let free = conformance_report(&missing, &expired, &Canceller::new());
    assert_eq!(
        to_json(&free),
        to_json(&ConformanceReport::validator_failure("SOURCE_OPEN_FAILED"))
    );
    assert_eq!(
        to_json(&validator.validate(&missing, &expired)),
        to_json(&free)
    );
}

#[test]
fn cancel_stops_the_running_call_only() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let validator = Validator::new().unwrap();
    let small = fixture("corpus/CORPUS-ODT-MIN.odt");
    // Nothing runs: not remembered.
    validator.cancel();
    let idle = validator.validate(&small, &strict());
    assert_eq!(idle.status, Status::Valid, "{}", to_json(&idle));
    let done = AtomicBool::new(false);
    let report = thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Acquire) {
                validator.cancel();
            }
        });
        let report = validator.validate(&fixture("corpus/CORPUS-LARGE.ods"), &strict());
        done.store(true, Ordering::Release);
        report
    });
    assert_eq!(report.status, Status::Undetermined, "{}", to_json(&report));
    assert_eq!(report.diagnostics[0].code, "CANCELLED");
}

#[test]
fn the_worker_closes_the_source_before_it_replies() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let validator = Validator::new().unwrap();
    let normal = copy_of("corpus/CORPUS-ODT-MIN.odt", "close-normal");
    let expired = copy_of("corpus/CORPUS-ODT-MIN.odt", "close-expired");
    let cancelled = copy_of("corpus/CORPUS-LARGE.ods", "close-cancelled");
    let panicking = PathBuf::from(format!("absent/close.odt{PANIC_INJECTION_SUFFIX}"));
    let zero = ConformanceOptions {
        deadline: Duration::ZERO,
        ..strict()
    };
    let mut routes = vec![
        (normal.0.clone(), validator.validate(&normal.0, &strict())),
        (expired.0.clone(), validator.validate(&expired.0, &zero)),
        (panicking.clone(), validator.validate(&panicking, &strict())),
    ];
    let done = AtomicBool::new(false);
    let report = thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Acquire) {
                validator.cancel();
            }
        });
        let report = validator.validate(&cancelled.0, &strict());
        done.store(true, Ordering::Release);
        report
    });
    routes.push((cancelled.0.clone(), report));
    let codes: Vec<_> = routes
        .iter()
        .map(|(_, report)| report.diagnostics.first().map(|d| d.code.as_str()))
        .collect();
    assert_eq!(
        codes,
        [
            None,
            Some("DEADLINE_EXCEEDED"),
            Some("ODF_VALIDATOR_FAILURE"),
            Some("CANCELLED")
        ]
    );
    for (path, _) in &routes {
        // The worker's stages, in the order it recorded them. `Queued` is
        // the caller's and may come before or after them.
        let mut stages = validator.probe.wait_for(Stage::Closed, path);
        stages.retain(|stage| *stage != Stage::Queued);
        assert_eq!(
            stages,
            [Stage::Started, Stage::Closed, Stage::Replied],
            "{}",
            path.display()
        );
    }
}

/// The deepest content the read limits allow: `text:span`s nested until the
/// innermost is at depth `depth`, and that span with `attributes` foreign
/// attributes.
fn deep_body(depth: usize, attributes: usize) -> String {
    // office:document-content, office:body, office:text, text:p.
    let spans = depth - 4;
    let attributes: String = (0..attributes).map(|i| format!(r#" x:a{i}="v""#)).collect();
    format!(
        "<text:p>{}<text:span{attributes}>x{}</text:p>",
        "<text:span>".repeat(spans - 1),
        "</text:span>".repeat(spans)
    )
}

#[test]
fn the_depth_and_attribute_limits_fit_on_the_worker_stack() {
    let limits = odf_package::limits::ResourceLimits::default();
    let depth = usize::try_from(limits.max_xml_depth).unwrap();
    let attributes = usize::try_from(limits.max_xml_attributes_per_element).unwrap();
    assert_eq!((depth, attributes), (256, 1_024));
    // The engine checks at most 256 attributes on one element, namespace
    // declarations included; at the read depth limit, that many still get a
    // verdict.
    const ENGINE_ATTRIBUTES: usize = 256;
    let at_limits = Package::write(
        "stack-at-limits",
        &document_with("1.3", &deep_body(depth, ENGINE_ATTRIBUTES)),
    );
    let validator = Validator::new().unwrap();
    for (mode, status) in [(strict(), Status::Invalid), (extended(), Status::Valid)] {
        let report = validator.validate(&at_limits.0, &mode);
        // The engine ran on the part: it has a verdict, not a limit stop.
        assert_eq!(report.status, status, "{mode:?}: {}", to_json(&report));
        assert!(
            report
                .parts
                .iter()
                .any(|part| part.part == "content.xml"
                    && part.schema_valid == (status == Status::Valid)),
            "{mode:?}: {}",
            to_json(&report)
        );
    }
    // One more attribute, or as many as the read limits allow, is the
    // engine's limit under strict, before any attribute is checked.
    // Extended filters the foreign attributes out first.
    for count in [ENGINE_ATTRIBUTES + 1, attributes] {
        let over = Package::write(
            &format!("stack-engine-attributes-{count}"),
            &document_with("1.3", &deep_body(depth, count)),
        );
        let report = validator.validate(&over.0, &strict());
        assert_eq!(report.status, Status::Undetermined, "{}", to_json(&report));
        assert_eq!(
            report.diagnostics[0].code,
            "ODF_VALIDATOR_FAILURE",
            "{}",
            to_json(&report)
        );
        assert_eq!(
            report.diagnostics[0].cause.as_deref(),
            Some("ENGINE_LIMIT_ATTRIBUTES"),
            "{}",
            to_json(&report)
        );
        let report = validator.validate(&over.0, &extended());
        assert_eq!(report.status, Status::Valid, "{}", to_json(&report));
    }
    // Controls: one more level, or one more attribute, is over the read
    // limits.
    for (name, body, code) in [
        ("stack-deeper", deep_body(depth + 1, 0), "XML_LIMIT_DEPTH"),
        (
            "stack-more-attributes",
            deep_body(depth, attributes + 1),
            "XML_LIMIT_ATTRIBUTES",
        ),
    ] {
        let over = Package::write(name, &document_with("1.3", &body));
        let report = validator.validate(&over.0, &strict());
        assert_eq!(report.status, Status::Undetermined, "{}", to_json(&report));
        assert_eq!(report.diagnostics[0].code, code, "{}", to_json(&report));
    }
}

// Tests that change process-wide state run in a child process: this test
// binary, with `ODFV_CHILD` set, running one test named `child_*`. Without
// the variable a `child_*` test does nothing.

const CHILD: &str = "ODFV_CHILD";

fn in_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Runs the test `name` alone in a child process and returns its stdout.
/// Fails if the child fails, or has not ended within `timeout`; a hang
/// fails rather than blocks.
fn run_child(name: &str, timeout: Duration) -> String {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > timeout {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!(
                "{name} did not end within {timeout:?}; its stdout:\n{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{name}: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

const VALID_REPORT: &str = r#"report in the hook: {"status":"valid","#;
const HOOK_RETURNED: &str = "the hook returned";

/// A host panic hook that validates through a validator, then returns.
fn hook_validates(make: impl Fn() -> std::sync::Arc<Validator> + Send + Sync + 'static) {
    let valid = fixture("corpus/CORPUS-ODT-MIN.odt");
    std::panic::set_hook(Box::new(move |_| {
        let report = make().validate(&valid, &strict());
        println!("report in the hook: {}", to_json(&report));
    }));
    // An unrelated host panic.
    assert!(std::panic::catch_unwind(|| panic!("host panic")).is_err());
    println!("{HOOK_RETURNED}");
}

#[test]
fn child_a_hook_validates_with_a_validator_made_before_it() {
    if !in_child() {
        return;
    }
    // The review's sequence: a fresh validator, then the host's hook.
    let validator = Arc::new(Validator::new().unwrap());
    hook_validates(move || Arc::clone(&validator));
}

#[test]
fn child_a_hook_validates_with_a_validator_made_inside_it() {
    if !in_child() {
        return;
    }
    hook_validates(|| Arc::new(Validator::new().unwrap()));
}

const HELPER_BUILT: &str = "the helper made a validator";

#[test]
fn child_a_hook_makes_a_validator_on_a_helper_thread_it_joins() {
    if !in_child() {
        return;
    }
    // The review's sequence: nothing has installed the quiet hook, and the
    // host's hook waits for a thread that makes a validator.
    std::panic::set_hook(Box::new(|_| {
        let helper = thread::spawn(|| Validator::new().is_ok());
        if helper.join().unwrap() {
            println!("{HELPER_BUILT}");
        }
    }));
    assert!(std::panic::catch_unwind(|| panic!("host panic")).is_err());
    println!("{HOOK_RETURNED}");
}

#[test]
fn a_host_hook_can_make_and_use_validators() {
    let started = Instant::now();
    let stdout = run_child(
        "worker::tests::child_a_hook_makes_a_validator_on_a_helper_thread_it_joins",
        Duration::from_secs(60),
    );
    assert!(stdout.contains(HELPER_BUILT), "{stdout}");
    assert!(stdout.contains(HOOK_RETURNED), "{stdout}");
    println!("helper-thread child ended after {:?}", started.elapsed());
    for child in [
        "worker::tests::child_a_hook_validates_with_a_validator_made_before_it",
        "worker::tests::child_a_hook_validates_with_a_validator_made_inside_it",
    ] {
        let stdout = run_child(child, Duration::from_secs(60));
        assert!(stdout.contains(VALID_REPORT), "{child}: {stdout}");
        assert!(stdout.contains(HOOK_RETURNED), "{child}: {stdout}");
    }
}

#[test]
fn child_a_relative_path_names_the_file_it_named_at_entry() {
    if !in_child() {
        return;
    }
    // Two directories with a different `same.odt` each: a valid document
    // in `a`, an invalid one in `b`.
    let base = std::env::temp_dir().join(format!("odfvalidator-cwd-{}", std::process::id()));
    let (a, b) = (base.join("a"), base.join("b"));
    for (directory, source) in [
        (&a, "corpus/CORPUS-ODT-MIN.odt"),
        (&b, "invalid/INVALID-SCHEMA-ODT.odt"),
    ] {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::copy(fixture(source), directory.join("same.odt")).unwrap();
    }
    let started = std::env::current_dir().unwrap();
    std::env::set_current_dir(&a).unwrap();
    let validator = Validator::new().unwrap();
    let release = hold(&validator);
    let report = thread::scope(|scope| {
        let call = scope.spawn(|| validator.validate(Path::new("same.odt"), &strict()));
        validator.probe.wait_queued(1);
        // The working directory changes while the job waits.
        std::env::set_current_dir(&b).unwrap();
        release.send(()).unwrap();
        call.join().unwrap()
    });
    let meant = conformance_report(&a.join("same.odt"), &strict(), &Canceller::new());
    assert_eq!(meant.status, Status::Valid, "{}", to_json(&meant));
    assert_eq!(to_json(&report), to_json(&meant));
    leave_and_remove(&base, &started);
    println!("relative path: the file named at entry");
}

#[test]
fn a_relative_path_names_the_file_it_named_at_entry() {
    let child = "worker::tests::child_a_relative_path_names_the_file_it_named_at_entry";
    let stdout = run_child(child, Duration::from_secs(60));
    assert!(
        stdout.contains("relative path: the file named at entry"),
        "{stdout}"
    );
    // An empty path cannot be opened, on either route.
    let validator = Validator::new().unwrap();
    let empty = validator.validate(Path::new(""), &strict());
    let free = conformance_report(Path::new(""), &strict(), &Canceller::new());
    assert_eq!(to_json(&empty), to_json(&free));
    assert_eq!(
        empty.diagnostics[0].cause.as_deref(),
        Some("SOURCE_OPEN_FAILED")
    );
}

/// The handle's report and the free function's, for one path from one
/// caller: equal, and with the `expected` status if one is given, or a line
/// saying how they differ. Prints the case it ran.
fn same_as_free(validator: &Validator, path: &Path, expected: Option<Status>) -> Option<String> {
    let handle = validator.validate(path, &strict());
    let free = conformance_report(path, &strict(), &Canceller::new());
    let label = format!(
        "{} ({} bytes)",
        path.display()
            .to_string()
            .chars()
            .take(60)
            .collect::<String>(),
        path.as_os_str().len()
    );
    println!(
        "case: {label}, expected {expected:?}, handle {:?}, free function {:?}",
        handle.status, free.status
    );
    if to_json(&handle) != to_json(&free) {
        return Some(format!(
            "{label}: handle {}, free function {}",
            to_json(&handle),
            to_json(&free)
        ));
    }
    expected
        .filter(|expected| free.status != *expected)
        .map(|expected| format!("{label}: both {:?}, expected {expected:?}", free.status))
}

/// Leaves `base` for the directory the child started in (or the temporary
/// directory), since some systems will not remove a process's working
/// directory, then removes `base`. A failed removal does not decide the
/// test: it is reported, and the directory is left behind.
fn leave_and_remove(base: &Path, started: &Path) {
    if std::env::set_current_dir(started).is_err() {
        let _ = std::env::set_current_dir(std::env::temp_dir());
    }
    if let Err(error) = std::fs::remove_dir_all(base) {
        println!("left behind: {} ({error})", base.display());
    }
}

#[test]
fn child_a_path_means_for_the_handle_what_it_means_for_the_free_function() {
    if !in_child() {
        return;
    }
    let base = std::env::temp_dir().join(format!("odfvalidator-paths-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::copy(fixture("corpus/CORPUS-ODT-MIN.odt"), base.join("same.odt")).unwrap();
    let started = std::env::current_dir().unwrap();
    std::env::set_current_dir(&base).unwrap();
    let validator = Validator::new().unwrap();
    let mut differences = Vec::new();
    // Every target: the two routes agree. On Unix a final `/.` needs
    // `same.odt` to be a directory, so it cannot be opened, written relative
    // or absolute. Control: the file itself.
    let not_a_directory = cfg!(unix).then_some(Status::Undetermined);
    for (path, expected) in [
        (PathBuf::from("same.odt/."), not_a_directory),
        (base.join("same.odt/."), not_a_directory),
        (PathBuf::from("same.odt"), Some(Status::Valid)),
    ] {
        differences.extend(same_as_free(&validator, &path, expected));
    }
    #[cfg(target_os = "linux")]
    {
        // A relative path longer with the working directory in front of it
        // than the system takes, but not on its own.
        std::fs::create_dir_all(base.join("d")).unwrap();
        let long = format!("{}same.odt", "d/../".repeat(814));
        differences.extend(same_as_free(
            &validator,
            Path::new(&long),
            Some(Status::Valid),
        ));
        // A working directory that has been removed: `..` still leads out
        // of it.
        std::fs::create_dir_all(base.join("gone")).unwrap();
        std::env::set_current_dir(base.join("gone")).unwrap();
        std::fs::remove_dir(base.join("gone")).unwrap();
        differences.extend(same_as_free(
            &validator,
            Path::new("../same.odt"),
            Some(Status::Valid),
        ));
        std::env::set_current_dir(&base).unwrap();
    }
    leave_and_remove(&base, &started);
    assert!(differences.is_empty(), "{differences:#?}");
    println!("paths: the handle and the free function agree");
}

#[test]
fn a_path_means_for_the_handle_what_it_means_for_the_free_function() {
    let child =
        "worker::tests::child_a_path_means_for_the_handle_what_it_means_for_the_free_function";
    let stdout = run_child(child, Duration::from_secs(60));
    assert!(
        stdout.contains("paths: the handle and the free function agree"),
        "{stdout}"
    );
}
