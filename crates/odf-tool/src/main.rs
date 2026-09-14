use odf_core::{
    Diagnostic, ExecutionControl, RequestPath, ResourceLimits, ValidationCategory, ValidationCode,
    ValidationDiagnostic, ValidationOdfVersion, ValidationProfile, ValidationResponse, Workspace,
    inspect_package, round_trip_package, validate_package,
};
#[cfg(feature = "protocol-test-operation")]
use odf_core::{ReplaceTextCase, probe_xml_resources, update_content_xml};
use serde::Serialize;
use std::io::{Read, Write};
#[cfg(feature = "protocol-test-operation")]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(feature = "protocol-test-operation")]
use odf_tool::protocol::run_protocol_test_fault;
use odf_tool::protocol::{
    MAX_REQUEST_BYTES, ProtocolCode, ProtocolFailure, run_protocol, serialize_error,
};

#[cfg(not(feature = "protocol-test-operation"))]
const USAGE: &str = "\
odf-tool — ODF package inspection and fixed-JSON protocol

Usage:
  odf-tool protocol --workspace <trusted-root> --assets <trusted-assets-root>
  odf-tool validate --workspace <trusted-root> --source <relative-path> --profile <strict-odf|extended-odf> [--expected-version <1.1|1.2|1.3|1.4>]
  odf-tool inspect --workspace <trusted-root> --source <relative-path>
  odf-tool round-trip --workspace <trusted-root> --source <relative-path> --output <relative-path>
";

#[cfg(feature = "protocol-test-operation")]
const USAGE: &str = "\
odf-tool — ODF package inspection, safe raw round-trips, and experimental operations

Usage:
  odf-tool protocol --workspace <trusted-root> --assets <trusted-assets-root>
  odf-tool validate --workspace <trusted-root> --source <relative-path> --profile <strict-odf|extended-odf> [--expected-version <1.1|1.2|1.3|1.4>]
  odf-tool inspect --workspace <trusted-root> --source <relative-path>
  odf-tool round-trip --workspace <trusted-root> --source <relative-path> --output <relative-path>
  odf-tool experimental-replace-text --workspace <trusted-root> --case <relative-case.json>
  odf-tool experimental-xml-resource --workspace <trusted-root> --case <relative-case.json> --iterations <1..100>
";

#[cfg(feature = "protocol-test-operation")]
const MAX_CASE_BYTES: u64 = 1024 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Success<T> {
    ok: bool,
    report: T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Failure<'a> {
    ok: bool,
    diagnostic: &'a Diagnostic,
}

fn main() -> ExitCode {
    // The product protocol must never leak a panic payload, host path, or
    // document fragment to stderr; core normalizes adapter panics.
    std::panic::set_hook(Box::new(|_| {}));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Rejected(diagnostic)) => {
            print_json(&Failure {
                ok: false,
                diagnostic: &diagnostic,
            });
            ExitCode::from(1)
        }
        Err(CliError::Usage) => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
        Err(CliError::AlreadyPrinted(code)) => ExitCode::from(code),
    }
}

#[derive(Debug)]
enum CliError {
    Rejected(Diagnostic),
    Usage,
    AlreadyPrinted(u8),
}

fn run() -> Result<(), CliError> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or(CliError::Usage)?;
    if matches!(command.as_str(), "-h" | "--help") {
        print!("{USAGE}");
        return Ok(());
    }
    if command == "validate" {
        return run_validate(args.collect());
    }
    if command == "protocol" {
        return run_protocol_stdio(args.collect());
    }
    #[cfg(feature = "protocol-test-operation")]
    if command == "protocol-test-fault" {
        return run_protocol_test_fault_stdio(args.collect());
    }
    let mut workspace = None;
    let mut source = None;
    let mut output = None;
    let mut case = None;
    let mut iterations = None;
    while let Some(argument) = args.next() {
        let target = match argument.as_str() {
            "--workspace" => &mut workspace,
            "--source" => &mut source,
            "--output" => &mut output,
            "--case" => &mut case,
            "--iterations" => &mut iterations,
            _ => return Err(CliError::Usage),
        };
        if target.is_some() {
            return Err(CliError::Usage);
        }
        *target = Some(args.next().ok_or(CliError::Usage)?);
    }

    let workspace_path = PathBuf::from(workspace.ok_or(CliError::Usage)?);
    let workspace = Workspace::open(&workspace_path)
        .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;

    match command.as_str() {
        "inspect" if output.is_none() && case.is_none() && iterations.is_none() => {
            let source_path = parse_request(source)?;
            let mut source = workspace
                .open_source(&source_path)
                .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            let limits = ResourceLimits::default();
            let control = ExecutionControl::for_limits(&limits);
            let report = inspect_package(&mut source.file, &limits, &control)
                .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            print_json(&Success { ok: true, report });
            Ok(())
        }
        "round-trip" if case.is_none() && iterations.is_none() => {
            let source_path = parse_request(source)?;
            let output_path = parse_request(output)?;
            let limits = ResourceLimits::default();
            let control = ExecutionControl::for_limits(&limits);
            let report =
                round_trip_package(&workspace, &source_path, &output_path, &limits, &control)
                    .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            print_json(&Success { ok: true, report });
            Ok(())
        }
        #[cfg(feature = "protocol-test-operation")]
        "experimental-replace-text"
            if source.is_none() && output.is_none() && iterations.is_none() =>
        {
            let case = read_case(&case.ok_or(CliError::Usage)?)?;
            let source_path = RequestPath::parse(&case.source)
                .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            let output_path = RequestPath::parse(&case.output)
                .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            let limits = ResourceLimits::default();
            let control = ExecutionControl::for_limits(&limits);
            let report = update_content_xml(
                &workspace,
                &source_path,
                &output_path,
                &case,
                &limits,
                &control,
            )
            .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            print_json(&Success { ok: true, report });
            Ok(())
        }
        #[cfg(feature = "protocol-test-operation")]
        "experimental-xml-resource" if source.is_none() && output.is_none() => {
            let case = read_case(&case.ok_or(CliError::Usage)?)?;
            let iterations = iterations
                .ok_or(CliError::Usage)?
                .parse::<u64>()
                .map_err(|_| rejected("ITERATION_COUNT_INVALID"))?;
            let source_path = RequestPath::parse(&case.source)
                .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            let limits = ResourceLimits::default();
            let control = ExecutionControl::for_limits(&limits);
            let report =
                probe_xml_resources(&workspace, &source_path, iterations, &limits, &control)
                    .map_err(|error| CliError::Rejected(error.into_diagnostic()))?;
            print_json(&Success { ok: true, report });
            Ok(())
        }
        _ => Err(CliError::Usage),
    }
}

#[cfg(feature = "protocol-test-operation")]
fn run_protocol_test_fault_stdio(arguments: Vec<String>) -> Result<(), CliError> {
    let [assets_flag, assets, fault_flag, fault] = arguments.as_slice() else {
        return write_protocol_argument_failure();
    };
    if assets_flag != "--assets" || fault_flag != "--fault" {
        return write_protocol_argument_failure();
    }
    let mut input = Vec::new();
    std::io::stdin()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| CliError::AlreadyPrinted(write_protocol_internal_failure()))?;
    let (exit, bytes) = run_protocol_test_fault(Path::new(assets), &input, fault);
    std::io::stdout()
        .write_all(&bytes)
        .map_err(|_| CliError::AlreadyPrinted(6))?;
    Err(CliError::AlreadyPrinted(exit))
}

fn run_protocol_stdio(arguments: Vec<String>) -> Result<(), CliError> {
    let mut workspace = None;
    let mut assets = None;
    let mut position = 0usize;
    while position < arguments.len() {
        let name = &arguments[position];
        position += 1;
        let value = arguments.get(position);
        position += usize::from(value.is_some());
        match (name.as_str(), value) {
            ("--workspace", Some(value)) if workspace.is_none() => workspace = Some(value),
            ("--assets", Some(value)) if assets.is_none() => assets = Some(value),
            _ => return write_protocol_argument_failure(),
        }
    }
    let (Some(workspace), Some(assets)) = (workspace, assets) else {
        return write_protocol_argument_failure();
    };

    let mut input = Vec::new();
    std::io::stdin()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| CliError::AlreadyPrinted(write_protocol_internal_failure()))?;
    let execution = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_protocol(Path::new(workspace), Path::new(assets), &input)
    }));
    let (exit, bytes) = execution.unwrap_or_else(|_| {
        let failure = ProtocolFailure::new(
            ProtocolCode::ToolInternalFailure,
            "The tool could not produce a trustworthy response",
        );
        (6, serialize_error(&failure, None))
    });
    std::io::stdout()
        .write_all(&bytes)
        .map_err(|_| CliError::AlreadyPrinted(6))?;
    if exit == 0 {
        Ok(())
    } else {
        Err(CliError::AlreadyPrinted(exit))
    }
}

fn write_protocol_argument_failure() -> Result<(), CliError> {
    let failure = ProtocolFailure::invalid_request();
    let bytes = serialize_error(&failure, None);
    std::io::stdout()
        .write_all(&bytes)
        .map_err(|_| CliError::AlreadyPrinted(6))?;
    Err(CliError::AlreadyPrinted(failure.exit))
}

fn write_protocol_internal_failure() -> u8 {
    let failure = ProtocolFailure::new(
        ProtocolCode::ToolIoFailure,
        "The tool could not read the protocol request",
    );
    let _ = std::io::stdout().write_all(&serialize_error(&failure, None));
    failure.exit
}

#[derive(Debug, PartialEq, Eq)]
struct ValidateArgs {
    workspace: String,
    source: String,
    profile: ValidationProfile,
    expected_version: Option<ValidationOdfVersion>,
}

fn run_validate(arguments: Vec<String>) -> Result<(), CliError> {
    let parsed = match parse_validate_args(&arguments) {
        Ok(value) => value,
        Err(cause) => return print_validation_failure(cause),
    };
    let workspace = match Workspace::open(Path::new(&parsed.workspace)) {
        Ok(value) => value,
        Err(error) => return print_validation_failure(error.to_string()),
    };
    let source_path = match RequestPath::parse(&parsed.source) {
        Ok(value) => value,
        Err(error) => return print_validation_failure(error.to_string()),
    };
    let mut source = match workspace.open_source(&source_path) {
        Ok(value) => value,
        Err(error) => return print_validation_failure(error.to_string()),
    };
    let repository_root = match std::env::current_dir() {
        Ok(value) => value,
        Err(_) => return print_validation_failure("REPOSITORY_ROOT_UNAVAILABLE"),
    };
    let limits = ResourceLimits::default();
    let control = ExecutionControl::for_limits(&limits);
    let response = validate_package(
        &mut source.file,
        &repository_root,
        parsed.profile,
        parsed.expected_version,
        &limits,
        &control,
    );
    let exit = u8::from(response.tool_failure);
    print_validation_json(response);
    if exit == 0 {
        Ok(())
    } else {
        Err(CliError::AlreadyPrinted(exit))
    }
}

fn parse_validate_args(arguments: &[String]) -> Result<ValidateArgs, &'static str> {
    let request_bytes = arguments
        .iter()
        .try_fold(0usize, |total, value| total.checked_add(value.len() + 1))
        .ok_or("VALIDATION_REQUEST_SIZE_EXCEEDED")?;
    if request_bytes > ResourceLimits::default().max_request_bytes as usize {
        return Err("VALIDATION_REQUEST_SIZE_EXCEEDED");
    }
    let mut workspace = None;
    let mut source = None;
    let mut profile = None;
    let mut expected_version = None;
    let mut position = 0usize;
    while position < arguments.len() {
        let name = arguments[position].as_str();
        position += 1;
        let value = arguments
            .get(position)
            .ok_or("VALIDATION_ARGUMENT_VALUE_MISSING")?;
        position += 1;
        match name {
            "--workspace" if workspace.is_none() => workspace = Some(value.clone()),
            "--source" if source.is_none() => source = Some(value.clone()),
            "--profile" if profile.is_none() => {
                profile = Some(
                    value
                        .parse()
                        .map_err(|_| "VALIDATION_PROFILE_UNSUPPORTED")?,
                );
            }
            "--expected-version" if expected_version.is_none() => {
                expected_version = Some(parse_expected_version(value)?);
            }
            "--workspace" | "--source" | "--profile" | "--expected-version" => {
                return Err("VALIDATION_ARGUMENT_DUPLICATE");
            }
            _ => return Err("VALIDATION_ARGUMENT_UNKNOWN"),
        }
    }
    Ok(ValidateArgs {
        workspace: workspace.ok_or("VALIDATION_WORKSPACE_MISSING")?,
        source: source.ok_or("VALIDATION_SOURCE_MISSING")?,
        profile: profile.ok_or("VALIDATION_PROFILE_MISSING")?,
        expected_version,
    })
}

/// The accepted set is derived from `OdfVersion::ALL`; the literal list in
/// `USAGE` is pinned by a test.
fn parse_expected_version(value: &str) -> Result<ValidationOdfVersion, &'static str> {
    ValidationOdfVersion::ALL
        .iter()
        .copied()
        .find(|version| version.as_str() == value)
        .ok_or("VALIDATION_VERSION_UNSUPPORTED")
}

fn print_validation_failure(cause: impl Into<String>) -> Result<(), CliError> {
    let diagnostic = ValidationDiagnostic::new(
        ValidationCode::OdfValidatorFailure,
        ValidationCategory::ToolFailure,
        None::<String>,
    )
    .cause(Some(cause));
    print_validation_json(ValidationResponse::tool_failure(vec![diagnostic]));
    Err(CliError::AlreadyPrinted(1))
}

fn print_validation_json(response: ValidationResponse) {
    let bytes = bounded_validation_json(
        response,
        ResourceLimits::default().max_stdout_bytes as usize,
    );
    println!("{}", String::from_utf8_lossy(&bytes));
}

fn bounded_validation_json(response: ValidationResponse, allowed: usize) -> Vec<u8> {
    let bytes = serde_json::to_vec(&response).unwrap_or_else(|_| {
        br#"{"protocolVersion":"validation-v1","ok":false,"toolFailure":true,"report":null,"diagnostics":[]}"#.to_vec()
    });
    if bytes.len() > allowed {
        let diagnostic = ValidationDiagnostic::new(
            ValidationCode::OdfValidationResourceLimit,
            ValidationCategory::ResourceLimit,
            None::<String>,
        )
        .cause(Some("VALIDATION_STDOUT_SIZE_EXCEEDED"));
        return serde_json::to_vec(&ValidationResponse::tool_failure(vec![diagnostic]))
            .expect("fixed validation failure serializes");
    }
    bytes
}

fn parse_request(value: Option<String>) -> Result<RequestPath, CliError> {
    RequestPath::parse(&value.ok_or(CliError::Usage)?)
        .map_err(|error| CliError::Rejected(error.into_diagnostic()))
}

#[cfg(feature = "protocol-test-operation")]
fn read_case(value: &str) -> Result<ReplaceTextCase, CliError> {
    let path = Path::new(value);
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(rejected("CASE_PATH_INVALID"));
    }
    let metadata = std::fs::metadata(path).map_err(|_| rejected("CASE_READ_FAILED"))?;
    if !metadata.is_file() {
        return Err(rejected("CASE_NOT_REGULAR_FILE"));
    }
    if metadata.len() > MAX_CASE_BYTES {
        return Err(CliError::Rejected(
            Diagnostic::error("CASE_SIZE_EXCEEDED").boundary(
                "caseBytes",
                metadata.len(),
                MAX_CASE_BYTES,
            ),
        ));
    }
    let bytes = std::fs::read(path).map_err(|_| rejected("CASE_READ_FAILED"))?;
    serde_json::from_slice(&bytes).map_err(|_| rejected("CASE_JSON_INVALID"))
}

#[cfg(feature = "protocol-test-operation")]
fn rejected(code: &str) -> CliError {
    CliError::Rejected(Diagnostic::error(code))
}

fn print_json(value: &impl Serialize) {
    match serde_json::to_string(value) {
        Ok(json) => println!("{json}"),
        Err(_) => println!(
            "{}",
            r#"{"ok":false,"diagnostic":{"code":"JSON_SERIALIZATION_FAILED","severity":"ERROR"}}"#
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "protocol-test-operation")]
    use std::fs;
    #[cfg(feature = "protocol-test-operation")]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(feature = "protocol-test-operation")]
    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[cfg(feature = "protocol-test-operation")]
    fn temp_file(content: &[u8]) -> PathBuf {
        let path = PathBuf::from(format!(
            "target/odf-tool-case-{}-{}.json",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all("target").unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    #[cfg(feature = "protocol-test-operation")]
    fn experimental_case_rejects_unknown_fields_and_parent_path() {
        let path = temp_file(br#"{"unknown":true}"#);
        let error = read_case(path.to_str().unwrap()).unwrap_err();
        assert!(matches!(error, CliError::Rejected(ref d) if d.code == "CASE_JSON_INVALID"));
        fs::remove_file(path).unwrap();
        let error = read_case("../case.json").unwrap_err();
        assert!(matches!(error, CliError::Rejected(ref d) if d.code == "CASE_PATH_INVALID"));
    }

    #[test]
    #[cfg(feature = "protocol-test-operation")]
    fn experimental_case_parses_the_fixed_case() {
        let path = temp_file(include_bytes!(
            "../../../fixtures/preservation/cases/PRESERVATION-ODT.json"
        ));
        let case = read_case(path.to_str().unwrap()).unwrap();
        assert_eq!(case.source, "PRESERVATION-ODT.odt");
        assert_eq!(case.output, "output/PRESERVATION-ODT.odt");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn validation_json_parses_fixed_arguments_and_rejects_schema_path() {
        let arguments = [
            "--workspace",
            "fixtures",
            "--source",
            "corpus/sample.odt",
            "--profile",
            "strict-odf",
            "--expected-version",
            "1.4",
        ]
        .map(str::to_owned);
        let parsed = parse_validate_args(&arguments).unwrap();
        assert_eq!(parsed.profile, ValidationProfile::StrictOdf);
        assert_eq!(parsed.expected_version, Some(ValidationOdfVersion::V1_4));

        let forbidden = ["--schema-root", "schemas"].map(str::to_owned);
        assert_eq!(
            parse_validate_args(&forbidden),
            Err("VALIDATION_ARGUMENT_UNKNOWN")
        );
    }

    #[test]
    fn validation_json_fails_closed_on_unknown_profile_version_and_duplicate_arguments() {
        let base = |profile: &str, version: &str| {
            [
                "--workspace",
                "fixtures",
                "--source",
                "corpus/sample.odt",
                "--profile",
                profile,
                "--expected-version",
                version,
            ]
            .map(str::to_owned)
        };
        assert_eq!(
            parse_validate_args(&base("relaxed", "1.4")),
            Err("VALIDATION_PROFILE_UNSUPPORTED")
        );
        assert_eq!(
            parse_validate_args(&base("strict-odf", "1.5")),
            Err("VALIDATION_VERSION_UNSUPPORTED")
        );
        let duplicate = [
            "--workspace",
            "fixtures",
            "--workspace",
            "fixtures",
            "--source",
            "x.odt",
            "--profile",
            "strict-odf",
        ]
        .map(str::to_owned);
        assert_eq!(
            parse_validate_args(&duplicate),
            Err("VALIDATION_ARGUMENT_DUPLICATE")
        );
    }

    #[test]
    fn validation_resource_request_size_boundary_and_limit_plus_one() {
        let limit = ResourceLimits::default().max_request_bytes as usize;
        let mut arguments = [
            "--workspace".to_owned(),
            "fixtures".to_owned(),
            "--source".to_owned(),
            String::new(),
            "--profile".to_owned(),
            "strict-odf".to_owned(),
        ];
        let base = arguments.iter().map(|value| value.len() + 1).sum::<usize>();
        arguments[3] = "a".repeat(limit - base);
        assert!(parse_validate_args(&arguments).is_ok());
        arguments[3].push('a');
        assert_eq!(
            parse_validate_args(&arguments),
            Err("VALIDATION_REQUEST_SIZE_EXCEEDED")
        );
        println!(
            "RESOURCE_REQUEST_BOUNDARY_JSON={}",
            serde_json::json!({
                "schemaVersion": 1,
                "id": "requestBytes",
                "atLimit": "PASS",
                "limitPlusOne": "ODF_VALIDATION_RESOURCE_LIMIT",
            })
        );
    }

    #[test]
    fn validation_resource_stdout_limit_plus_one_becomes_tool_failure() {
        let response = ValidationResponse::tool_failure(vec![
            ValidationDiagnostic::new(
                ValidationCode::OdfValidatorFailure,
                ValidationCategory::ToolFailure,
                None::<String>,
            )
            .cause(Some("x".repeat(256))),
        ]);
        let exact = serde_json::to_vec(&response).unwrap();
        assert_eq!(
            bounded_validation_json(response.clone(), exact.len()),
            exact
        );
        let bounded = bounded_validation_json(response, exact.len() - 1);
        let parsed: ValidationResponse = serde_json::from_slice(&bounded).unwrap();
        assert!(parsed.tool_failure);
        assert_eq!(
            parsed.diagnostics[0].code,
            ValidationCode::OdfValidationResourceLimit
        );
        assert_eq!(
            parsed.diagnostics[0].cause.as_deref(),
            Some("VALIDATION_STDOUT_SIZE_EXCEEDED")
        );
        println!(
            "RESOURCE_STDOUT_BOUNDARY_JSON={}",
            serde_json::json!({
                "schemaVersion": 1,
                "id": "stdoutBytes",
                "atLimit": "PASS",
                "limitPlusOne": "ODF_VALIDATION_RESOURCE_LIMIT",
            })
        );
    }
}

#[cfg(test)]
mod odf_version_cli_parity {
    use super::*;
    #[test]
    fn cli_accepted_set_and_usage_text_equal_all() {
        let all: Vec<&str> = ValidationOdfVersion::ALL
            .iter()
            .map(|v| v.as_str())
            .collect();
        for v in &all {
            assert!(parse_expected_version(v).is_ok(), "{v}");
        }
        for bad in ["1.0", "1.5", ""] {
            assert!(parse_expected_version(bad).is_err(), "{bad:?}");
        }
        let needle = format!("--expected-version <{}>", all.join("|"));
        assert!(USAGE.contains(&needle), "USAGE lacks {needle:?}");
    }
}
