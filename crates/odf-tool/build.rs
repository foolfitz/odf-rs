use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn asset(root: &Path, relative: &str) -> Vec<u8> {
    let path = root.join(relative);
    println!("cargo:rerun-if-changed={}", path.display());
    fs::read(&path).unwrap_or_else(|_| panic!("failed to read pinned asset {relative}"))
}

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let root = manifest.join("../..");
    let request = asset(&root, "schemas/protocol/v1/request.schema.json");
    let response = asset(&root, "schemas/protocol/v1/response.schema.json");
    let registry = asset(&root, "schemas/operations/registry.json");
    let replace_text_block = asset(
        &root,
        "schemas/operations/replace_text_block-v3.schema.json",
    );
    let set_cell_range_values = asset(
        &root,
        "schemas/operations/set_cell_range_values-v3.schema.json",
    );
    let replace_text_frame_text = asset(
        &root,
        "schemas/operations/replace_text_frame_text-v4.schema.json",
    );
    let set_style_properties = asset(
        &root,
        "schemas/operations/set_style_properties-v8.schema.json",
    );
    let create_paragraph_style = asset(
        &root,
        "schemas/operations/create_paragraph_style-v3.schema.json",
    );
    let delete_unused_automatic_styles = asset(
        &root,
        "schemas/operations/delete_unused_automatic_styles-v16.schema.json",
    );
    let converge_duplicate_automatic_styles = asset(
        &root,
        "schemas/operations/converge_duplicate_automatic_styles-v21.schema.json",
    );
    let delete_duplicate_automatic_style_definitions = asset(
        &root,
        "schemas/operations/delete_duplicate_automatic_style_definitions-v2.schema.json",
    );
    let bind_document_settings = asset(
        &root,
        "schemas/operations/bind_document_settings-v1.schema.json",
    );
    let complete_layout_grid = asset(
        &root,
        "schemas/operations/complete_layout_grid-v1.schema.json",
    );
    let disable_external_leading = asset(
        &root,
        "schemas/operations/disable_external_leading_under_word_grid_metrics-v1.schema.json",
    );
    let reanchor_paragraph_style = asset(
        &root,
        "schemas/operations/reanchor_paragraph_style-v3.schema.json",
    );
    let set_page_layout_properties = asset(
        &root,
        "schemas/operations/set_page_layout_properties-v1.schema.json",
    );
    let schema_lock = asset(&root, "schemas/schema-lock.json");

    let mut protocol_bundle = Vec::with_capacity(request.len() + response.len() + 1);
    protocol_bundle.extend_from_slice(&request);
    protocol_bundle.push(0);
    protocol_bundle.extend_from_slice(&response);

    println!(
        "cargo:rustc-env=ODF_RS_REQUEST_SCHEMA_SHA256={}",
        sha256(&request)
    );
    println!(
        "cargo:rustc-env=ODF_RS_RESPONSE_SCHEMA_SHA256={}",
        sha256(&response)
    );
    println!(
        "cargo:rustc-env=ODF_RS_PROTOCOL_SCHEMA_SHA256={}",
        sha256(&protocol_bundle)
    );
    println!(
        "cargo:rustc-env=ODF_RS_OPERATION_REGISTRY_SHA256={}",
        sha256(&registry)
    );
    println!(
        "cargo:rustc-env=ODF_RS_REPLACE_TEXT_BLOCK_SCHEMA_SHA256={}",
        sha256(&replace_text_block)
    );
    println!(
        "cargo:rustc-env=ODF_RS_SET_CELL_RANGE_VALUES_SCHEMA_SHA256={}",
        sha256(&set_cell_range_values)
    );
    println!(
        "cargo:rustc-env=ODF_RS_REPLACE_TEXT_FRAME_TEXT_SCHEMA_SHA256={}",
        sha256(&replace_text_frame_text)
    );
    println!(
        "cargo:rustc-env=ODF_RS_SET_STYLE_PROPERTIES_SCHEMA_SHA256={}",
        sha256(&set_style_properties)
    );
    println!(
        "cargo:rustc-env=ODF_RS_CREATE_PARAGRAPH_STYLE_SCHEMA_SHA256={}",
        sha256(&create_paragraph_style)
    );
    println!(
        "cargo:rustc-env=ODF_RS_REANCHOR_PARAGRAPH_STYLE_SCHEMA_SHA256={}",
        sha256(&reanchor_paragraph_style)
    );
    println!(
        "cargo:rustc-env=ODF_RS_SET_PAGE_LAYOUT_PROPERTIES_SCHEMA_SHA256={}",
        sha256(&set_page_layout_properties)
    );
    println!(
        "cargo:rustc-env=ODF_RS_DELETE_UNUSED_AUTOMATIC_STYLES_SCHEMA_SHA256={}",
        sha256(&delete_unused_automatic_styles)
    );
    println!(
        "cargo:rustc-env=ODF_RS_CONVERGE_DUPLICATE_AUTOMATIC_STYLES_SCHEMA_SHA256={}",
        sha256(&converge_duplicate_automatic_styles)
    );
    println!(
        "cargo:rustc-env=ODF_RS_DELETE_DUPLICATE_AUTOMATIC_STYLE_DEFINITIONS_SCHEMA_SHA256={}",
        sha256(&delete_duplicate_automatic_style_definitions)
    );
    println!(
        "cargo:rustc-env=ODF_RS_BIND_DOCUMENT_SETTINGS_SCHEMA_SHA256={}",
        sha256(&bind_document_settings)
    );
    println!(
        "cargo:rustc-env=ODF_RS_COMPLETE_LAYOUT_GRID_SCHEMA_SHA256={}",
        sha256(&complete_layout_grid)
    );
    println!(
        "cargo:rustc-env=ODF_RS_DISABLE_EXTERNAL_LEADING_SCHEMA_SHA256={}",
        sha256(&disable_external_leading)
    );
    println!(
        "cargo:rustc-env=ODF_RS_SCHEMA_LOCK_SHA256={}",
        sha256(&schema_lock)
    );
    println!(
        "cargo:rustc-env=ODF_RS_BUILD_TARGET={}",
        std::env::var("TARGET").expect("target")
    );

    let revision = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&root)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .unwrap_or_else(|| "source-revision-unavailable".to_owned());
    println!("cargo:rustc-env=ODF_RS_SOURCE_REVISION={revision}");

    watch_revision_inputs(&root);
}

/// Watches the files needed to detect `HEAD` moving.
///
/// **Watching only `.git/HEAD` is not enough**: on the same branch, a commit
/// **does not change that file's contents** (it stays `ref: refs/heads/<branch>`),
/// so an incremental build's `ODF_RS_SOURCE_REVISION` would be left stale.
/// This gap used to force builds that record the revision to work around it
/// with `cargo clean -p odf-tool --release`, an asymmetric cost to pay for a
/// failure mode that silently records a stale revision and can only be
/// caught by remembering to clean manually.
///
/// So this also watches the ref file `HEAD` points to, and `packed-refs`.
///
/// **Known residual gap:** if that ref was packed (no loose file) at build
/// time, a later commit writes a loose ref without touching `packed-refs`
/// or `HEAD`, and that move still goes undetected. This does not emit
/// `rerun-if-changed` for a path that does not exist, because cargo would
/// then rerun the build script (and so relink the binary) on every build.
/// **Builds whose recorded revision must be exact should still use a clean
/// rebuild** — this function narrows the failure surface for everyday
/// development; it does not remove that need.
fn watch_revision_inputs(root: &Path) {
    let git_path = |name: &str| -> Option<PathBuf> {
        Command::new("git")
            .args(["rev-parse", "--path-format=absolute", "--git-path", name])
            .current_dir(root)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map(|value| PathBuf::from(value.trim()))
            .filter(|path| !path.as_os_str().is_empty())
    };

    // `HEAD` itself: when detached, it directly contains the SHA, which is the only signal needed.
    if let Some(head) = git_path("HEAD") {
        println!("cargo:rerun-if-changed={}", head.display());
    }

    // When attached to a branch, the ref file moves instead of `HEAD`.
    if let Some(reference) = Command::new("git")
        .args(["symbolic-ref", "-q", "HEAD"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        && let Some(path) = git_path(&reference)
        && path.exists()
    {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    // When the ref has been packed, its move shows up here.
    if let Some(packed) = git_path("packed-refs")
        && packed.exists()
    {
        println!("cargo:rerun-if-changed={}", packed.display());
    }
}
