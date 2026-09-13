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
    fs::read(&path).unwrap_or_else(|_| panic!("無法讀取固定資產 {relative}"))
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
        "schemas/operations/set_style_properties-v7.schema.json",
    );
    let create_paragraph_style = asset(
        &root,
        "schemas/operations/create_paragraph_style-v3.schema.json",
    );
    let delete_unused_automatic_styles = asset(
        &root,
        "schemas/operations/delete_unused_automatic_styles-v9.schema.json",
    );
    let converge_duplicate_automatic_styles = asset(
        &root,
        "schemas/operations/converge_duplicate_automatic_styles-v12.schema.json",
    );
    let reanchor_paragraph_style = asset(
        &root,
        "schemas/operations/reanchor_paragraph_style-v3.schema.json",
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
        "cargo:rustc-env=ODF_RS_DELETE_UNUSED_AUTOMATIC_STYLES_SCHEMA_SHA256={}",
        sha256(&delete_unused_automatic_styles)
    );
    println!(
        "cargo:rustc-env=ODF_RS_CONVERGE_DUPLICATE_AUTOMATIC_STYLES_SCHEMA_SHA256={}",
        sha256(&converge_duplicate_automatic_styles)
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

/// 監看足以偵測 `HEAD` 移動的檔案。
///
/// **只監看 `.git/HEAD` 是不夠的**：在同一分支上 commit **不會改變該檔內容**
/// （它一直是 `ref: refs/heads/<branch>`），因此增量建置的
/// `ODF_RS_SOURCE_REVISION` 會停留在舊值。這個缺陷曾使
/// `EXP-P7-005-R02`／`EXP-P7-006`／`EXP-P7-007`／`EXP-P7-008` 四個實驗都必須
/// 以 `cargo clean -p odf-tool --release` 迴避——而 `environment.md` 是
/// **不可覆寫**的證據，靠「記得手動 clean」承接一個會污染證據鏈的失效模式，
/// 代價不對稱。
///
/// 故一併監看 `HEAD` 所指的 ref 檔與 `packed-refs`。
///
/// **殘餘缺口（登錄，未解）**：若建置當下該 ref 為 packed（無 loose 檔），
/// 之後的 commit 會寫出 loose ref 而**不動** `packed-refs` 與 `HEAD`，該次
/// 移動仍偵測不到。不對不存在的路徑發 `rerun-if-changed`，是因為 cargo 會
/// 據此每次都重跑 build script（進而重連結 binary）。**產生證據時仍應
/// clean rebuild**——本函式縮小的是日常開發的失誤面，不是取消該紀律。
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

    // `HEAD` 本身：detached HEAD 時它直接含 SHA，是唯一需要的訊號。
    if let Some(head) = git_path("HEAD") {
        println!("cargo:rerun-if-changed={}", head.display());
    }

    // 附在分支上時，移動的是 ref 檔而不是 `HEAD`。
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

    // ref 被 pack 起來時，移動反映在這裡。
    if let Some(packed) = git_path("packed-refs")
        && packed.exists()
    {
        println!("cargo:rerun-if-changed={}", packed.display());
    }
}
