//! IDE integration server over stdio or Unix domain socket returning SARIF 2.1.0
//! (`P1.9`, `C25`).
//!
//! Zero network listeners (`xtask lint-sources`): uses newline-delimited JSON
//! over stdin/stdout on all platforms, or a Unix domain socket on Unix targets.
//! Reuses the single shared `corro_pipeline` + signed WASM analyzer through
//! `ExecutionGate::admit`.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use corro_config::Config;
use corro_export::{Format, Tool, export_findings};
use corro_kernel::evidence::VerifyOptions;
use corro_model::{EngagementId, redact_text};
use corro_pipeline::load_report;
use corro_store_sqlite::SqliteStore;
use serde_json::{Value, json};

use crate::commands::run_scan_pipeline;
use crate::context::{Identity, now_utc, verify_evidence_or_exit6};
use crate::exit::Exit;

const MAX_IDE_LINE_BYTES: usize = 1024 * 1024;

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let mut total = 0_usize;
    loop {
        let available = reader.fill_buf().map_err(|e| redact_text(&e.to_string()))?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            if total + chunk.len() > MAX_IDE_LINE_BYTES {
                return Err("request line exceeds 1 MiB limit".to_owned());
            }
            buf.extend_from_slice(chunk);
            let consumed = chunk.len();
            reader.consume(consumed);
            break;
        }
        if total + available.len() > MAX_IDE_LINE_BYTES {
            return Err("request line exceeds 1 MiB limit".to_owned());
        }
        buf.extend_from_slice(available);
        total += available.len();
        let consumed = available.len();
        reader.consume(consumed);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "request line is not valid UTF-8".to_owned())
}

fn tool_info() -> Tool {
    Tool {
        name: "corro".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

/// Processes one JSON scan request `{ "id": ..., "path": "..." }` through the
/// shared governed pipeline and returns a SARIF 2.1.0 response object.
pub async fn handle_ide_request(
    config: &Config,
    store: &SqliteStore,
    data_dir: &std::path::Path,
    identity: &Identity,
    engagement: &EngagementId,
    line: &str,
) -> Value {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "id": Value::Null,
                "ok": false,
                "exit_code": Exit::Usage.code(),
                "error": redact_text(&format!("invalid json: {e}")),
            });
        }
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let Some(path_str) = req.get("path").and_then(Value::as_str) else {
        return json!({
            "id": id,
            "ok": false,
            "exit_code": Exit::Usage.code(),
            "error": "missing string field `path`",
        });
    };
    let now = match now_utc() {
        Ok(now) => now,
        Err(exit) => {
            return json!({
                "id": id,
                "ok": false,
                "exit_code": exit.code(),
                "error": "clock unavailable",
            });
        }
    };
    if let Err(exit) =
        verify_evidence_or_exit6(store, identity, engagement, &VerifyOptions::default(), now).await
    {
        return json!({
            "id": id,
            "ok": false,
            "exit_code": exit.code(),
            "error": "evidence custody check failed",
        });
    }
    let result = match run_scan_pipeline(
        config,
        store,
        data_dir,
        identity,
        engagement,
        PathBuf::from(path_str),
        now,
    )
    .await
    {
        Ok(r) => r,
        Err(exit) => {
            return json!({
                "id": id,
                "ok": false,
                "exit_code": exit.code(),
                "error": exit.name(),
            });
        }
    };
    let report =
        match load_report(store, &identity.boundary, &result.scan_run_id, tool_info()).await {
            Ok(r) => r,
            Err(e) => {
                return json!({
                    "id": id,
                    "ok": false,
                    "exit_code": Exit::Runtime.code(),
                    "error": redact_text(&e.to_string()),
                });
            }
        };
    let sarif_bytes = match export_findings(Format::Sarif210, &report.findings) {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "id": id,
                "ok": false,
                "exit_code": Exit::Runtime.code(),
                "error": e.to_string(),
            });
        }
    };
    let sarif: Value = serde_json::from_slice(&sarif_bytes).unwrap_or(Value::Null);
    json!({
        "id": id,
        "ok": true,
        "exit_code": Exit::Success.code(),
        "scan_run_id": result.scan_run_id.as_str(),
        "coverage_status": result.coverage_status.as_str(),
        "sarif": sarif,
    })
}

/// Serves IDE requests over newline-delimited stdin/stdout.
pub async fn serve_stdio(
    config: &Config,
    store: &SqliteStore,
    data_dir: &std::path::Path,
    identity: &Identity,
    engagement: &EngagementId,
) -> Exit {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut out = stdout.lock();
    loop {
        let line = match read_bounded_line(&mut reader) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(msg) => {
                let err_resp = json!({
                    "id": Value::Null,
                    "ok": false,
                    "exit_code": Exit::Usage.code(),
                    "error": msg,
                });
                if let Ok(encoded) = serde_json::to_string(&err_resp) {
                    let _ = writeln!(out, "{encoded}");
                    let _ = out.flush();
                }
                return Exit::Usage;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = handle_ide_request(config, store, data_dir, identity, engagement, &line).await;
        let Ok(encoded) = serde_json::to_string(&resp) else {
            return Exit::Runtime;
        };
        if writeln!(out, "{encoded}").is_err() || out.flush().is_err() {
            return Exit::Runtime;
        }
    }
    Exit::Success
}

/// Serves IDE requests over a local Unix domain socket (Unix targets only).
#[cfg(unix)]
pub async fn serve_unix_socket(
    socket_path: &std::path::Path,
    config: &Config,
    store: &SqliteStore,
    data_dir: &std::path::Path,
    identity: &Identity,
    engagement: &EngagementId,
) -> Exit {
    use std::io::BufReader;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if meta.file_type().is_symlink() {
            eprintln!(
                "error: refusing to replace symlink at socket path {}",
                socket_path.display()
            );
            return Exit::Usage;
        }
        if let Err(e) = std::fs::remove_file(socket_path) {
            eprintln!(
                "error: cannot remove stale socket {}: {e}",
                socket_path.display()
            );
            return Exit::Runtime;
        }
    }
    let listener = match UnixListener::bind(socket_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "error: cannot bind unix socket {}: {e}",
                socket_path.display()
            );
            return Exit::Runtime;
        }
    };
    if let Err(e) = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(socket_path);
        eprintln!(
            "error: cannot set mode 0600 on socket {}: {e}",
            socket_path.display()
        );
        return Exit::Runtime;
    }
    for conn in listener.incoming() {
        let Ok(mut stream) = conn else {
            continue;
        };
        let Ok(reader_stream) = stream.try_clone() else {
            continue;
        };
        let mut reader = BufReader::new(reader_stream);
        loop {
            let line = match read_bounded_line(&mut reader) {
                Ok(Some(l)) => l,
                Ok(None) => break,
                Err(msg) => {
                    let err_resp = json!({
                        "id": Value::Null,
                        "ok": false,
                        "exit_code": Exit::Usage.code(),
                        "error": msg,
                    });
                    if let Ok(encoded) = serde_json::to_string(&err_resp) {
                        let _ = writeln!(stream, "{encoded}");
                        let _ = stream.flush();
                    }
                    break;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            let resp =
                handle_ide_request(config, store, data_dir, identity, engagement, &line).await;
            if let Ok(encoded) = serde_json::to_string(&resp) {
                if writeln!(stream, "{encoded}").is_err() || stream.flush().is_err() {
                    break;
                }
            }
        }
    }
    Exit::Success
}

#[cfg(test)]
mod tests {
    use corro_kernel::identity::OperatorKey;
    use corro_kernel::{Authorizer, EngagementPolicy, Operation, ResourceRef, authn, engagement};
    use corro_model::UtcTimestamp;
    use corro_store_sqlite::SqliteStore;

    use super::*;

    #[test]
    fn ide_handler_rejects_bad_json_and_missing_path_with_exit_2() {
        let rt = crate::context::build_runtime().unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let now = UtcTimestamp::parse_canonical("2027-01-01T00:00:00.000000Z").unwrap();
            let store = SqliteStore::open(&dir.path().join("corro.db"), now)
                .await
                .unwrap();
            let install = OperatorKey::generate().unwrap();
            let op = OperatorKey::generate().unwrap();
            let init = authn::initialise(&store, &install, &op, "op", now)
                .await
                .unwrap();
            let who = authn::authenticate(&store, &init.boundary, &op, now)
                .await
                .unwrap();
            let authorizer = Authorizer::built_in().unwrap();
            let res = ResourceRef {
                boundary: init.boundary.clone(),
            };
            let eng_auth = authorizer
                .decide_operation_audited(&store, &who, Operation::EngagementCreate, &res, now)
                .await
                .unwrap();
            let eng = engagement::create(
                &store,
                &eng_auth,
                &EngagementPolicy::local_quickstart("/work/app", now).unwrap(),
                now,
            )
            .await
            .unwrap();
            let identity = Identity {
                boundary: init.boundary,
                authenticated: who,
                operator_key: op,
                authorizer,
            };
            let cfg = Config::default();

            let bad =
                handle_ide_request(&cfg, &store, dir.path(), &identity, &eng.id, "{oops").await;
            assert_eq!(bad["ok"], false);
            assert_eq!(bad["exit_code"], Exit::Usage.code());

            let no_path =
                handle_ide_request(&cfg, &store, dir.path(), &identity, &eng.id, r#"{"id":7}"#)
                    .await;
            assert_eq!(no_path["id"], 7);
            assert_eq!(no_path["ok"], false);
            assert_eq!(no_path["exit_code"], Exit::Usage.code());
        });
    }
}
