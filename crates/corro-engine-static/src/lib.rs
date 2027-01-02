//! First-party deterministic SAST, redacted secret fingerprinting, and IaC
//! analyzer (`P1.5`, `INV-30..INV-32`, `R-14`).
//!
//! Runs pure computation over host-provided [`InputFile`] slices with zero
//! network, filesystem, clock, or subprocess access. Detected secrets are
//! immediately fingerprinted via SHA-256 and masked — plaintext secret bytes
//! are never emitted in messages or previews (`INV-31`).

#[cfg(target_arch = "wasm32")]
mod component;

use corro_plugin_sdk::{
    InputFile, StaticCategory, StaticCoverageGap, StaticFinding, StaticGapReason, StaticOutput,
    StaticSeverity,
};
use sha2::{Digest, Sha256};

const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
const SECRET_FP_DOMAIN: &[u8] = b"corro.secret.fingerprint.v1";

/// Analyzes source and configuration files deterministically.
pub fn analyze(files: &[InputFile]) -> StaticOutput {
    let mut findings = Vec::new();
    let mut gaps = Vec::new();
    let mut files_scanned = 0_u32;

    let mut ordered: Vec<&InputFile> = files.iter().collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));

    for file in ordered {
        let path = file.path.replace('\\', "/");
        if file.bytes.len() > MAX_FILE_BYTES {
            gaps.push(StaticCoverageGap {
                path,
                reason: StaticGapReason::ResourceLimit,
                detail: "file exceeds static analyzer size cap (2 MiB)".to_owned(),
            });
            continue;
        }
        if file.bytes.contains(&0) {
            gaps.push(StaticCoverageGap {
                path,
                reason: StaticGapReason::BinaryFile,
                detail: "binary file skipped".to_owned(),
            });
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.bytes) else {
            gaps.push(StaticCoverageGap {
                path,
                reason: StaticGapReason::InvalidUtf8,
                detail: "non-UTF-8 file skipped".to_owned(),
            });
            continue;
        };

        let lower = path.to_ascii_lowercase();
        let filename = lower.rsplit('/').next().unwrap_or(&lower);
        let is_code = matches_ext(&lower, &[".rs", ".js", ".ts", ".tsx", ".jsx", ".py", ".go"]);
        let is_dockerfile = filename == "dockerfile" || filename.starts_with("dockerfile.");
        let is_yaml = matches_ext(&lower, &[".yaml", ".yml"]);
        let is_tf = lower.ends_with(".tf");
        let is_config = matches_ext(&lower, &[".env", ".toml", ".json", ".ini", ".cfg", ".conf"])
            || filename == ".env"
            || filename.starts_with(".env.");

        if !(is_code || is_dockerfile || is_yaml || is_tf || is_config) {
            gaps.push(StaticCoverageGap {
                path,
                reason: StaticGapReason::UnsupportedExtension,
                detail: "extension not covered by static ruleset".to_owned(),
            });
            continue;
        }

        files_scanned = files_scanned.saturating_add(1);
        scan_secrets(&path, text, &mut findings);
        if is_code {
            scan_sast(&path, &lower, text, &mut findings);
        }
        if is_dockerfile {
            scan_dockerfile(&path, text, &mut findings);
        }
        if is_yaml {
            scan_k8s_yaml(&path, text, &mut findings);
        }
        if is_tf {
            scan_terraform(&path, text, &mut findings);
        }
    }

    findings.sort();
    findings.dedup();
    gaps.sort();
    gaps.dedup();
    StaticOutput {
        findings,
        gaps,
        files_scanned,
    }
}

fn matches_ext(lower_path: &str, exts: &[&str]) -> bool {
    exts.iter().any(|ext| lower_path.ends_with(ext))
}

fn secret_fingerprint_hex(secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"CORRO-H1");
    hasher.update((SECRET_FP_DOMAIN.len() as u16).to_be_bytes());
    hasher.update(SECRET_FP_DOMAIN);
    hasher.update((secret.len() as u64).to_be_bytes());
    hasher.update(secret);
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn redacted_mask(secret: &str) -> String {
    let prefix: String = secret.chars().take(4).collect();
    if secret.len() <= 4 {
        "***[redacted]".to_owned()
    } else {
        format!("{prefix}...[redacted len={}]", secret.len())
    }
}

fn push_secret(
    findings: &mut Vec<StaticFinding>,
    rule_id: &str,
    severity: StaticSeverity,
    path: &str,
    line_no: u32,
    message: &str,
    raw_secret: &str,
) {
    findings.push(StaticFinding {
        category: StaticCategory::Secret,
        rule_id: rule_id.to_owned(),
        severity,
        path: path.to_owned(),
        line: line_no,
        message: message.to_owned(),
        fingerprint_sha256: Some(format!(
            "sha256:{}",
            secret_fingerprint_hex(raw_secret.as_bytes())
        )),
        redacted_preview: Some(redacted_mask(raw_secret)),
    });
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn scan_secrets(path: &str, text: &str, findings: &mut Vec<StaticFinding>) {
    for (idx, line) in text.lines().enumerate() {
        let line_no = (idx as u32).saturating_add(1);
        // PEM private key header.
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            push_secret(
                findings,
                "secret.pem-private-key",
                StaticSeverity::Critical,
                path,
                line_no,
                "PEM private key block detected (content redacted)",
                line.trim(),
            );
            continue;
        }
        // AWS access key IDs (`AKIA` + 16 uppercase/digit chars).
        for pos in line.match_indices("AKIA").map(|(i, _)| i) {
            let tail = &line[pos..];
            if tail.len() >= 20
                && tail.as_bytes()[..20]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                let end_ok = tail.len() == 20 || !is_token_char(tail.as_bytes()[20]);
                if end_ok {
                    push_secret(
                        findings,
                        "secret.aws-access-key-id",
                        StaticSeverity::Critical,
                        path,
                        line_no,
                        "AWS access key ID detected (content redacted)",
                        &tail[..20],
                    );
                }
            }
        }
        // GitHub tokens (`ghp_`, `gho_`, `github_pat_`).
        for (prefix, rule, min_len) in [
            ("ghp_", "secret.github-pat", 24),
            ("gho_", "secret.github-oauth", 24),
            ("github_pat_", "secret.github-fine-grained-pat", 30),
            ("xoxb-", "secret.slack-bot-token", 24),
            ("sk_live_", "secret.stripe-live-key", 24),
        ] {
            for (pos, _) in line.match_indices(prefix) {
                let tail = &line[pos..];
                let len = tail.bytes().take_while(|b| is_token_char(*b)).count();
                if len >= min_len {
                    push_secret(
                        findings,
                        rule,
                        StaticSeverity::Critical,
                        path,
                        line_no,
                        "Hardcoded provider token detected (content redacted)",
                        &tail[..len],
                    );
                }
            }
        }
        // Generic hardcoded assignment (`password`/`api_key`/`secret_key`/`token` = "...").
        let lower = line.to_ascii_lowercase();
        for key in ["password", "secret_key", "api_key", "private_token"] {
            if let Some(pos) = lower.find(key) {
                let after = line[pos + key.len()..].trim_start();
                if let Some(rest) = after.strip_prefix('=').or_else(|| after.strip_prefix(':')) {
                    let rest = rest.trim_start();
                    let quote = rest.as_bytes().first().copied();
                    if matches!(quote, Some(b'"' | b'\'')) {
                        let q = char::from(quote.unwrap_or(b'"'));
                        let inner = &rest[1..];
                        if let Some(end) = inner.find(q) {
                            let val = &inner[..end];
                            let val_lower = val.to_ascii_lowercase();
                            let placeholder = val.len() < 12
                                || val_lower.contains("example")
                                || val_lower.contains("placeholder")
                                || val_lower.contains("changeme")
                                || val.starts_with('$')
                                || val.starts_with('<');
                            if !placeholder {
                                push_secret(
                                    findings,
                                    "secret.hardcoded-assignment",
                                    StaticSeverity::High,
                                    path,
                                    line_no,
                                    "Hardcoded credential assignment detected (content redacted)",
                                    val,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

fn scan_sast(path: &str, lower: &str, text: &str, findings: &mut Vec<StaticFinding>) {
    let mut emit = |rule: &str, sev: StaticSeverity, line: u32, msg: &str| {
        findings.push(StaticFinding {
            category: StaticCategory::Sast,
            rule_id: rule.to_owned(),
            severity: sev,
            path: path.to_owned(),
            line,
            message: msg.to_owned(),
            fingerprint_sha256: None,
            redacted_preview: None,
        });
    };
    for (idx, line) in text.lines().enumerate() {
        let ln = (idx as u32).saturating_add(1);
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") {
            continue;
        }
        // SQL string formatting / concatenation sinks (precision-first).
        if (t.contains("SELECT ") || t.contains("DELETE FROM ") || t.contains("UPDATE "))
            && (t.contains("format!(")
                || t.contains("f\"SELECT")
                || t.contains("f\"DELETE")
                || t.contains("f\"UPDATE")
                || t.contains("fmt.Sprintf("))
        {
            emit(
                "sast.sql-injection-format",
                StaticSeverity::High,
                ln,
                "SQL statement built with string formatting; use bound parameters",
            );
        }
        // Dynamic code execution / shell=True.
        if lower.ends_with(".py") {
            if t.contains("shell=True") {
                emit(
                    "sast.python-subprocess-shell",
                    StaticSeverity::High,
                    ln,
                    "Subprocess invoked with shell=True; pass argument vector without shell",
                );
            }
            if t.contains("yaml.load(") && !t.contains("SafeLoader") && !t.contains("safe_load") {
                emit(
                    "sast.python-untrusted-yaml",
                    StaticSeverity::High,
                    ln,
                    "yaml.load without SafeLoader allows arbitrary object construction",
                );
            }
            if t.contains("verify=False") {
                emit(
                    "sast.tls-verification-disabled",
                    StaticSeverity::High,
                    ln,
                    "TLS certificate verification disabled (verify=False)",
                );
            }
            if t.contains("eval(") || t.contains("pickle.loads(") {
                emit(
                    "sast.python-dynamic-eval-or-pickle",
                    StaticSeverity::High,
                    ln,
                    "Dynamic eval() or pickle.loads() call detected",
                );
            }
        }
        if (lower.ends_with(".js")
            || lower.ends_with(".ts")
            || lower.ends_with(".jsx")
            || lower.ends_with(".tsx"))
            && (t.contains("dangerouslySetInnerHTML")
                || t.contains("eval(")
                || t.contains("new Function("))
        {
            emit(
                "sast.js-dynamic-exec-or-html",
                StaticSeverity::High,
                ln,
                "Dynamic code execution or unescaped HTML sink detected",
            );
        }
        if lower.ends_with(".rs") && t.contains("danger_accept_invalid_certs(true)") {
            emit(
                "sast.tls-verification-disabled",
                StaticSeverity::High,
                ln,
                "TLS certificate verification explicitly disabled",
            );
        }
        if lower.ends_with(".go") && t.contains("InsecureSkipVerify: true") {
            emit(
                "sast.tls-verification-disabled",
                StaticSeverity::High,
                ln,
                "TLS InsecureSkipVerify set to true",
            );
        }
        if t.contains("md5::") || t.contains("hashlib.md5(") || t.contains("hashlib.sha1(") {
            emit(
                "sast.weak-hash-algorithm",
                StaticSeverity::Medium,
                ln,
                "Weak hash algorithm (MD5/SHA-1) detected; avoid for security/integrity",
            );
        }
    }
}

fn scan_dockerfile(path: &str, text: &str, findings: &mut Vec<StaticFinding>) {
    let mut saw_user = false;
    let mut last_from_line = 0_u32;
    for (idx, line) in text.lines().enumerate() {
        let ln = (idx as u32).saturating_add(1);
        let t = line.trim();
        let upper = t.to_ascii_uppercase();
        if upper.starts_with("FROM ") {
            last_from_line = ln;
            if t.contains(":latest") {
                findings.push(StaticFinding {
                    category: StaticCategory::Iac,
                    rule_id: "iac.docker-latest-tag".to_owned(),
                    severity: StaticSeverity::Medium,
                    path: path.to_owned(),
                    line: ln,
                    message: "Base image uses mutable :latest tag; pin version or digest"
                        .to_owned(),
                    fingerprint_sha256: None,
                    redacted_preview: None,
                });
            }
        } else if upper.starts_with("USER ") {
            saw_user = true;
            let user = t[5..].trim();
            if user == "root" || user == "0" || user.starts_with("0:") {
                findings.push(StaticFinding {
                    category: StaticCategory::Iac,
                    rule_id: "iac.docker-user-root".to_owned(),
                    severity: StaticSeverity::High,
                    path: path.to_owned(),
                    line: ln,
                    message: "Container explicitly runs as root user".to_owned(),
                    fingerprint_sha256: None,
                    redacted_preview: None,
                });
            }
        } else if upper.starts_with("ADD HTTP://") || upper.starts_with("ADD HTTPS://") {
            findings.push(StaticFinding {
                category: StaticCategory::Iac,
                rule_id: "iac.docker-add-remote-url".to_owned(),
                severity: StaticSeverity::Medium,
                path: path.to_owned(),
                line: ln,
                message: "ADD fetches remote URL without integrity check; prefer verified fetch"
                    .to_owned(),
                fingerprint_sha256: None,
                redacted_preview: None,
            });
        }
    }
    if last_from_line > 0 && !saw_user {
        findings.push(StaticFinding {
            category: StaticCategory::Iac,
            rule_id: "iac.docker-missing-user".to_owned(),
            severity: StaticSeverity::Medium,
            path: path.to_owned(),
            line: last_from_line,
            message: "Dockerfile omits non-root USER instruction".to_owned(),
            fingerprint_sha256: None,
            redacted_preview: None,
        });
    }
}

fn scan_k8s_yaml(path: &str, text: &str, findings: &mut Vec<StaticFinding>) {
    let rules = [
        (
            "privileged: true",
            "iac.k8s-privileged",
            StaticSeverity::Critical,
            "Container sets securityContext.privileged: true",
        ),
        (
            "hostNetwork: true",
            "iac.k8s-host-network",
            StaticSeverity::High,
            "Pod enables hostNetwork: true",
        ),
        (
            "allowPrivilegeEscalation: true",
            "iac.k8s-priv-escalation",
            StaticSeverity::High,
            "Container enables allowPrivilegeEscalation: true",
        ),
        (
            "runAsNonRoot: false",
            "iac.k8s-run-as-root",
            StaticSeverity::High,
            "Pod/container sets runAsNonRoot: false",
        ),
    ];
    for (idx, line) in text.lines().enumerate() {
        let ln = (idx as u32).saturating_add(1);
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        for (needle, rule_id, severity, msg) in rules {
            if t == needle || t.ends_with(needle) {
                findings.push(StaticFinding {
                    category: StaticCategory::Iac,
                    rule_id: rule_id.to_owned(),
                    severity,
                    path: path.to_owned(),
                    line: ln,
                    message: msg.to_owned(),
                    fingerprint_sha256: None,
                    redacted_preview: None,
                });
            }
        }
    }
}

fn scan_terraform(path: &str, text: &str, findings: &mut Vec<StaticFinding>) {
    for (idx, line) in text.lines().enumerate() {
        let ln = (idx as u32).saturating_add(1);
        let t = line.trim();
        if t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if t.contains("0.0.0.0/0") {
            findings.push(StaticFinding {
                category: StaticCategory::Iac,
                rule_id: "iac.tf-world-open-cidr".to_owned(),
                severity: StaticSeverity::High,
                path: path.to_owned(),
                line: ln,
                message: "Terraform rule references 0.0.0.0/0; restrict ingress/egress CIDR"
                    .to_owned(),
                fingerprint_sha256: None,
                redacted_preview: None,
            });
        }
        if t.contains("encrypted") && t.contains("= false") {
            findings.push(StaticFinding {
                category: StaticCategory::Iac,
                rule_id: "iac.tf-unencrypted-storage".to_owned(),
                severity: StaticSeverity::High,
                path: path.to_owned(),
                line: ln,
                message: "Terraform resource explicitly disables encryption".to_owned(),
                fingerprint_sha256: None,
                redacted_preview: None,
            });
        }
        if t.contains("acl") && t.contains("public-read") {
            findings.push(StaticFinding {
                category: StaticCategory::Iac,
                rule_id: "iac.tf-public-acl".to_owned(),
                severity: StaticSeverity::High,
                path: path.to_owned(),
                line: ln,
                message: "Terraform storage ACL grants public-read access".to_owned(),
                fingerprint_sha256: None,
                redacted_preview: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_fingerprinted_and_never_emitted_in_plaintext() {
        let fake_aws = "AKIAIOSFODNN7EXAMPLE";
        let fake_gh = "ghp_1234567890abcdefghijklmnop";
        let src = format!(
            "let a = \"{fake_aws}\";\nlet g = \"{fake_gh}\";\npassword = \"supersecretpassword99\"\n"
        );
        let out = analyze(&[InputFile {
            path: "src/config.py".to_owned(),
            bytes: src.into_bytes(),
        }]);
        assert_eq!(out.files_scanned, 1);
        assert_eq!(out.findings.len(), 3);
        for f in &out.findings {
            assert_eq!(f.category, StaticCategory::Secret);
            assert!(
                f.fingerprint_sha256
                    .as_deref()
                    .is_some_and(|s| s.starts_with("sha256:"))
            );
            let rendered = format!("{:?}", f);
            assert!(!rendered.contains(fake_aws), "leaked aws key: {rendered}");
            assert!(!rendered.contains(fake_gh), "leaked gh token: {rendered}");
            assert!(
                !rendered.contains("supersecretpassword99"),
                "leaked password: {rendered}"
            );
        }
    }

    #[test]
    fn sast_and_iac_rules_are_deterministic_and_report_gaps() {
        let files = vec![
            InputFile {
                path: "Dockerfile".to_owned(),
                bytes: b"FROM alpine:latest\nRUN echo hi\n".to_vec(),
            },
            InputFile {
                path: "k8s/pod.yaml".to_owned(),
                bytes: b"securityContext:\n  privileged: true\n  hostNetwork: true\n".to_vec(),
            },
            InputFile {
                path: "infra/main.tf".to_owned(),
                bytes: b"cidr_blocks = [\"0.0.0.0/0\"]\nencrypted = false\n".to_vec(),
            },
            InputFile {
                path: "app.py".to_owned(),
                bytes: b"subprocess.run(cmd, shell=True)\nrequests.get(u, verify=False)\n".to_vec(),
            },
            InputFile {
                path: "bin/blob.bin".to_owned(),
                bytes: vec![0, 1, 2, 3],
            },
        ];
        let a = analyze(&files);
        let mut rev = files;
        rev.reverse();
        let b = analyze(&rev);
        assert_eq!(a, b);
        assert_eq!(a.files_scanned, 4);
        assert_eq!(a.gaps.len(), 1);
        assert_eq!(a.gaps[0].reason, StaticGapReason::BinaryFile);
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "iac.docker-latest-tag")
        );
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "iac.docker-missing-user")
        );
        assert!(a.findings.iter().any(|f| f.rule_id == "iac.k8s-privileged"));
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "iac.tf-world-open-cidr")
        );
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "sast.python-subprocess-shell")
        );
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "sast.tls-verification-disabled")
        );
    }
}
