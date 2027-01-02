//! `cargo xtask <task>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["layering"] => layering(),
        ["migrations-frozen"] => migrations_frozen(),
        ["lint-sources"] => lint_sources(),
        ["schemas"] => schemas(),
        ["traceability"] => traceability(),
        ["build-plugins", flags @ ..] if flags.iter().all(|flag| *flag == "--dev-key") => {
            build_plugins(xtask::plugins::Options {
                dev_key: !flags.is_empty(),
            })
        }
        ["dist", flags @ ..] => dist(flags),
        ["repro-check", flags @ ..] => repro_check(flags),
        ["retention-digest", path] => retention_digest(Path::new(path)),
        ["ci-changes", flags @ ..] => ci_changes(flags),
        ["trust-verify", flags @ ..] => trust_verify(flags),
        ["package", flags @ ..] => package(flags),
        ["release-manifest", flags @ ..] => release_manifest(flags),
        ["verify-package", flags @ ..] => verify_package(flags),
        ["release-check", flags @ ..] => release_check(flags),
        ["release-classify", flags @ ..] => release_classify(flags),
        ["sbom-bundle", flags @ ..] => sbom_bundle(flags),
        _ => {
            eprintln!(
                "usage: cargo xtask <layering|migrations-frozen|lint-sources|schemas|traceability>"
            );
            eprintln!("       cargo xtask build-plugins [--dev-key]");
            eprintln!(
                "       cargo xtask dist --target <triple> [--package <name>|--all-products] [--out <dir>] [--no-auditable]"
            );
            eprintln!("       cargo xtask repro-check --target <triple> [--no-auditable]");
            eprintln!("       cargo xtask retention-digest <policy-file>");
            eprintln!(
                "       cargo xtask ci-changes [--base <ref> --head <ref>|--files-file <path>] [--github-output <path>]"
            );
            eprintln!("       cargo xtask trust-verify --trusted-keys <path> --plugins-dir <dir>");
            eprintln!(
                "       cargo xtask package --version <ver> --target <triple> --bin-dir <dir> --plugins-dir <dir> --trusted-keys <path> --out <dir> [--source-date-epoch <sec>]"
            );
            eprintln!(
                "       cargo xtask release-manifest --dist-dir <dir> --version <ver> --commit <40-hex-sha>"
            );
            eprintln!(
                "       cargo xtask verify-package --dist-dir <dir> --archive <name> [--work-dir <path>]"
            );
            eprintln!(
                "       cargo xtask release-check --tag <vX.Y.Z[-(alpha|beta|rc).N]> [--dev-key] [--verify-crypto] [--require-retention] [--plugins-dir <dir>] [--retention-policy <path> --retention-sig <path>]"
            );
            eprintln!("       cargo xtask release-classify --tag <vX.Y.Z[-(alpha|beta|rc).N]>");
            eprintln!("       cargo xtask sbom-bundle --out <dir>");
            ExitCode::from(2)
        }
    }
}

fn lint_sources() -> ExitCode {
    match xtask::sources::check(&root()) {
        Ok(problems) if problems.is_empty() => {
            println!("lint-sources: no forbidden calls in product sources");
            ExitCode::SUCCESS
        }
        Ok(problems) => {
            for problem in &problems {
                eprintln!("error: {problem}");
            }
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn build_plugins(options: xtask::plugins::Options) -> ExitCode {
    match xtask::plugins::run(&root(), options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn dist(flags: &[&str]) -> ExitCode {
    let options = match xtask::dist::Options::parse(flags) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    match xtask::dist::dist_all(&root(), &options) {
        Ok(items) => {
            for built in items {
                println!("{}  {}", built.sha256, built.binary.display());
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn repro_check(flags: &[&str]) -> ExitCode {
    let options = match xtask::dist::Options::parse(flags) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    match xtask::dist::repro_check(&root(), &options) {
        Ok(sha256) => {
            println!(
                "repro-check: {} reproducible (sha256:{sha256})",
                options.target
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn retention_digest(path: &Path) -> ExitCode {
    match xtask::plugins::offline_digest(xtask::plugins::RETENTION_POLICY_DOMAIN, path) {
        Ok(digest) => {
            println!(
                "retention-digest: sign {} digest {digest} offline with the release key",
                xtask::plugins::RETENTION_POLICY_DOMAIN
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn layering() -> ExitCode {
    let root = root();
    let workspace = match xtask::layering::load(&root) {
        Ok(workspace) => workspace,
        Err(violation) => {
            eprintln!("error: {violation}");
            return ExitCode::from(1);
        }
    };
    let mut problems: Vec<String> = xtask::layering::check(&workspace)
        .iter()
        .map(ToString::to_string)
        .collect();
    match (
        xtask::migrations::migration_files(&root),
        xtask::migrations::budget(&root),
    ) {
        (Ok(files), Ok(budget)) => {
            problems.extend(xtask::migrations::check_budget(&files, budget));
            match xtask::migrations::workspace_version(&root) {
                Ok(version) => {
                    problems.extend(xtask::migrations::check_backfills(&root, &files, &version));
                }
                Err(error) => problems.push(error),
            }
        }
        (Err(error), _) | (_, Err(error)) => problems.push(error),
    }
    if let Err(error) = xtask::config_keys::budget(&root)
        .and_then(|budget| xtask::config_keys::check(&root, budget))
    {
        problems.push(error);
    }
    for problem in &problems {
        eprintln!("error: {problem}");
    }
    if problems.is_empty() {
        println!(
            "layering: {} crates checked, no violations",
            workspace.crates.len()
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn migrations_frozen() -> ExitCode {
    let root = root();
    let files = match xtask::migrations::migration_files(&root) {
        Ok(files) => files,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(1);
        }
    };
    let problems = xtask::migrations::check_frozen(&root, &files);
    for problem in &problems {
        eprintln!("error: {problem}");
    }
    if problems.is_empty() {
        println!(
            "migrations-frozen: {} backend(s) checked, no frozen migration changed",
            files.len()
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn schemas() -> ExitCode {
    match xtask::schemas::run(&root()) {
        Ok(report) => {
            for (document, set) in &report.validated {
                println!("valid: {document} ({set})");
            }
            for (document, schema) in &report.product_validated {
                println!("valid: {document} ({schema}, repository schema)");
            }
            for document in &report.product {
                println!("product schema, not validated here: {document}");
            }
            println!(
                "schemas: {} documents valid against pinned official schemas",
                report.validated.len()
            );
            ExitCode::SUCCESS
        }
        Err(failures) => {
            for failure in &failures {
                eprintln!("error: {failure}");
            }
            ExitCode::from(1)
        }
    }
}

fn traceability() -> ExitCode {
    match xtask::traceability::check(&root()) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(problems) => {
            for problem in &problems {
                eprintln!("error: {problem}");
            }
            ExitCode::from(1)
        }
    }
}

fn ci_changes(flags: &[&str]) -> ExitCode {
    match xtask::ci_changes::run_cli(&root(), flags) {
        Ok(plan) => {
            println!("{}", plan.to_json());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn trust_verify(flags: &[&str]) -> ExitCode {
    match xtask::trust_verify::run_cli(flags) {
        Ok(count) => {
            println!("trust-verify: valid ({count} active key(s), both plugin bundles verified)");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn package(flags: &[&str]) -> ExitCode {
    match xtask::package::run_cli(&root(), flags) {
        Ok(path) => {
            println!("package: wrote {}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn release_manifest(flags: &[&str]) -> ExitCode {
    match xtask::package::run_manifest_cli(flags) {
        Ok(path) => {
            println!("release-manifest: wrote {}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn verify_package(flags: &[&str]) -> ExitCode {
    match xtask::verify_package::run_cli(flags) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn release_check(flags: &[&str]) -> ExitCode {
    match xtask::release_check::run_cli(&root(), flags) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(problems) => {
            for problem in &problems {
                eprintln!("error: {problem}");
            }
            ExitCode::from(1)
        }
    }
}

fn release_classify(flags: &[&str]) -> ExitCode {
    match xtask::release_check::run_classify_cli(flags) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn sbom_bundle(flags: &[&str]) -> ExitCode {
    match xtask::sbom::run_cli(&root(), flags) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}
