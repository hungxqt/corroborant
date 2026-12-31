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
        ["build-plugins", flags @ ..] if flags.iter().all(|flag| *flag == "--dev-key") => {
            build_plugins(xtask::plugins::Options {
                dev_key: !flags.is_empty(),
            })
        }
        _ => {
            eprintln!("usage: cargo xtask <layering|migrations-frozen|lint-sources|schemas>");
            eprintln!("       cargo xtask build-plugins [--dev-key]");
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
