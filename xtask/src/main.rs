//! `cargo xtask <task>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    match task.as_str() {
        "layering" => layering(),
        "migrations-frozen" => migrations_frozen(),
        _ => {
            eprintln!("usage: cargo xtask <layering|migrations-frozen>");
            ExitCode::from(2)
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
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
