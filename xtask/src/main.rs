//! `cargo xtask <task>`.

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    match task.as_str() {
        "layering" => layering(),
        _ => {
            eprintln!("usage: cargo xtask layering");
            ExitCode::from(2)
        }
    }
}

fn layering() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let workspace = match xtask::layering::load(&root) {
        Ok(workspace) => workspace,
        Err(violation) => {
            eprintln!("error: {violation}");
            return ExitCode::from(1);
        }
    };
    let violations = xtask::layering::check(&workspace);
    for violation in &violations {
        eprintln!("error: {violation}");
    }
    if violations.is_empty() {
        println!(
            "layering: {} crates checked, no violations",
            workspace.crates.len()
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
