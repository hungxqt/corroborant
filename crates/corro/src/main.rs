//! `corro`: the Corroborant command line.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

use clap::Parser;
use corro::cli::{Cli, run};
use corro::exit::Exit;

fn main() -> ExitCode {
    // clap exits with code 2 on usage errors and 0 for --help/--version.
    let cli = Cli::parse();
    // A panic is an unexpected runtime error (exit 1), never a pass.
    let exit = catch_unwind(AssertUnwindSafe(|| run(cli))).unwrap_or(Exit::Runtime);
    ExitCode::from(exit)
}
