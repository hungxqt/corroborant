//! `corro-agent`: the runtime agent. It arrives in phase P4; this
//! binary only reserves the name and the R-19 budget slot.

use std::process::ExitCode;

const NOTICE: &str =
    "corro-agent is not part of this release; the runtime agent arrives in phase P4.";

fn main() -> ExitCode {
    eprintln!("{NOTICE}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_names_the_phase() {
        assert!(NOTICE.contains("P4"));
    }
}
