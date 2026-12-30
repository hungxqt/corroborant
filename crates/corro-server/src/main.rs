//! `corro-server`: the optional team server. It arrives in phase P1; this
//! binary only reserves the name and the R-19 budget slot.

use std::process::ExitCode;

const NOTICE: &str =
    "corro-server is not part of this release; the team server arrives in phase P1.";

fn main() -> ExitCode {
    eprintln!("{NOTICE}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_names_the_phase() {
        assert!(NOTICE.contains("P1"));
    }
}
