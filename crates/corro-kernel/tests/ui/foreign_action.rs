use corro_kernel::Action;

enum Exfiltrate {}

impl Action for Exfiltrate {
    const NAME: &'static str = "sca.exfiltrate";
}

fn main() {}
