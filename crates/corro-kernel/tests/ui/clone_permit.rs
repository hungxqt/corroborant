use corro_kernel::{Permit, ScaAnalyze};

fn run(_permit: Permit<ScaAnalyze>) {}

fn twice(permit: Permit<ScaAnalyze>) {
    run(permit);
    run(permit);
}

fn main() {}
