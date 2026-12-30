use corro_kernel::scope::{Target, TargetKind};
use corro_kernel::{Permit, ScaAnalyze};
use corro_model::{EngagementId, UtcTimestamp};

fn main() {
    let engagement = EngagementId::parse("eng-00000000000000000000000000000000").unwrap();
    let target = Target::parse(TargetKind::Repository, "/work/app").unwrap();
    let _permit: Permit<ScaAnalyze> = Permit::new(engagement, target, UtcTimestamp::EPOCH, 1);
}
