use corro_kernel::scope::{Target, TargetKind};
use corro_kernel::{Authorization, ExecutionGate, ScaAnalyze, TargetBinding};
use corro_model::{EngagementId, UtcTimestamp};

/// An audit port that records nothing: the gate only audits through a `Store`.
struct NoAudit;

async fn forge(gate: ExecutionGate, authorization: Authorization<ScaAnalyze>) {
    let engagement = EngagementId::parse("eng-00000000000000000000000000000000").unwrap();
    let binding = TargetBinding::Live(Target::parse(TargetKind::Repository, "/work/app").unwrap());
    let _permit = gate
        .admit(
            &NoAudit,
            authorization,
            &engagement,
            &binding,
            UtcTimestamp::EPOCH,
            Err(corro_kernel::RefusalReason::SandboxUnavailable),
        )
        .await;
}

fn main() {}
