use corro_kernel::{Authorization, ScaAnalyze};

fn main() {
    let _forged: Authorization<ScaAnalyze> = Authorization {
        principal: corro_model::PrincipalId::parse("prn-00000000000000000000000000000000").unwrap(),
        boundary: corro_model::BoundaryId::parse("bnd-00000000000000000000000000000000").unwrap(),
        policy_sha256: corro_model::sha256(b""),
        acceptable_use_checked: true,
        _action: std::marker::PhantomData,
    };
}
