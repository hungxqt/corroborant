// corro.authz/v1: the built-in authorisation policy of Corroborant P0.
// Principals are Corro::Principal entities whose parents are their Corro::Role
// entities; actions are Corro::Action entities named after the operation
// (for example "engagement.activate"); the resource is the Corro::Boundary.
// Every action a role may perform is listed by name: a new action is never
// granted by default. `authz_schema.cedarschema` describes these entities and
// a test validates this policy set against it.

// Administrators run every P0 action.
permit (
    principal in Corro::Role::"administrator",
    action in [
        Corro::Action::"sca.analyze",
        Corro::Action::"static.analyze",
        Corro::Action::"reachability.analyze",
        Corro::Action::"boundary.init",
        Corro::Action::"aup.accept",
        Corro::Action::"engagement.create",
        Corro::Action::"engagement.activate",
        Corro::Action::"engagement.complete",
        Corro::Action::"engagement.archive",
        Corro::Action::"engagement.read",
        Corro::Action::"scope.test",
        Corro::Action::"findings.read",
        Corro::Action::"findings.triage",
        Corro::Action::"findings.confirm",
        Corro::Action::"findings.comment",
        Corro::Action::"findings.assign",
        Corro::Action::"findings.retest",
        Corro::Action::"findings.remediate",
        Corro::Action::"sbom.export",
        Corro::Action::"gate.ci",
        Corro::Action::"vuln.import",
        Corro::Action::"vuln.sync",
        Corro::Action::"vuln.read",
        Corro::Action::"evidence.verify",
        Corro::Action::"evidence.anchor",
        Corro::Action::"audit.verify",
        Corro::Action::"retention.run",
        Corro::Action::"retention.load-policy",
        Corro::Action::"credentials.manage",
        Corro::Action::"oidc.manage",
        Corro::Action::"membership.manage",
        Corro::Action::"sync.push",
        Corro::Action::"sync.read",
        Corro::Action::"job.enqueue",
        Corro::Action::"project.create",
        Corro::Action::"project.read",
        Corro::Action::"project.scan",
        Corro::Action::"suppression.manage",
        Corro::Action::"reachability.record",
        Corro::Action::"reachability.withdraw",
        Corro::Action::"claim.propose",
        Corro::Action::"claim.verify",
        Corro::Action::"claim.confirm",
        Corro::Action::"confidence.manage",
        Corro::Action::"report.render",
        Corro::Action::"report.read",
        Corro::Action::"sla.manage",
        Corro::Action::"sla.read"
    ],
    resource
);

// Analysts run scans and work with engagements, findings and catalogues.
permit (
    principal in Corro::Role::"analyst",
    action in [
        Corro::Action::"sca.analyze",
        Corro::Action::"static.analyze",
        Corro::Action::"reachability.analyze",
        Corro::Action::"engagement.create",
        Corro::Action::"engagement.activate",
        Corro::Action::"engagement.complete",
        Corro::Action::"engagement.read",
        Corro::Action::"scope.test",
        Corro::Action::"findings.read",
        Corro::Action::"findings.triage",
        Corro::Action::"findings.comment",
        Corro::Action::"findings.assign",
        Corro::Action::"findings.retest",
        Corro::Action::"findings.remediate",
        Corro::Action::"sbom.export",
        Corro::Action::"gate.ci",
        Corro::Action::"vuln.import",
        Corro::Action::"vuln.sync",
        Corro::Action::"vuln.read",
        Corro::Action::"evidence.verify",
        Corro::Action::"evidence.anchor",
        Corro::Action::"audit.verify",
        Corro::Action::"aup.accept",
        Corro::Action::"sync.push",
        Corro::Action::"sync.read",
        Corro::Action::"job.enqueue",
        Corro::Action::"project.create",
        Corro::Action::"project.read",
        Corro::Action::"project.scan",
        Corro::Action::"reachability.record",
        Corro::Action::"claim.propose",
        Corro::Action::"report.render",
        Corro::Action::"report.read",
        Corro::Action::"sla.read"
    ],
    resource
);

// Reviewers read, triage, confirm/sign-off and verify.
permit (
    principal in Corro::Role::"reviewer",
    action in [
        Corro::Action::"engagement.read",
        Corro::Action::"scope.test",
        Corro::Action::"findings.read",
        Corro::Action::"findings.triage",
        Corro::Action::"findings.confirm",
        Corro::Action::"findings.comment",
        Corro::Action::"findings.retest",
        Corro::Action::"sbom.export",
        Corro::Action::"vuln.read",
        Corro::Action::"evidence.verify",
        Corro::Action::"audit.verify",
        Corro::Action::"aup.accept",
        Corro::Action::"sync.read",
        Corro::Action::"project.read",
        Corro::Action::"suppression.manage",
        Corro::Action::"reachability.record",
        Corro::Action::"reachability.withdraw",
        Corro::Action::"claim.verify",
        Corro::Action::"claim.confirm",
        Corro::Action::"report.read",
        Corro::Action::"sla.manage",
        Corro::Action::"sla.read"
    ],
    resource
);

// Viewers read only.
permit (
    principal in Corro::Role::"viewer",
    action in [
        Corro::Action::"engagement.read",
        Corro::Action::"findings.read",
        Corro::Action::"vuln.read",
        Corro::Action::"aup.accept",
        Corro::Action::"sync.read",
        Corro::Action::"project.read",
        Corro::Action::"report.read",
        Corro::Action::"sla.read"
    ],
    resource
);

// Machine principals with an administrator or analyst role run the exec.* actions
// that the scheduler assigned to them, and nothing else.
permit (principal, action, resource)
when {
    principal.kind == "machine" &&
    (principal in Corro::Role::"administrator" || principal in Corro::Role::"analyst") &&
    context.family == "exec" &&
    context.assigned_by_scheduler
};

forbid (principal, action, resource)
when { principal.kind == "machine" && !(context.family == "exec" && context.assigned_by_scheduler) };
