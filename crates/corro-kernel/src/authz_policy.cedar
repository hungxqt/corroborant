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
        Corro::Action::"boundary.init",
        Corro::Action::"aup.accept",
        Corro::Action::"engagement.create",
        Corro::Action::"engagement.activate",
        Corro::Action::"engagement.complete",
        Corro::Action::"engagement.archive",
        Corro::Action::"engagement.read",
        Corro::Action::"scope.test",
        Corro::Action::"findings.read",
        Corro::Action::"sbom.export",
        Corro::Action::"gate.ci",
        Corro::Action::"vuln.import",
        Corro::Action::"vuln.sync",
        Corro::Action::"vuln.read",
        Corro::Action::"evidence.verify",
        Corro::Action::"evidence.anchor",
        Corro::Action::"audit.verify",
        Corro::Action::"retention.run",
        Corro::Action::"retention.load-policy"
    ],
    resource
);

// Analysts run scans and work with engagements, findings and catalogues.
permit (
    principal in Corro::Role::"analyst",
    action in [
        Corro::Action::"sca.analyze",
        Corro::Action::"engagement.create",
        Corro::Action::"engagement.activate",
        Corro::Action::"engagement.complete",
        Corro::Action::"engagement.read",
        Corro::Action::"scope.test",
        Corro::Action::"findings.read",
        Corro::Action::"sbom.export",
        Corro::Action::"gate.ci",
        Corro::Action::"vuln.import",
        Corro::Action::"vuln.sync",
        Corro::Action::"vuln.read",
        Corro::Action::"evidence.verify",
        Corro::Action::"evidence.anchor",
        Corro::Action::"audit.verify",
        Corro::Action::"aup.accept"
    ],
    resource
);

// Reviewers read and verify.
permit (
    principal in Corro::Role::"reviewer",
    action in [
        Corro::Action::"engagement.read",
        Corro::Action::"scope.test",
        Corro::Action::"findings.read",
        Corro::Action::"sbom.export",
        Corro::Action::"vuln.read",
        Corro::Action::"evidence.verify",
        Corro::Action::"audit.verify",
        Corro::Action::"aup.accept"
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
        Corro::Action::"aup.accept"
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
