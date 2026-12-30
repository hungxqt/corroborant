# Functional Specification: Governed Security-Assessment Platform

Status: draft for design. This document states *what* the product must do and the business rules it must obey. It does not prescribe an architecture; the design phase chooses that. Numbered invariants (INV-n) are the testable business rules; they are referenced from acceptance-style statements throughout.

---

## 1. Problem and users

### 1.1 The problem

In a typical security assessment, a team runs many separate tools (dependency scanners, static analysers, secret and infrastructure-as-code checkers, dynamic web scanners, cloud-posture checkers, runtime sensors, offensive tooling), stitches the output together by hand, and then has to convince a third party — a client, an auditor, a regulator — that the result is trustworthy. Two things are usually missing: a single enforced boundary that guarantees no tool ran outside what was legally authorised, and a tamper-evident chain of custody that makes every reported claim provable after the fact.

This product brings every stage of an assessment — static analysis, software composition, offensive testing, runtime detection and response, and cloud posture — under one set of enforced, recorded rules, so that every result can be **proven, not only detected**. Every client-facing claim must be backed by sealed, reproducible evidence, and the product must say *less* when it knows less rather than overstating certainty.

The product is **local-first**: the core runs on a developer workstation (command line and editor integration) and in continuous-integration pipelines without a server. An **optional server** adds team features — shared state, multi-tenant isolation, a fleet of runtime agents, scheduled jobs, and collaboration. The implementation language is Rust, and the project is open source under a permissive licence.

### 1.2 Personas and roles

| Role | Persona | What they are trusted to do |
| --- | --- | --- |
| Administrator | Platform or team administrator | Full operational control within their isolation boundary, plus configuration and integration management |
| Analyst / Operator | Tester or security analyst | Create and run assessments, operate tooling, triage findings |
| Reviewer | QA / sign-off / separation-of-duties | View, triage, and the exclusive authority to review, verify, approve and sign off |
| Viewer | Client or internal stakeholder | Read-only access to results that have been cleared for sharing |
| Integration Manager | Owner of outbound connectors | Configure notification channels, CI hooks, trackers, SIEM export; no assessment authority |
| Deployment Operator | Person who runs the deployment | Platform-only bootstrap actions (initial setup, break-glass recovery); not an assessment actor |
| Machine actor | AI assistant, analysis engine, automation client | **Suggest-only.** May submit claims and candidate actions; may never review, verify, approve, sign off, or act on human-facing surfaces |

**INV-1 (separation of duties).** The authority to verify, approve, or sign off is never held by a machine actor, and the actor who signs off a claim is always a human distinct from the actor who proposed it. *Reason: a claim is only defensible to an outside party if an independent human stands behind it.*

### 1.3 Jobs each role needs done

- **Analyst:** define the legal and technical boundary of an engagement; run scans and offensive actions inside it; see de-duplicated findings prioritised by exploitability; triage, comment, assign and re-test; drive a clean deliverable.
- **Reviewer:** independently verify AI- or engine-proposed claims; approve high-risk offensive and response actions; sign off and gate what may leave the platform.
- **Administrator:** manage users, roles, isolation boundaries, policy, and the health of the deployment.
- **Integration Manager:** connect the platform to source hosting, CI, trackers, document destinations, chat, SIEM, and vulnerability feeds without touching assessment data.
- **Viewer:** consume reports and dashboards that have passed the publishability gate, with confidence they are backed by verified evidence.
- **Deployment Operator:** bootstrap and recover the deployment; nothing more.
- **Machine actor:** accelerate analysis by proposing claims and draft actions that a human or an independent verifier then confirms.

---

## 2. Capability catalogue

All capabilities operate inside an isolation boundary (see §3.1). Each entry gives purpose and value, actors, core rules and invariants (with their reason), lifecycle, inputs and outputs, governance and safety, and the edge cases that matter.

### C1 — Engagement: authorisation boundary (scope, window, rules of engagement)

**Purpose & value.** An *engagement* is the time-boxed, governed container that makes every other action legal. It encodes what may be touched (scope), when (authorisation window), and under what rules (rules of engagement, "RoE"). Nothing executes without one.

**Actors.** Analyst (create, configure), Administrator, Reviewer (sign-off where required).

**Core rules.**
- **INV-2 (deny wins, fail closed).** Scope is a set of in-scope and out-of-scope targets. An out-of-scope match always overrides any in-scope match. A malformed *deny* entry matches everything (denies all); a malformed *allow* entry grants nothing. *Reason: an authorisation system must err toward refusing, never toward permitting, when its own rules are ambiguous.*
- **INV-3 (no name resolution during matching).** Scope matching never performs DNS or other network resolution. *Reason: resolving at match time would let an attacker-controlled name rebind into or out of scope (rebinding / server-side request forgery).*
- **INV-4 (lifecycle gates execution).** An engagement moves through *draft → active → completed → archived* (with direct shortcuts to archived); archived is terminal. Only draft and active may execute. *Reason: a closed or archived engagement must not be a loophole for running tools.*
- **INV-5 (explicit re-test authorisation).** A re-test of previously assessed targets requires fresh, explicit execution authorisation: a bounded window and at least one permitted tool family. Blackout periods only forbid; on their own they never grant execution. *Reason: prior consent does not roll forward automatically; re-touching a system is a new authorisation event.*
- **INV-6 (window with explicit, deliberate skew).** Tools may run only inside the authorisation window. Any tolerance for clock skew at the window edges is small, explicitly configured, and applied by one consistent rule across all capabilities (see also §4, which forbids two divergent window rules). An open-ended bound is permitted only where the design states it is, deliberately. *Reason: legal authorisation is bounded in time; skew handling must be a conscious decision, not an accident of which code path runs.*
- **INV-7 (tool families and blackouts).** RoE declares an explicit, non-empty set of permitted tool families and blackout time ranges during which nothing runs. The tool family of an action is the stable prefix of its action name. *Reason: operators need coarse, legible controls over which families of tooling may run and when.*
- **INV-8 (offensive RoE is opt-in and complete).** The offensive capability is refused unless the engagement carries complete offensive RoE: a customer contact, an emergency contact, a declared risk cap, and an attestation that excluded assets were reviewed. *Reason: offensive work without named humans to stop it and a reviewed exclusion list is unacceptable.*

**Scope target kinds.** Domain (with a wildcard that matches sub-domains but not the apex), IP, CIDR (allow requires containment and matching address family; deny matches on overlap), URL (scheme + host + effective port + path-prefix, segment-aligned; query and fragment ignored), repository, container image (registry reference rules; unqualified images resolve to the default public registry), cloud account, and process (an exact opaque process identifier).

**Lifecycle.** As INV-4. Setting an engagement to the status it already has changes nothing.

**Inputs/outputs.** Inputs: scope lists, window bounds (each optionally open), RoE, offensive RoE, optional binding to a business asset. Outputs: an authorisation decision consumable by the execution gate (C2), plus audit records for every change.

**Governance & safety.** Every engagement change is audited. Enabling live reconnaissance re-confirms acceptable-use acceptance and an attestation.

**Edge cases.** Wildcard apex exclusion; IPv4-mapped IPv6 normalisation; local repository paths matched by containment with platform-correct case handling; URL path-prefix must be segment-aligned so `/apple` does not match `/applesauce`.

### C2 — Execution gate and sandboxed tool runner

**Purpose & value.** A single chokepoint that every tool invocation passes through, and a sandbox that makes tools impossible to weaponise.

**Actors.** All execution flows; enforced server-side (and locally in local-first mode).

**Core rules.**
- **INV-9 (single ordered gate).** Exactly one authorisation path exists, and it checks, in a fixed order: engagement lifecycle, then window, then scope, then RoE (tool family, then blackout). Each refusal carries a stable machine-readable reason. *Reason: one ordered chokepoint is auditable and cannot be bypassed; a fixed order makes refusal reasons deterministic.*
- **INV-10 (allow must be audited; deny audit is best-effort).** When the gate allows an action, the audit record for that action must commit or the authorisation fails. When it denies, the denial is returned regardless of whether its audit write succeeded. *Reason: a permitted action that left no trail would break provability; a denial that already stopped the action must never be blocked by a logging failure.*
- **INV-11 (argument-vector only, no shell).** Tools are invoked by explicit argument vector, never through a shell, with no interpretable metacharacters. *Reason: eliminates command injection as a class.*
- **INV-12 (fail closed when the sandbox is unavailable).** If sandboxing was requested but cannot be established, the action is refused. Sandboxing provides process isolation, system-call filtering, resource limits, and controlled network egress. *Reason: a tool that runs without its cage is more dangerous than no scan at all.*
- **INV-13 (never run without resource limits).** A worker whose sandbox cannot enforce resource limits must not claim or run tool jobs. *Reason: an unbounded tool can exhaust or destabilise the host it runs on.*

**Lifecycle.** Request → gate decision → (if allowed) sandboxed run that holds a time-limited lease → terminal outcome.

**Inputs/outputs.** Input: an action with an engagement context, target, and arguments. Output: a type-guaranteed permit or a typed refusal.

**Governance & safety.** Production/server posture is "enqueue-only": the accepting tier enqueues work and never itself constructs untrusted-tool runners. Network egress from a sandbox is restricted to exact, signed, short-lived egress permits applied by a dedicated privileged component; targets are resolved and the permit re-authorised immediately before use.

**Edge cases.** Artifact-backed scans (operating on an uploaded artifact rather than a live target) skip the scope step but keep every other check. URL targets are audited with path parameters redacted.

### C3 — Software composition analysis and SBOM

**Purpose & value.** Discover every component in a target, its known vulnerabilities, and its licences, from first-party parsers the product controls.

**Actors.** Analyst (runs), engines (produce), the platform (correlates).

**Core rules.**
- **INV-14 (owned detection).** The product parses manifests and generates SBOMs with its own parsers and matches against its own advisory store; third-party generators are opt-in, not the source of truth. *Reason: detection must not silently depend on one external vendor's coverage or availability.*
- **INV-15 (coverage disclosure — never "clean" without complete coverage).** When the product's own advisory store does not cover a target, ecosystem or distribution, the result is reported as *inconclusive*, never as clean. Missing coverage is always disclosed. *Reason: absence of a finding must never be mistaken for proof of safety.*
- **INV-16 (stable de-duplication).** Each distinct issue collapses to one unit keyed by a stable natural key (for a vulnerability: advisory + component + version). The same issue seen across re-scans updates in place rather than multiplying. *Reason: operators track one unit of work per real problem.*
- **INV-17 (disagreeing checksums are dropped).** When lock files disagree on a component's checksum, that component's checksum is withheld for every ecosystem rather than guessed. *Reason: an unverifiable integrity value is worse than none.*

**Lifecycle (pipeline).** Acquire target (sandboxed, size-bounded, manifest resolution reaches only the registry) → detect languages → generate SBOM → match vulnerabilities → prioritise risk → scan licences → derive findings.

**Inputs/outputs.** Inputs: source tree, archive, or image; optional imported SBOM. Outputs: SBOM (multiple standard formats), component inventory, vulnerability matches, licence findings, an SBOM quality score against recognised profiles (the quality score never gates a build).

**Governance & safety.** Workspace isolation and size bounds; licence evidence from test and fixture folders is treated as evidence only, not as the component's declared licence; a container image's unscanned platforms are disclosed in exports.

**Edge cases.** Unqualified image references; workspace/replacement directives that redirect a component must also redirect its checksum; per-ecosystem version comparison.

### C4 — Vulnerability intelligence (advisory catalogue and continuous monitoring)

**Purpose & value.** Keep an owned advisory catalogue current from many public feeds, and re-evaluate already-scanned inventory when advisories change — without re-running scans.

**Actors.** The platform (scheduled sync and reconciliation), Analyst (reviews resulting advisory hits).

**Core rules.**
- **INV-18 (union across sources and documents).** A vulnerability's affected packages are the union of every source and every document that describes it. One document must never silently replace another describing the same identifier. *Reason: multiple publishers each hold part of the truth; dropping any loses real affected packages.*
- **INV-19 (conservative retraction).** An omitted package may be retracted only by a document that is newer than the contribution it retracts, complete, and from the same publisher namespace and tracking identity. An unsigned or undated document, or a damaged one, retracts nothing. *Reason: removing a known-affected package is high-risk and must require strictly stronger provenance.*
- **INV-20 (stable winner with disclosure).** When alias relationships make two records compete, one deterministic winner stays current and the other is withheld but disclosed on scan results. *Reason: results must be deterministic, yet nothing is hidden outright.*
- **INV-21 (only live sources write).** A source that is disabled, archived, superseded, or whose sync run has ended may not write catalogue entries. *Reason: stale or retired feeds must not mutate current state.*
- **INV-22 (honest partial sync).** Sync status is reported as *partial*, with counts of processed, skipped, quarantined and unattached records, whenever anything was left out. *Reason: a sync that silently drops records would corrupt coverage disclosure.*
- **INV-23 (monotonic revisions).** An advisory revision only moves forward; a stale revision is rejected. *Reason: out-of-order feed delivery must not regress the catalogue.*

**Lifecycle.** Scheduler enqueues a sync per source (longest-overdue first; after a failure, retry while keeping the schedule anchored to the most recent fully or partly completed sync) → sync writes revisions under a per-source lock and a resumable checkpoint → reconciliation correlates changed advisories against stored inventory → **advisory hits** are written. An advisory hit has a deterministic identity and moves through *present → absent → retracted*.

**Inputs/outputs.** Inputs: public advisory feeds and documents (industry-standard formats). Outputs: catalogue revisions, advisory hits (records showing that an advisory applies to an asset), and optionally projected findings.

**Governance & safety.** Advisory-hit evidence is kept separate from the finding workflow so a feed change never silently rewrites triage state. Catalogue text is stored with strict validity limits (no NUL, valid encoding, bounded length) and control characters are stripped from printed output.

**Edge cases.** One publisher issuing one document per release; alias splits across connected groups; ecosystem-specific version ordering including local-build ordering rules.

### C5 — Reachability analysis and proofs

**Purpose & value.** Separate vulnerabilities that are actually reachable in the code from those in dead or unused paths, so remediation effort goes where it matters — and record the reasoning as verifiable evidence.

**Actors.** Engines (propose), independent verifier identities (seal), the platform (supersede).

**Core rules.**
- **INV-24 (no negative verdict without complete evidence).** A "not reachable" verdict — which downgrades urgency and can produce a VEX "not affected" statement a customer relies on — requires complete evidence: dependency edges, complete lock files, and full source coverage. A partial scan (unreadable or skipped directory, resource bound reached, unresolved module) yields no negative verdict. *Reason: wrongly ruling out a real vulnerability is the single worst error the product can make.*
- **INV-25 (nothing minted without coverage).** When analysis cannot complete (for example a failed build), no new verdict is issued and the earlier, weaker claim remains in force, so the product never emits an unfounded "not reachable". *Reason: silence is safer than an unsupported negative.*
- **INV-26 (tighten-only, never downgrade).** Supersession is append-only; a stronger prior result is never downgraded by a weaker analysis. Some analyses are tighten-only: their negatives never authorise suppression. *Reason: evidence strength must be monotonic so cheap analysis cannot erase expensive proof.*
- **INV-27 (self-withdrawal with trail).** A later scan that can no longer support its own earlier negative verdict withdraws that verdict, with an audit trail. *Reason: the product must retract its own claims when evidence disappears.*
- **INV-28 (ecosystem-bounded).** A call-graph analysis judges only the ecosystem it understands; it stays silent on others. *Reason: a tool must not opine where it has no visibility.*
- **INV-29 (mentions block a single package).** When a package is named by a command, a configuration setting, a document, or a stylesheet, no negative verdict is issued for that one package. *Reason: such references are weak evidence the package may be used, enough to withhold a "not used" claim.*

**Lifecycle.** Resolve dependency graph → compute a cache key that covers every input able to change the verdict (a key missing any such input is neither read nor stored) → run analyser in a sandboxed helper → propose a claim under a reserved machine identity → an independent engine verifier seals a verdict → append a superseding record that names both the old and the new claim.

**Inputs/outputs.** Outputs include an explicit *undecided* result with machine-readable reasons (e.g. unresolved receiver type, unqualified call) carried through every export.

**Edge cases.** Import-level versus call-graph tiers; coverage gaps from resource bounds; cache keys must never serve a stale negative.

### C6 — First-party code scanning (static analysis, secrets, infrastructure-as-code)

**Purpose & value.** Find issues in the team's own code and configuration deterministically, with precision favoured over recall.

**Actors.** Analyst, CI pipelines, engines.

**Core rules.**
- **INV-30 (deterministic, precision-first rules).** Rules are deterministic; values that are computed at run time or filled in from templates count as unknown, and only an unsafe value written out literally raises a finding. *Reason: a static gate that cries wolf is ignored; false positives cost more than they are worth here.*
- **INV-31 (secrets never surface in the clear).** A detected secret is redacted before storage and never appears in logs, evidence, or reports; only a fingerprint is retained. Secret values are never sent to an AI assistant. The author of a leaked secret is named only when history scanning is explicitly enabled. *Reason: the tool must not become the next place a secret leaks.*
- **INV-32 (keep-and-flag suppression).** Accepting or suppressing a finding (via an ignore file, an in-scan VEX statement, or AI-assisted acceptance) exempts it only from the build-fail gate. The finding stays in the results, in storage and in the evidence chain. *Reason: a chain-of-custody tool never deletes; it records the decision to accept.*

**Lifecycle.** Deterministic walk of the tree in a stable order → rule evaluation → findings and gated claims.

**Inputs/outputs.** Covers static analysis (single-line and bounded multi-line patterns), secret detection (keyword prefilter, patterns, entropy), and infrastructure-as-code across the common formats (container, orchestration, templating, cloud templates). Third-party scanner output ingested in standard formats flows through the same governance path.

**Edge cases.** Repeated identity keys in a configuration render coverage partial; a renderer that cannot start makes coverage partial with one recorded reason; large files over a size bound are skipped and disclosed.

### C7 — Projects and code-quality history

**Purpose & value.** A long-lived, per-repository identity that tracks code-quality trend independently of any single engagement.

**Actors.** Analyst, CI, Reviewer (publishing summaries).

**Core rules.**
- **INV-33 (a project is independent of an engagement).** A project is its own long-lived quality identity and must not borrow an engagement as a hidden context (see §4). *Reason: quality history outlives any one time-boxed assessment and must not be entangled with offensive authorisation.*
- **INV-34 (credential-free source binding).** A git source binding uses HTTPS, has a host, carries no embedded credentials, and restricts refs to a safe pattern. *Reason: source bindings must not smuggle secrets or fetch over untrusted transports.*
- **INV-35 (quality gate never passes on incomplete evidence).** A quality gate reports *incomplete* — never *pass* — when analysis was capped, a file was skipped, a scanner was disabled on the pushing runner, or a required analysis helper was missing. A changed-lines-only result is kept as partial history and is never treated as a full baseline. *Reason: a green gate must mean the checks actually ran.*
- **INV-36 (restricted source text stays server-side).** File text the code view does not show (for example environment files) is never returned by diff or measure routes. *Reason: convenience endpoints must not become an exfiltration path for secrets.*

**Lifecycle.** Project (slug identity, per-language quality profiles and gate) → immutable analysis snapshots → measures, issues, hotspots, ratings; branch-scoped throughout. A project with no prior inventory is not treated as a first analysis by mistake.

**Inputs/outputs.** Inputs: source (local, archive, or git), branch, optional base for change analysis. Outputs: ratings (graded), measures, issue lists with counts by type, gate outcome, and gap disclosures for omitted results.

**Edge cases.** Branch scope on every view; a finding location opens the retained source line; object-store source retention never silently falls back to the filesystem.

### C8 — Findings and triage

**Purpose & value.** One de-duplicated, trackable unit of work per real issue, with a full triage workflow.

**Actors.** Analyst (triage, comment, assign, re-test), Reviewer (confirm/sign-off), machine actors (propose only).

**Core rules.**
- **INV-37 (stable identity).** A finding's identity is stable per (engagement, de-duplication key); re-scans update it in place. Optimistic concurrency detects conflicting edits. *Reason: a stable identity lets humans and trackers follow one issue over time.*
- **INV-38 (explicit state graph).** Finding status moves along an explicit, documented state graph (see R-3 in §4). Leaving a terminal status (remediated or accepted-as-not-a-problem) for a live one increments a reopen counter that drives paging. *Reason: an explicit graph makes transitions reviewable and reopen semantics reliable.*
- **INV-39 (confirmation gate to confirm or publish).** A finding that was AI- or machine-proposed, and any exploitation finding, may be confirmed or published only after reaching the proof threshold (an independently verified minimum confidence). Kinds that exist only for display of imported data, and unrecognised kinds, are always refused. **Every path that shows findings to a client applies this confirmation gate and no other.** *Reason: an unproven claim must never reach a deliverable.*
- **INV-40 (re-test passes the same gate).** Recording a re-test outcome that confirms a finding must pass the same confirmation gate as the first confirmation; there is no bypass path (see §4). *Reason: a re-test must be at least as rigorous as the first test, never a back door to "confirmed".*
- **INV-41 (bounded, human-only mentions).** Comment mentions are limited to a bounded number of active, view-capable human users; machine actors cannot be mentioned. The comment, its mention relations, and the resulting notification records commit together. *Reason: mentions drive human attention and must be atomic and spam-resistant.*

**Lifecycle.** Finding kinds span dependency, reconnaissance, exploitation, manual, static-analysis, secret, misconfiguration, cloud-posture, dynamic, runtime-threat, hypothesis, and quality/reliability. Each finding carries a class (actionable third-party, actionable first-party, or informational historical that is never counted in totals). Re-test outcomes are remediated, reproduced, or not reproduced, and re-test records are append-only.

**Inputs/outputs.** Inputs: triage actions, comments, assignments, re-tests. Outputs: a prioritised, de-duplicated finding set; priority derives from impact, reachability, known-exploited status, and class, bounded to a floor so no single factor collapses urgency to zero.

**Edge cases.** Not reproduced must not be conflated with "false positive" (see §4); informational-historical findings excluded from totals; reopen counter correctness across terminal transitions.

### C9 — Bounded AI assistance (claims and verdicts)

**Purpose & value.** Let AI and engines accelerate analysis without ever carrying authority. Their output is always a proposal.

**Actors.** Machine actors (propose), independent verifiers (engine or human) (confirm), the platform.

**Core rules.**
- **INV-42 (propose → verify → confirm).** Every AI/engine claim starts as a proposal. It becomes confirmed only through a sealed verdict from a *distinct* verifier that meets the confidence bar, or (for ungated kinds) through explicit human acceptance. *Reason: AI help must never become AI authority.*
- **INV-43 (never self-confirm).** A proposer can never verify or confirm its own claim; verifier and proposer identities must differ. *Reason: independence is the whole point of verification.*
- **INV-44 (deterministic proof is high but not certain).** A deterministic proof is scored high yet deliberately below certainty, because the underlying analysis is over-approximate. *Reason: even a proof carries modelling assumptions and must not masquerade as absolute truth.*
- **INV-45 (claims are a closed, validated set).** Claim payloads are a closed, typed set, strictly decoded and canonicalised at construction. *Reason: free-form claims cannot be reasoned about or verified.*

**Lifecycle.** *Proposed → confirmed | refuted*. Only a proposed claim accepts a verdict or acceptance. Claims that can change a finding's standing or a client-facing statement (reachability, static and dynamic analysis results, threat assessments, severity changes, reviews of other claims, VEX justifications) need a verdict; descriptive claims (risk summaries, correlation notes, investigation notes) need human acceptance.

**Inputs/outputs.** Input: a typed claim and context. Output: a confirmed/refuted claim and a sealed verdict (verifier identity, score, bounded rationale). A result is publishable only when confirmed and, for gated kinds, at or above the bar.

**Edge cases.** Reserved machine identities for deterministic proofs; per-tier distinct proposer and verifier.

### C10 — Evidence custody and attestation

**Purpose & value.** A tamper-evident chain of custody that can be shown to a client and that gates the report.

**Actors.** Every writer seals through the evidence service; readers and reports verify.

**Core rules.**
- **INV-46 (per-engagement single-successor hash chain).** Each engagement has an append-only chain of sealed evidence links; each link binds the previous link's hash. Concurrent writers re-read the head and re-chain so every link keeps exactly one successor; a failed head read fails the seal and never forks with an empty predecessor. *Reason: a strictly ordered, hash-linked chain is what makes tampering detectable.*
- **INV-47 (verify on read; a report refuses an unverified chain).** Reading or reporting verifies the chain. On a mismatch the result is marked not-intact, a tamper record is appended to the audit log, and a mandatory, un-mutable notification fires. A report must refuse to proceed on a broken chain. *Reason: a deliverable built on a broken chain is worthless and dangerous.*
- **INV-48 (tail-truncation detection).** Deleting the newest links is detected because externally anchored heads must still be present in the chain. *Reason: the most tempting tampering is to drop the last few links.*
- **INV-49 (attest only an intact chain).** Only an intact, non-empty head is signed and anchored with a trusted timestamp. *Reason: a signature over a broken chain would launder corruption.*
- **INV-50 (idempotent, content-addressed sealing).** Artifacts are content-addressed; sealing is idempotent per reserved identity or per idempotency key, with defined semantics for whether redelivered content must match exactly. *Reason: at-least-once delivery must not fork or duplicate the chain.*

**Lifecycle.** Seal → (best-effort, bounded) anchor with a trusted timestamp → verify on every read/report. Export moves a chain verbatim; import re-verifies it and accepts it only into an engagement with no chain yet.

**Inputs/outputs.** Inputs: content to seal (with a detected content type and capture time). Outputs: sealed links, a signed and timestamped head, verification status. Reads are scoped to links sealed on this instance, never to imported ones.

**Edge cases.** Head contention under concurrency; deferred anchoring after commit; timestamp authority unreachable (verification pending, not failed).

### C11 — Audit trail

**Purpose & value.** Make every action attributable after the fact.

**Core rules.**
- **INV-51 (append-only, hash-chained, attributable).** The audit log is append-only and hash-chained per isolation boundary, and every recorded action is attributable to an actor. *Reason: an alterable or anonymous log cannot support provability.*
- **INV-52 (audit writes last in a transaction).** Within a bound transaction, the audit append is the last statement. *Reason: audit must reflect only state that actually committed.*

**Governance & safety.** The design must avoid a single deployment-wide audit serialization bottleneck (see §4); per-boundary chaining is preferred.

### C12 — Reports and exports

**Purpose & value.** The client deliverable, produced deterministically from stored data.

**Core rules.**
- **INV-53 (rendered only from stored records; no AI in report generation).** Reports are rendered from stored records through a safe templating subset, and report generation never calls an AI model. *Reason: deliverables must be reproducible and not subject to model drift.*
- **INV-54 (only publishable, only verified).** A report includes only publishable findings (INV-39) and only after evidence verification succeeds; exhibits come only from links sealed on this instance. *Reason: the deliverable is the final enforcement point of the publishability gate.*

**Inputs/outputs.** Exports in recognised interchange formats for findings, VEX, and SBOM (multiple standards). Localisation of locale and time zone is supported.

### C13 — Re-test campaigns (snapshots, deltas, sign-off)

**Purpose & value.** Prove remediation across repeated tests of the same target over time.

**Actors.** Analyst, Reviewer (sign-off).

**Core rules.**
- **INV-55 (re-test vs re-scan distinction).** Testing again after a fix creates a new engagement within the campaign; repeating a scan inside one engagement only records an additional snapshot for it. *Reason: the two have different authorisation and comparison semantics and must not be conflated.*
- **INV-56 (immutable sealed snapshots).** Snapshots are immutable and hashed; their content is computed from server-stored scan runs, with callers sending only identifiers. *Reason: a comparison is only trustworthy if its inputs cannot be edited after the fact.*
- **INV-57 (missing coverage never implies "fixed").** A finding counts as fixed only when both sides of a comparison have complete, comparable coverage; coverage that is absent, failed, excluded or of unknown origin never supports that claim. Only snapshots that follow one another within the same campaign can assign lifecycle states; any other pair is compared for information only and never changes finding or SLA state. *Reason: "fixed" is a strong claim that requires comparable, complete coverage on both sides.*
- **INV-58 (sealed sign-off, superseded on reopen).** A sign-off record is sealed once and superseded if the campaign reopens; reports derive only from that record. High/critical cohorts that may be overridden need an explicit reason for the whole cohort, and incomplete-verification cohorts cannot be overridden. *Reason: sign-off is a formal, auditable decision, not an editable summary.*

**Lifecycle.** Campaign *open → completed → (reopen) → archived* with optimistic concurrency. Snapshot *final | replaced*, with coverage recorded per dimension as complete, partial or unknown, each with a reason code. A comparison classifies each finding as appeared, persisting, absent-equal-coverage, not-compared, recurred, or to-review; "fixed" rests on one of two grounds (absence under equal coverage, or confirmation by re-test). Sign-off record *drafting → in-force → replaced*.

**Edge cases.** A large cohort is summarised by its hash, its size and its earliest expiry; plans that repair links between assessments are append-only and are never executed automatically.

### C14 — Scan runs and provenance (coverage disclosure)

**Purpose & value.** Record exactly what was scanned, by which producer, with a sealed manifest, so coverage can be proven.

**Core rules.**
- **INV-59 (sealed, hashed manifests).** Each scan run has one producer manifest per producer and a run manifest, each hashed over a canonical, deterministically ordered representation. Duplicate producers or disagreeing stored hashes are rejected. *Reason: provenance must be tamper-evident and reproducible.*
- **INV-60 (complete coverage is narrowly defined).** Only a run that this product executed itself, that succeeded and was sealed, and whose producers all finished green, cover the authoritative finding kinds and engines, have only succeeded stages, and whose recomputed hash matches, counts as complete coverage. *Reason: "we scanned everything" is the precondition for every negative claim and must be hard to assert.*

### C15 — SLA and remediation governance

**Purpose & value.** Assign due dates by risk and hold the line on them.

**Core rules.**
- **INV-61 (deterministic, bounded score and tier).** A finding's SLA score is a deterministic function of severity, exploitability (known-exploited and prediction bands), threat intelligence, exposure, asset criticality, remediation-difficulty allowance, and reachability, clamped to a bounded range and mapped to a tier with fixed thresholds. *Reason: due dates must be reproducible and defensible, not ad hoc.*
- **INV-62 (overrides only escalate).** Overrides run in a fixed order; any override that would reduce urgency is dropped. Only escalation or an explicit, governed exception route is accepted. *Reason: urgency may only rise automatically; lowering it must be a deliberate, recorded exception.*
- **INV-63 (a promised deadline never moves later).** When an assessment continues across tiers or re-tests, windows are rebased onto the original anchor and the earlier of the new and previous deadlines wins. *Reason: a commitment already made to a client cannot be quietly extended.*
- **INV-64 (accepted risk is governed and self-expiring).** Accepted risk requires a reason, a compensating control, a named human, and a future expiry; an expired acceptance fails safe to open without needing a scheduler. Machine actors cannot accept risk. *Reason: risk acceptance is a human accountability decision with a shelf life.*

**Lifecycle.** Remediation lifecycle *open → being-fixed → fixed → risk-accepted*, independent of triage status. An acceptance whose expiry date has passed counts as open.

### C16 — Offensive operations (reconnaissance, dynamic scanning, exploitation chains, adversary emulation)

**Purpose & value.** Governed red-team work — the full offensive set — under strict authorisation, so exploitation and emulation can be run safely and provably.

**Actors.** Analyst (plan, run), Reviewer and a second distinct human (approve), the platform (seal, halt).

**Core rules.**
- **INV-65 (techniques come from an allowlist).** Offensive techniques are listed in a technique allowlist; a technique that is absent is refused. The allowlist and its human-readable policy document must not diverge. *Reason: offensive capability must be explicitly enumerated and governed, never open-ended.*
- **INV-66 (risk class is mechanical and conservative).** Each technique's risk class follows mechanically from its disruption and reversibility; a class lower than the two factors imply is rejected. Prohibited is set deliberately and carries no approval route. *Reason: risk classification must be consistent and impossible to understate.*
- **INV-67 (approval scales with risk; high risk needs two distinct humans).** Low risk is automatic, medium needs one approval, high needs dual approval by two distinct humans. Approvals bind to exactly one technique and one exact target, are human-only, de-duplicated by normalised identity, and single-use. *Reason: the blast radius of an action sets how many independent humans must consent.*
- **INV-68 (reversibility is declared).** A state-changing technique must declare cleanup steps and a verification; a read-only technique must declare none. *Reason: anything that changes a target must be undoable and checkable.*
- **INV-69 (risk cap only narrows).** An engagement's offensive risk cap only narrows what is permitted; a missing or unrecognised cap permits no technique. *Reason: the engagement is the outer bound and must never widen a technique's own class.*
- **INV-70 (seal approval evidence before granting).** Authorisation seals its approval evidence before granting; a failed seal is a refusal. Every refusal is audited with a reason, and sealed evidence and audit records keep no private target values. *Reason: the authorisation itself must be provable, and governance records must not leak target secrets.*
- **INV-71 (nothing clears production without external counsel review).** Clearing a technique for production requires a recorded external legal review; absent that, no technique is cleared for production. *Reason: production offensive action carries legal exposure that only counsel can clear.*
- **INV-72 (probes target names in scope, not bare addresses).** A verifier probe whose target is a bare IP address is refused at proposal; probes bind to an in-scope name and probe only the authorised origin. *Reason: it prevents probing an unintended host and keeps evidence tied to the authorised target.*
- **INV-73 (ordered authorisation, cheapest refusal first).** The offensive authorisation checks run in a fixed order — allowlist, prohibited class, non-empty target, complete RoE, window (no skew on this path unless the design states one rule for all), risk cap, approvals, seal, audit — so the most absolute refusal comes first. *Reason: deterministic, legible refusals and least wasted work.*

**Lifecycle (exploitation chain).** *planned → running → awaiting-verification → (next step | succeeded)*, plus *failed*, *halted*, *restored*. A step with no evidence fails the chain. Advancing requires a distinct verifier at or above the bar. Cleanup runs executed state-changing steps in reverse. Chains run as a target-free rehearsal by default, and simulated/rehearsal execution must be clearly labelled as such, never presented as real capability (see §4).

**Governance & safety.** Dynamic (web) scanning: an active scan is the most intrusive approval class, binds to the hashed configuration, is single-use, and is refused in production composition; a helper asks the parent to authorise each request over a separate channel and probes only the origin where the crawl began; each proof is redacted and then sealed on its own, and a verifier re-derives each predicate from the sealed record rather than replaying the request. Policy evidence records uncertainty (states such as contradictory, invalid, cannot-be-evaluated) rather than collapsing it to "supported".

**Kill switch.** A kill switch halts offensive work, agent runs, and response actions within a short, bounded deadline, reports partial failure honestly, and supports a governed resume (see R-7).

### C17 — Fleet agents and rollouts

**Purpose & value.** A fleet of runtime agents gives inventory, coverage, detection, and governed response across an estate.

**Core rules.**
- **INV-75 (enrol once, then mutual TLS).** An agent enrols with a one-time token and thereafter authenticates with a client certificate; revocation is supported. *Reason: a long-lived shared secret on every host is unacceptable.*
- **INV-76 (signed, canonical messages).** Telemetry batches, response commands, and update manifests are signed and canonical. *Reason: estate control traffic must be unforgeable.*
- **INV-77 (updates are staged and only move forward).** A rollout is never offered to the whole fleet unconditionally and never moves an agent back to an older version. Every decision fails toward "do not offer" and carries a reason; promotion requires a canary group first; a pause requires a reason; an operator places each agent in its group, and agents cannot choose their own group. Self-update verifies a signed release; a new signing key is introduced through a release that the current key signs. *Reason: a bad or malicious update pushed fleet-wide is catastrophic; conservative, reasoned, staged rollout contains it.*

**Inputs/outputs.** Inputs: enrolment, heartbeats, rollout plans (target version, canary groups, promote/pause). Outputs: host and cluster inventory, coverage, detections, update offers, a version floor that rejects stale agents.

### C18 — Runtime detection, correlation, and incidents

**Purpose & value.** Turn runtime signals into correlated, event-sourced incidents that are themselves evidence.

**Core rules.**
- **INV-78 (detections join the evidence chain).** Detections produced by the product's own rules (process, file, network, privilege) enter the evidence chain like any other result. *Reason: to stay provable, runtime output must enter the same custody model as everything else.*
- **INV-79 (deterministic, replayable correlation).** Correlation de-duplicates signals by identity, orders them deterministically by time then identity, groups by asset and entity, and starts a new session after a time gap; a "storm" past a cap is noted once. Incident identity and output order are deterministic. *Reason: the same inputs must always produce the same incidents, so results are reproducible and comparable.*
- **INV-80 (every retained detection is correlated eventually).** Every retained detection reaches correlation eventually; a single bad or late detection is correlated without its timeline and counted, never allowed to block an engagement's correlation. Each correlation step commits together with its audit record. *Reason: liveness — no poison-pill detection may stall the pipeline — and atomicity of state with its trail.*

**Lifecycle (incident).** Event-sourced, with state, disposition, and risk tracked separately. States follow the usual incident-handling phases (reported, acknowledged, under investigation, contained, eradicated, recovered, closed, with reopening allowed) along an explicit transition graph; dispositions include true/benign/false positive, duplicate, test. Backdated events are rejected.

### C19 — Governed response

**Purpose & value.** Contain, isolate, or quarantine at runtime, safely and reversibly.

**Core rules.**
- **INV-81 (every action has a mandatory reversal).** Each response action (cut a host off the network, move a file into quarantine, terminate a process) carries a mandatory typed reversal and a blast radius/reversibility that matches an immutable catalogue. Commands are argument-vector only. *Reason: automated containment must always be undoable.*
- **INV-82 ("applied" is not "verified").** A command reported as applied is not the same as verified-succeeded; verified-succeeded is reachable only after independent verification. Ambiguous outcomes lead to rollback or a manual-intervention state. Every attempt is journaled with an idempotency key. *Reason: acting without confirming the effect is how automation causes outages.*
- **INV-83 (halt through a separate authority).** A response halt is advanced through a dedicated, separate authority and fence, under conditions that make it monotonic and replay-safe. *Reason: the stop button must work even when the acting path is compromised or stuck.*

**Lifecycle.** Agent commands *queued → accepted → executing → (completed | failed | declined | withdrawn | timed-out)*; an agent that will not run a command records that it declined. A response procedure runs from proposal through verification to completion or rollback.

### C20 — Cloud security posture

**Purpose & value.** Assess cloud configuration and drift between declared infrastructure and live state across major cloud providers.

**Core rules.**
- **INV-84 (read-only, allowlisted, per-operation authorised).** Cloud posture uses only read-only, allowlisted operations, each authorised individually by the parent against the allowlist. Credentials are passed to the sandboxed helper out of band (not on the command line or in the environment). *Reason: posture assessment must never mutate a cloud account and must never leak credentials to tool arguments.*

### C21 — Notifications

**Purpose & value.** Tell the right human the right thing, reliably and exactly once.

**Core rules.**
- **INV-85 (event and outbox in the producer's transaction).** A notification event and its outbox row are written in the same transaction as the state change that produced them; the append fails outside a bound transaction, and an idempotency key derived from the producing change makes it idempotent. Records predating a boundary's activation of notifications are dropped so enabling the feature never replays history. *Reason: notifications must be atomic with the fact they describe and must not storm on enablement.*
- **INV-86 (the custody-break alert is mandatory and un-mutable).** The custody-break notification is critical, mandatory, and cannot be muted. *Reason: silent tampering is the one thing an operator must always learn about.*

**Inputs/outputs.** Channels: email, chat tools, and signed webhooks. Templates use a safe subset with localisation. Event schemas are versioned public contracts.

### C22 — Ticketing and document publishing (remote-write journal)

**Purpose & value.** Push findings to trackers and reports to document destinations without ever duplicating an uncertain remote write.

**Core rules.**
- **INV-87 (no remote write is sent again while its result is unknown).** Every remote write is driven by a durable remote-write journal entry: *queued → sending → (confirmed | rejected | unknown)*, where an ambiguous result or an expired lease yields *unknown*. An unknown entry is resolved only by searching the provider for a unique marker: zero matches returns it to queued, exactly one confirms it, several leave it unknown. *Reason: blindly retrying a write whose outcome is unknown creates duplicates or corruption.*
- **INV-88 (publishing requires review authority and canonical destinations).** Publishing a document requires review authority; destination URLs are canonical HTTPS with no credentials, query, or fragment. *Reason: deliverables leave the trust boundary and need sign-off and safe addressing.*

**Inputs/outputs.** Trackers and document/object-store destinations via adapters; schedules handle daylight-saving transitions deterministically.

### C23 — Identity, authorisation, and acceptable use

**Purpose & value.** Decide who may act and what they may do, through one decision.

**Core rules.**
- **INV-89 (one ordered authorisation decision).** A single decision function evaluates, in a fixed order where each step can only remove access: authenticated, known credential kind, bootstrap only if the actor is the deployment operator, single-sign-on requirement satisfied, membership if required, recovery-only credentials limited to a closed allowlist, platform-only actions require bootstrap, and finally the role holds the permission. *Reason: one ordered chokepoint is auditable and cannot be partially bypassed.*
- **INV-90 (stored credentials are hashes; rotation is revocation).** Per-user keys are stored only as hashes; rotating a key revokes the old one. Federated identity is accepted only on an exact issuer-and-subject match linked by an administrator, and provider claims never create users or assign roles. *Reason: the platform must not be able to replay a stored credential, and federation must not auto-provision privilege.*
- **INV-91 (acceptable-use acceptance is per responsible party).** Acceptable-use acceptance is recorded per operator (and per isolation boundary), not once for the whole deployment (see §4). Protected actions are refused until the version in force has been accepted; an acceptance counts only for that exact version. *Reason: the human who assumes legal responsibility must personally accept, not inherit someone else's click.*

**Governance & safety.** Non-canonical request paths are rejected before authentication; a cross-boundary or missing engagement reference returns not-found before any child resource is touched.

### C24 — Data governance (legal hold, export, erasure)

**Purpose & value.** Meet privacy and retention obligations without breaking provability.

**Core rules.**
- **INV-92 (hold blocks erasure; erasure never touches evidence).** A legal hold blocks retention expiry and erasure, and a hold-checker error blocks deletion (fail closed). Erasure removes only the derived projection of personal data, never the sealed evidence or audit chains, and every step is audited. *Reason: the right to erasure must be honoured without destroying the tamper-evident record that makes assessments provable.*

### C25 — Command line and continuous-integration gate

**Purpose & value.** Shift assessment left: the same pipeline runs on a workstation and in CI, locally, with no server required.

**Core rules.**
- **INV-93 (local and server run the same pipeline).** The command-line and CI path uses the same analysis pipeline and governance rules as the server, so results do not depend on where they ran. *Reason: local-first must not mean a weaker or divergent code path.*
- **INV-94 (exit codes are a stable CI contract).** Exit codes form a stable contract (success, findings-over-threshold, usage error, incomplete-coverage), and an incomplete gate is distinguishable from a clean pass. *Reason: pipelines depend on exit codes; an incomplete scan must not read as green.*

**Inputs/outputs.** Inputs: repository or artifact, thresholds, a "complete coverage required" option. Outputs: standard machine-readable findings formats and exit codes; helper output beyond a size bound is treated as an incomplete result.

---

## 3. Cross-cutting business requirements

**INV-95 (tenancy and isolation).** When the optional server runs in multi-party mode, every stored row belongs to exactly one isolation boundary, isolation is enforced at the datastore layer (not only in application code), and an unbound or empty boundary reads nothing (deny). Cross-boundary operations are explicit, one boundary at a time. In single-user local mode the boundary collapses to one, but the same isolation rules still hold. *Reason: data from different clients or teams must never leak across the boundary, and the enforcement must survive application bugs.*

**INV-96 (authorisation and approvals are ordered and type-enforced).** Authorisation and approval decisions run through single, ordered chokepoints (INV-9, INV-73, INV-89), and the permit to execute is carried in a type that cannot be constructed without having passed the checks, so an action without a permit cannot reach execution. A refusal is an error, never a value a caller can mistake for permission. *Reason: governance that depends on callers remembering to check is governance that eventually fails open.*

**INV-97 (evidence and provenance).** Every state-changing or client-facing result is backed by sealed evidence and recorded provenance (what was run, by whom, against what, with which inputs). *Reason: being able to prove every result is the product's main purpose.*

**INV-98 (auditability).** Every action is attributable in an append-only, tamper-evident log (INV-51, INV-52). *Reason: an action nobody can account for cannot be part of a defensible assessment.*

**INV-99 (determinism and stable identity).** Results that are compared, hashed, de-duplicated, or shown to clients are deterministic: given the same inputs, the same output and the same stable identifiers are produced, independent of host, platform, locale, or run order. Canonical encodings (ordering, normalisation, time and duration formatting) are chosen deliberately from portable, documented standards rather than inherited from any language runtime's defaults (see §4). *Reason: reproducibility is what lets a third party re-verify a result, and portability keeps stored identities stable across implementations and time.*

**INV-100 (coverage disclosure).** The product never claims a target is clean, safe, not-affected, or fixed without complete, comparable coverage (INV-15, INV-24, INV-57, INV-60). Partial coverage is always disclosed with reasons. *Reason: an overstated negative is the most damaging error a security tool can make.*

**INV-101 (AI-assisted claims need independent verification).** Any claim originating from an AI assistant or automated engine is a proposal until independently verified or accepted by a distinct party (INV-42, INV-43), and report generation never calls an AI model (INV-53). *Reason: automation accelerates work but cannot vouch for itself.*

**INV-102 (scope and time-window enforcement).** No tool, probe, or action executes outside the engagement's scope and authorisation window, enforced at one server-side gate (INV-2, INV-6, INV-9). *Reason: every execution must be legally authorised, with no exceptions path.*

**INV-103 (offensive-action authorisation).** Offensive and state-changing actions require an allowlist entry, complete RoE, approvals from distinct humans scaled to risk, sealed approval evidence before the action, and a working halt (INV-65–INV-73, C19). *Reason: these actions carry the highest real-world and legal risk and need the strongest controls.*

**INV-104 (retention and privacy).** Data has a retention policy; personal data can be erased on request without destroying evidence or audit chains; legal holds override expiry and fail closed (INV-92). Secrets and private target values never enter logs, evidence, or reports in the clear (INV-31, INV-70). *Reason: privacy obligations and chain-of-custody obligations must both be met.*

**INV-105 (at-least-once work is idempotent).** All asynchronous and distributed work is idempotent: deterministic identities, idempotency keys, fenced terminal writes, and remote-write journal entries ensure that retries and redeliveries never duplicate or corrupt state (INV-50, INV-87). *Reason: a correct distributed system must assume every message can arrive more than once.*

---

## 4. Design requirements and anti-requirements

Each requirement states a design constraint; each anti-requirement names a design the product must not adopt.

- **R-1 (one governance model).** There must be exactly one governance vocabulary and model spanning engagement rules, offensive approvals, AI/agent approvals, and response approvals. **Anti-requirement:** do not ship multiple overlapping approval schemes and two different authorisation-window rules that an operator must reconcile by hand.
- **R-2 (one risk vocabulary).** There must be one coherent severity/risk/criticality vocabulary mapped consistently across findings, SLA, assets, and incidents. **Anti-requirement:** do not maintain several parallel severity and criticality scales with ad-hoc conversions.
- **R-3 (explicit finding state graph).** Finding status must follow an explicit, documented transition graph (INV-38). **Anti-requirement:** do not allow any status to follow any status.
- **R-4 (re-test parity).** A re-test that confirms a finding must pass the same confirmation gate as the first confirmation (INV-40). **Anti-requirement:** no code path may set a finding to confirmed while skipping the confirmation gate.
- **R-5 (distinct not-reproduced outcome).** A not-reproduced re-test outcome must be a distinct state and must not be silently equated with "false positive". *They mean different things to a client.*
- **R-6 (per-operator acceptable use).** Acceptable-use acceptance is per responsible operator and per boundary (INV-91). **Anti-requirement:** one person's acceptance must not unlock the deployment for everyone.
- **R-7 (resumable, governed halt).** The kill switch and response halt must support a governed, audited resume. **Anti-requirement:** clearing a halt must never require a redeployment.
- **R-8 (projects do not borrow engagements).** Project and host analyses must have first-class contexts of their own and must never be modelled as engagements. *Keeping them separate avoids a confusing coupling and keeps offensive authorisation apart from quality history.*
- **R-9 (fair work distribution).** Queued work must be claimed fairly across boundaries, with no boundary able to starve others. **Anti-requirement:** claim order must not depend on boundary identifiers.
- **R-10 (no global audit bottleneck).** Audit appends must not be serialised by a single deployment-wide lock; per-boundary chaining is required (INV-51).
- **R-11 (incremental, checkpointed verification).** Evidence-chain verification must support incremental verification with checkpoints while still detecting tampering and tail truncation (INV-47, INV-48). **Anti-requirement:** do not require re-hashing the entire chain on every read.
- **R-12 (typed configuration with profiles).** Configuration must be a small, typed, validated surface with named profiles. **Anti-requirement:** no untyped, free-floating flags or environment variables, and no shipped capability hidden behind default-off switches.
- **R-13 (single storage model with verified parity).** There must be one storage abstraction; any local/embedded versus server backend must share one behavioural contract verified by the same test suite. **Anti-requirement:** do not maintain two divergent persistence implementations.
- **R-14 (single scan execution path).** There must be one execution path for a scan. **Anti-requirement:** no second, in-process execution path beside the queued one.
- **R-15 (specification and behaviour agree).** Documentation and behaviour must agree and derive from one source of truth; the risk-ordering rule in particular must be decided explicitly and stated once (choose, deliberately, between "known-exploited, then prediction score, then base severity" and "known-exploited, then prediction×severity, then base severity"). **Anti-requirement:** no document in the repository may contradict the product's behaviour.
- **R-16 (portable canonical encodings).** Canonical JSON, hashing input, time, and duration formats must be chosen from portable documented standards and owned by the product, not inherited from a language runtime's formatting or map-ordering behaviour (INV-99).
- **R-17 (current assistant protocol).** The AI-assistant integration must use a current, maintained version of the standard assistant protocol, remain executor-free (proposals only), and be pinned to one engagement. **Anti-requirement:** no custom protocol variant and no pinning to a superseded protocol revision.
- **R-18 (honesty about simulated capability).** Rehearsal/simulated executors must be clearly labelled as simulations and never presented as real capability; the product must be explicit about what is and is not cleared for production (INV-71). 
- **R-19 (coherent, smaller surface).** The product must keep a coherent, reviewable surface (binaries, routes, job kinds, migrations) sized for a small team to operate and audit.
- **R-20 (no lingering one-off tooling).** One-off migration/backfill tooling must be retired once used and must not accumulate as permanent surface.

---

## 5. Non-functional requirements

**Security.**
- Fail-closed startup: refuse to start without the credentials, signing material, and sandbox the configured mode requires; refuse an over-privileged datastore role; refuse host networking and networked scanning in a production posture without trusted configuration.
- Least privilege throughout: separate roles for owning schema, serving traffic, and advancing the response halt; a non-root execution surface; credentials passed out of band to helpers.
- All tool execution is argument-vector only and sandboxed (INV-11, INV-12, INV-13); egress is restricted to signed, short-lived, exact egress permits.
- Secrets live in a vault with placeholder substitution and a shared redactor; secrets and private target values never reach logs, evidence, or reports (INV-31, INV-70).

**Privacy.** Personal data is minimised, erasable on request without breaking evidence/audit chains, and governed by retention and legal hold (INV-92, INV-104). Convenience read paths must not expose restricted source text (INV-36).

**Performance.** Fair, non-starving work distribution (R-9); no single global serialization bottleneck for audit (R-10); incremental, checkpointed evidence verification (R-11); bounded resource use per sandboxed job (INV-13). Determinism must not be sacrificed for speed (INV-99).

**Offline / local-first operation.** The core must run fully on a workstation and in CI with no server and no outbound network beyond what a given scan explicitly needs; the local pipeline is the same pipeline as the server's (INV-93); results, evidence, and exit codes are produced locally (INV-94).

**Scalability of the optional server.** The server must scale horizontally for the dispatch/query tier and the worker tier, isolate tenants (INV-95), tolerate rolling upgrades where old and new instances briefly share one datastore (so cross-version on-disk contracts — identities, chains, locks, leases, remote-write journal entries — must be stable), and elect single-runner background loops safely, using leader election with fencing tokens.

**Extensibility.** Capabilities plug in behind stable, versioned contracts: SBOM producers, detection sources, tracker and document providers, notification channels, source-host decorators, advisory feeds, and sandboxed analysis helpers (argument-vector plus a bounded, well-defined protocol). Detection and rule content is signed and versioned. Adding a provider must not require touching the governance core.

**Operability.** Deterministic, reproducible builds; a readiness signal that reports schema and backfill state; forward-only, never-edited migrations with backward-compatible rollout phases; backup and restore drills that re-verify evidence and audit chains.

---

## 6. Open questions for the designer

1. **Risk ordering.** Decide the single canonical risk-ordering rule (prediction score as a separate tier versus multiplied with base severity) and state it once (R-15). **Status: decided by the owner on 2026-12-30** (four deterministic tiers: known-exploited and reachable or exposed, then known-exploited, then high exploit-prediction band, then base severity; unknown reachability never demotes; versioned policy with a per-item explanation).
2. **Authorisation window.** Decide one window/skew rule for all paths, or a deliberately stricter offensive rule, and document which (INV-6, INV-73).
3. **Confidence bar.** Decide where the evidence/confidence bar sits, whether it is configurable per deployment or per claim kind, and how a deterministic proof's score relates to it (INV-39, INV-44). **Status: decided by the owner on 2026-12-30** (per claim kind: 0.75 for ordinary claims, 0.95 for proof-class claims; a deployment may only raise them; defaults change only from per-release precision measurements on a benchmark corpus).
4. **Local versus server authority.** Decide how governance that assumes server-side enforcement (approvals, the single gate, isolation) degrades or is preserved in fully local, single-user mode, and what the optional server adds on top. **Status: partly decided by the owner on 2026-12-30:** production offensive actions run only through the team server and reach only the proposed state locally.
5. **Isolation model locally.** Decide whether the local core carries the full boundary model collapsed to one, or a simpler single-user model, and how a local store migrates into a server when a team adopts one.
6. **Finding state graph.** Define the exact finding transition graph and the reopen/paging semantics (R-3, INV-38).
7. **Resumable halt semantics.** Define the governed resume: who may resume, what evidence it requires, and how it stays monotonic and replay-safe (R-7, INV-83).
8. **Canonical encoding choices.** Choose the concrete portable standards for canonical JSON, hashing input framing, timestamps, and durations, and pin their versions (R-16, INV-99).
9. **Project/host contexts.** Define the first-class project and host-analysis contexts, independent of engagements, including their evidence and finding scoping (R-8).
10. **Assistant protocol version.** Choose the assistant-protocol version and the boundary of what it may propose (R-17).
11. **Offensive production readiness.** Decide the process and recorded-review requirement that would ever clear a technique for production, and the default posture until then (INV-71, R-18). **Status: decided by the owner on 2026-12-30** (three clearance levels by target class; offensive capabilities ship as a separate signed package that defaults to rehearsal).
12. **Retention defaults.** Choose default retention windows per data category and the erasure/hold workflow details (INV-92, INV-104). **Status: decided by the owner on 2026-12-30** (defaults per data category; a deployment may lengthen them; shortening below a floor needs an explicit policy and writes an audit entry).

---

## 7. Summary

**Section outline.** (1) Problem and users; (2) Capability catalogue — 25 capabilities, C1–C25; (3) Cross-cutting business requirements; (4) Design requirements and anti-requirements; (5) Non-functional requirements; (6) Open questions; (7) this summary.

**Capabilities:** 25 (C1–C25), covering the full set — engagement authorisation, execution gate and sandbox, software composition and SBOM, vulnerability intelligence, reachability and proofs, first-party code scanning, projects and code-quality history, findings and triage, bounded AI assistance, evidence custody, audit, reports and exports, re-test campaigns, scan-run provenance, SLA governance, the offensive group (reconnaissance, dynamic scanning, exploitation chains, adversary emulation), fleet agents and rollouts, runtime detection and incidents, governed response, cloud posture, notifications, ticketing and document publishing, identity and acceptable use, data governance, and the local/CI gate.

**Business rules:** 104 numbered invariants (INV-1 through INV-105; INV-74 is not used), plus 20 derived requirements/anti-requirements (R-1 through R-20).

**Open questions:** 12, listed in §6 (risk ordering, window/skew, confidence bar, local-versus-server authority, local isolation model, finding state graph, resumable halt, canonical encodings, project/host contexts, assistant protocol version, offensive production readiness, retention defaults). Questions 1, 3, 11 and 12 were decided by the owner on 2026-12-30, and question 4 was partly decided on the same date.
