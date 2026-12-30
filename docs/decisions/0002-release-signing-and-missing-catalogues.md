# 0002 — Release signing and missing catalogues

Status: accepted for P0 (2026-12-30). Answers questions Q1 and Q2 of the P0 plan (`docs/plans/p0-plan.md`, §8.2)
and supersedes the "pending owner confirmation" clause of item 8 in [0001](0001-p0-foundations.md).

## Release signing (Q1)

1. Plugin bundles (`manifest.sig`) and the project's default retention policy are signed with offline ed25519
   keys kept on hardware tokens. No signing key for these artifacts is stored in CI or in the repository.
2. Release binaries, archives and `SHA256SUMS` are signed keyless with Sigstore/cosign, using the OIDC identity
   of the release workflow. That job runs in a CI environment that requires approval before it starts.
3. The list of trusted public keys lives in the repository. Every key rotation is a list change signed by the
   key it replaces; a list whose rotation chain does not verify back to the previous list is rejected.
4. While the project has one maintainer, one maintainer key is enough. When a second maintainer joins, a second
   key is added, and from then on an artifact is trusted only when both keys have signed it.

Work this adds:

- M5 5.3 (`cargo xtask build-plugins`): release bundles are signed on the hardware token, outside CI; the
  `--dev-key` path stays for development builds only. Test: a bundle signed by a key missing from the trusted
  list is refused with `plugin-signature-invalid`.
- M5 5.5 (plugin registry): load the trusted key list from the repository, verify its rotation chain and apply
  the signature threshold (one key, or both keys once two are listed). Tests: a valid rotation chain, a rotation
  not signed by the previous key (rejected), and a two-key list where one signature is missing (rejected).
- M8 8.1 (retention validator): the shipped default policy is verified against the same trusted key list.
  Test: a default policy signed by an untrusted key is a fatal configuration error (exit 2).
- M9 9.3 (release workflow): keyless cosign signing in the approval-gated environment.
  Check: the workflow's signing job declares that environment, and `cosign verify-blob` against the workflow
  identity succeeds for every archive and `SHA256SUMS`.

## Missing KEV or EPSS catalogue (Q2)

5. When the KEV or EPSS catalogue has never been imported, an item is ranked as not listed in KEV, or below the
   EPSS band, and its `rank_explanation` says so (for example
   `"kev":{"value":"unknown","treated_as":"not-listed","reason":"catalogue-not-imported"}`).
6. The whole ranking then carries `ordering_coverage: partial`, with one reason per missing catalogue
   (`kev-catalogue-not-imported`, `epss-catalogue-not-imported`), and every output prints a warning.
   With both catalogues imported, `ordering_coverage` is `complete`.
7. `corro gate ci` never returns pass (exit 0) for a gate policy that depends on KEV or EPSS while that data is
   missing. It returns exit code 3 (`incomplete-coverage`) instead, with or without `--strict-coverage`.
   Findings over the threshold (exit 4) still take precedence, as in item 5 of 0001. A gate policy depends on
   KEV or EPSS when its pass or fail condition reads KEV membership or an EPSS score. The P0 `--fail-at`
   threshold reads severity bands only, so it does not depend on them; the rule applies to any condition or
   profile that does.

Work this adds:

- M6 6.5 (ranking): compute `ordering_coverage` and its reasons for each ranking and store them with it.
  Tests: golden rankings for the "demo-app" fixture with KEV missing, EPSS missing and both missing; a property
  test that `ordering_coverage` is `partial` exactly when a catalogue was never imported; an explanation test
  that every "treated as" value names its missing catalogue.
- M6 6.4 (matching and coverage disclosure): keep a catalogue that was imported but has no record for a CVE
  apart from one that was never imported. Test: the first ranks as not listed with `ordering_coverage:
  complete`; the second gives `partial`.
- M7 7.2 (export): write `ordering_coverage` and its reasons into the JSON output and into the SARIF run
  `properties`. Test: golden JSON and SARIF for a ranking with a missing catalogue.
- M7 7.4 (CLI handlers): `findings list` and `gate ci` print the warning in every output format. Test: integration test that checks the warning on standard error.
- M7 7.5 (exit-code contract): the exit 3 scenario gains a case for a KEV-dependent gate policy with no KEV
  catalogue, run without `--strict-coverage`. Test: exit-code contract.
- M7 7.6 (coverage disclosure): add "KEV or EPSS catalogue never imported" to the cases that never exit 0
  for a policy that depends on it. Test: coverage-disclosure.
