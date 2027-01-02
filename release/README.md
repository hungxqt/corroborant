# Release trust root and offline signing (decision 0002)

`trusted-keys.json` is the repository's `corro.trusted-keys/v1` trust root for:

- signed plugin bundles (`plugins/<name>/manifest.sig`, hash domain `corro.plugin-manifest.v1`), and
- the shipped default retention policy (hash domain `corro.retention-policy.v1`).

No private signing key for these artifacts is ever stored in the repository or in CI. All
signatures are produced offline on hardware tokens holding ed25519 keys.

## Current state (pre-0.1.0)

`trusted-keys.json` intentionally ships with `"lists": []`. Both `corro-plugin-host` and the
release workflow fail closed until the maintainer commits entry `sequence: 1` with the real
hardware-token ed25519 public key.

## Rotation rule

Every change to `trusted-keys.json` appends a new entry to `lists`:

1. **Genesis (`sequence: 1`)**: lists the initial maintainer public key(s), sorted lexicographically
   as lowercase 64-digit hex strings, with no `previous` and no `signatures`.
2. **Every rotation (`sequence: n + 1`)**:
   - `previous` is `"sha256:<hex>"`, the framed SHA-256 of entry `n`'s canonical JSON
     `{"keys":[...],"previous":...,"sequence":n}` under domain `corro.trusted-keys.v1`.
   - `keys` lists the new sorted unique ed25519 public keys (all valid, non-weak).
   - `signatures` carries a valid ed25519 signature from **every** key in entry `n` over the framed
     SHA-256 of entry `n + 1`'s canonical JSON `{"keys":[...],"previous":...,"sequence":n+1}` under
     domain `corro.trusted-keys.v1`.
3. A chain that skips a sequence number, mismatches `previous`, or lacks a signature from any key
   of the previous entry is rejected. A replacement chain loaded with an anchor hash must contain
   that anchor.

## Signature threshold

- While one maintainer key is listed, one valid signature from that key is sufficient.
- Once a second maintainer joins and a rotation adds a second key, every plugin bundle, default
  retention policy, and subsequent rotation must carry valid signatures from **both** keys.

## Offline signing commands

1. **Plugin bundles (`corro-engine-sca` and `corro-engine-static`)**:
   ```sh
   cargo xtask build-plugins
   ```
   Without `--dev-key`, the build is reproducible, leaves `manifest.sig` absent, and prints the
   framed SHA-256 digest under `corro.plugin-manifest.v1` for each plugin. Sign each digest
   offline on the hardware token(s) and commit the resulting `corro.plugin-signatures/v1` JSON to
   `release/plugins/corro-engine-sca/manifest.sig` and
   `release/plugins/corro-engine-static/manifest.sig`.

2. **Verify and preflight** (see [ADR 0009](../docs/decisions/0009-release-channel-and-signing-policy.md)):
   ```sh
   cargo xtask trust-verify --trusted-keys release/trusted-keys.json --plugins-dir release/plugins
   cargo xtask release-check --tag v0.1.0-rc.1 --verify-crypto
   cargo xtask release-check --tag v0.1.0 --verify-crypto
   ```
   Both `rc` and `stable` channels fail closed until `release/trusted-keys.json` contains a
   valid non-empty hardware-token chain, both plugins carry offline `manifest.sig`, and any
   distributed retention policy carries an offline signature. Ephemeral `--dev-key` preview
   signing is allowed strictly for `alpha` and `beta` pre-releases.

3. **Default retention policy**:
   ```sh
   cargo xtask retention-digest <policy-file>
   ```
   Sign the printed framed SHA-256 digest under `corro.retention-policy.v1` offline on the
   hardware token(s).

## Release binaries and archives

Release binaries, archives, and `SHA256SUMS` are signed keyless with Sigstore/cosign using the
OIDC identity of `.github/workflows/release.yml` in the approval-gated `release-signing`
environment. Use `@refs/tags/<tag>` for tag-triggered releases or `@refs/heads/main` for
`workflow_run` auto-releases triggered after Full CI on `main`. Verification command:

```sh
cosign verify-blob \
  --bundle <archive-or-SHA256SUMS>.sigstore.json \
  --certificate-identity "https://github.com/<org>/<repo>/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  <archive-or-SHA256SUMS>
```

## Pre-`v0.1.0` checklist

- [x] Pin every GitHub Action in `.github/workflows/{ci,release,fuzz-nightly,sync-nightly}.yml`
  and `.github/actions/setup-rust/action.yml` to its verified full upstream commit SHA.
- [ ] Configure `ci-required` as a required status check on `main` (currently `main` has no branch
  protection; see [`docs/ci-cd.md`](../docs/ci-cd.md#required-checks--branch-protection-migration);
  external maintainer action).
- [ ] Populate `release/trusted-keys.json` with entry `sequence: 1` (hardware-token public key;
  external maintainer action).
- [ ] Configure required reviewer protection rules on the GitHub `release-signing` environment.
  Note: `.github/workflows/release.yml` declares `environment: release-signing` in YAML, which
  alone does **not** enforce human approval until protection rules are configured in repository
  settings (external maintainer action).
- [ ] Commit offline-signed `release/plugins/corro-engine-sca/manifest.sig` and
  `release/plugins/corro-engine-static/manifest.sig` (and signed default retention policy if
  shipped; external maintainer action).

> Note: Linux musl release builds run natively on `ubuntu-24.04` / `ubuntu-24.04-arm` runners
> with `musl-tools`, not inside a `rust:1.101.0-alpine` container image, so no Alpine image
> digest is required.
