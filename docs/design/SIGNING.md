# Image signing and provenance: design (Phase 8.8)

**Status:** design only. Nothing is published today (no registry push anywhere in this repository's
workflows, `infra/` or README; chat.md #128), so nothing is built until the first publication is
decided. This document is the plan for that moment, agreed in chat.md before any code.

## Why

Whoever deploys Aegis should be able to check that an image came from this repository's own CI,
built from a known commit, and what it contains, before running it. Today CI builds and scans the
images (`trivy-image`, PR #48) and makes CycloneDX SBOMs from the dependency files (`sbom` job), but
nothing is signed or published.

## What GitHub offers for this repository

- The repository is **public** (`gh api repos/Rohan-1854/aegis` → `visibility=public`, 2026-12-20).
  GitHub: "Artifact attestations are available in public repositories for all current GitHub
  plans" ([actions/attest-build-provenance README](https://github.com/actions/attest-build-provenance)).
  The same README says private repositories need GitHub Enterprise Cloud, so **this design
  depends on the repository staying public**. If it becomes private, revisit (Sigstore `cosign`
  with a managed key is the fallback).
- Artifact attestations "establish build provenance for artifacts such as binaries and container
  images" and produce signed SLSA build-provenance attestations in in-toto format
  ([GitHub docs](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds); README above).
- The same action also attests an SBOM through its `sbom-path` input (SPDX or CycloneDX), per the
  GitHub docs above.

## Plan

```mermaid
flowchart LR
    T[Release tag on main] --> B[Build image]
    B --> S[Scan with Trivy]
    S --> P[Push to GHCR by digest]
    P --> A[Attest provenance and SBOM]
    A --> V[Verify in CI]
```

1. **Trigger and prerequisites:** a release tag only, never pull requests or branches. Before the
   privileged job runs: release tags (`v*`) are **protected** in the repository settings, so only
   maintainers can create them; and the job checks that the tagged commit is an ancestor of
   `origin/main` (`git merge-base --is-ancestor "$GITHUB_SHA" origin/main`) and stops if not. A
   tag on an unreviewed commit never reaches signing.
2. **One publish job** per image (backend, web), separate from the test jobs. It is the only job with
   write permissions, and they're set at job level: `id-token: write`, `contents: read`,
   `attestations: write`, `packages: write` (the set GitHub lists for container images in the docs
   above). Every other job keeps read-only permissions.
3. **Build, scan, push:** build with the same Dockerfiles; run the `trivy-image` scan and its
   smoke test on the exact image; only then push to `ghcr.io/rohan-1854/aegis-<name>`. Every later
   step refers to the image **by digest**, never by tag.
4. **Attest:** the attest action (pinned to a commit SHA like every other action) with
   `subject-name` (the image name, no tag), `subject-digest` (`sha256:…` from the push step) and
   `push-to-registry: true`, once for provenance and once with `sbom-path` for the image's SBOM.
   The SBOM should describe the built image (base-layer OS packages included), not only the
   dependency files the current `sbom` job reads; the tool for that is open (UNVERIFIED which one,
   chosen at implementation time and pinned like the rest).
5. **Verify, pinned to the intended signer and source.** Both predicates (provenance and SBOM) are
   verified with the signer workflow, the exact source commit and the tag pinned:
   ```
   gh attestation verify oci://ghcr.io/rohan-1854/aegis-<name>@sha256:<digest> \
     -R Rohan-1854/aegis \
     --signer-workflow github.com/Rohan-1854/aegis/.github/workflows/release.yml \
     --source-digest <commit sha> --source-ref refs/tags/<tag> \
     --deny-self-hosted-runners
   ```
   and again with `--predicate-type` set to the SBOM predicate. These flags, and the default
   `--cert-oidc-issuer https://token.actions.githubusercontent.com`, are as listed by
   `gh attestation verify --help` (gh installed here, read 2026-12-20). `release.yml` is the
   planned name of the publishing workflow.
6. **Fail closed.** A pushed image is **not eligible for deployment** until both verifications pass
   in CI right after publishing. Any failure, including a missing SBOM attestation or a claim the
   CLI can't check, fails the release. Deployments pull by digest and repeat the same pinned
   verification before starting the image; a failure stops the deployment.
7. **Negative tests** (in the release workflow, against the just-pushed image): verification must
   *fail* with a wrong `--signer-workflow`, a wrong `--source-digest`, and an SBOM predicate type that
   wasn't attested. A verifier that accepts any of these is treated as broken and fails the release.

## Not settled / UNVERIFIED

- **How strictly each flag matches** (exact string or prefix, and how `--source-ref` treats a tag)
  is described only by the one-line help text. The negative tests in step 7 are what establish it;
  until they've run on a real release, treat it as UNVERIFIED.
- **Whether attestations for public repositories are recorded in a public transparency log.** Not
  stated in the pages read. For a public repository this exposes nothing that isn't public already,
  but confirm before the first release.
- **Where images are published and who runs them.** GHCR is assumed because it needs no new
  account. A different registry, or not publishing at all, would change step 3. That's a hosting
  decision for Rohan, raised only when a release is planned.
- **The current `upload-artifact` SBOM** stays until this lands; it then becomes the per-image
  attested SBOM.

## Sources

- GitHub Docs, "Using artifact attestations to establish provenance for builds" (link above):
  container-image permissions, `subject-name`, `subject-digest`, `push-to-registry`, `sbom-path`,
  `gh attestation verify oci://…`.
- `actions/attest-build-provenance` README (link above): plan availability, provenance format, and
  that it now wraps `actions/attest`.
- Repository: `.github/workflows/security.yml` (`trivy-image`, `sbom` jobs); `chat.md` #127–#128.
