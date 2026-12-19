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

1. **Trigger:** a release tag on `main` only. Never on pull requests or branches.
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
5. **Verify in CI, right after publishing:**
   `gh attestation verify oci://ghcr.io/rohan-1854/aegis-<name>@sha256:<digest> -R Rohan-1854/aegis`,
   plus the same with `--predicate-type` for the SBOM (command forms from the GitHub docs above). A
   failed verification fails the release.
6. **Deployments** pull by digest and run the same verification before starting the image.

## Not settled / UNVERIFIED

- **What `gh attestation verify` checks exactly.** The pages read only say it validates
  attestations. Before relying on it, read the `gh attestation verify` manual and note which
  claims (signer workflow, repository, digest) it enforces, and add the flags that pin the signing
  workflow if available.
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
