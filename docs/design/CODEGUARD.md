# Code Guard (Phase 5)

**Status:** merged. Scanner and its API client in PR #41, API, stored state and dashboard in PR #45 (agreed in chat.md #92–#124). This document describes the implemented flow. Remaining release gates that apply to all of Aegis (ingress, signing before the first published image) are tracked in the [threat model](../threat-model/THREAT_MODEL.md).

## Scope and trust boundaries

Code Guard checks a public GitHub repository only after the account holder proves control. The scanner never receives a GitHub token, database connection, or source code before proof. It reads metadata and one fixed proof file, then reads a snapshot bound to the commit whose proof was checked. Repository code is parsed in the scanner's isolated worker; it is never executed. OSV.dev receives dependency names and versions only when the account holder opts in.

```mermaid
sequenceDiagram
    participant U as Account holder
    participant A as Aegis API
    participant D as Postgres
    participant S as Scanner
    participant G as GitHub
    U->>A: Add repository
    A->>D: Store challenge digest
    A-->>U: Show proof once
    U->>G: Commit proof file
    U->>A: Verify
    A->>S: Repo and digest
    S->>G: Metadata, commit, proof
    S-->>A: Verified identity
    A->>D: Store IDs after proof
    U->>A: Scan
    A->>S: Repo IDs and digest
    S->>G: Reprove and fetch exact snapshot
    S-->>A: Bounded report
    A->>D: Store tenant report
```

The API-to-scanner channel uses the pinned internal scanner client. The client accepts only bounded, exact response shapes; it refuses compressed bodies and caps response bytes before JSON decoding. The scanner parses archive bytes in a separate process with size and time bounds, and returns no grade or checks for incomplete work.

## Ownership proof lifecycle

1. `POST /api/code` accepts `owner/repository` or a GitHub HTTPS URL. It creates a pending integration and returns a random URL-safe proof token once, with instructions to commit `.well-known/aegis-verify.txt` containing `aegis-verify=<token>` on the default branch. The database stores only the token's SHA-256 digest. The pending proof expires after 24 hours.
2. `POST /api/code/{id}/verify` sends the digest to the scanner. First verification sends no expected numeric IDs. The scanner reads metadata, resolves one commit SHA, and checks the fixed proof file at that commit. It reads no source archive during verification. The API stores GitHub repository and owner IDs only after a successful proof.
3. `POST /api/code/{id}/scan` sends the stored IDs and digest. The scanner checks both IDs, resolves a commit, rechecks the proof at that commit, then reads only the matching archive snapshot. Every scan repeats this proof check.
4. Initial verification sets a fixed 90-day verification expiry. Later proof checks update `last_proved_at` but do not extend that expiry. Reissuing a challenge resets the integration to pending, clears pinned IDs and prior reports, and displays a replacement token once.

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Verified: proof succeeds
    Pending --> Expired: proof expires
    Verified --> Unavailable: scanner outage
    Unavailable --> Verified: proof succeeds
    Verified --> Lost: proof or identity fails
    Unavailable --> Lost: proof or identity fails
    Verified --> Expired: 90-day expiry
    Unavailable --> Expired: 90-day expiry
    Lost --> Pending: new challenge
    Expired --> Pending: new challenge
```

`Busy` (429) does not change integration state or proof time. A scanner outage (503) marks an established integration unavailable. Definitive proof loss or an ID mismatch marks it lost and creates a generic alert. A later successful live proof restores an unavailable integration without changing its original verification time or expiry. Invalid repository input (422) does not imply ownership loss.

## Reports and visibility

Reports are account-scoped rows linked to their integration and account by a composite foreign key. PostgreSQL enables and forces RLS on both Code Guard tables. Report reads are local-only; they call no scanner. A report is returned only when the integration is verified, its fixed verification expiry is in the future, the last live proof is no more than eight days old, and the report itself is no more than eight days old. Unavailable, lost, expired, or stale integrations expose no report. The API retains at most five reports per integration, each no larger than 1 MiB of compact UTF-8 JSON; at the 10-repository account limit that caps serialized report JSON at 50 MiB per account, excluding database overhead. A result over 1 MiB is returned in the current scan response but not stored, and older reports for that integration are deleted so they cannot reappear as current. The UI warns that this oversized result is available once. Deleting an integration cascades to its reports.

The scanner client rejects findings outside its exact schema and size bounds. Reports contain no secret value, prefix, or length. Complete reports may be graded; partial reports have no score, grade, or checks and must not affect comparisons or alerts. New high-risk findings and proof loss produce generic alerts; repository paths and scanner text stay in the authenticated in-app report.

## API surface

| Method and path | Behavior |
|---|---|
| `GET /api/code` | List the signed-in account's integrations and visible report summaries |
| `POST /api/code` | Create a pending integration and return the proof token once |
| `POST /api/code/{id}/challenge` | Revoke the prior proof and issue a replacement token once |
| `POST /api/code/{id}/verify` | Verify or refresh live proof; no archive is read |
| `POST /api/code/{id}/scan` | Prove again and scan; OSV lookup requires explicit `osv_opt_in: true` |
| `GET /api/code/{id}/report` | Return the newest report only when local freshness and state checks pass |
| `DELETE /api/code/{id}` | Delete the integration and its reports |

Mutation and verification routes use the shared IP and account rate limits; scans use the scan limits. The scanner additionally enforces a 50-request-per-hour GitHub API budget per running process, reserves ten requests based on GitHub response headers, and stops on 403/429 without retrying. Run one scanner instance until the limiter is shared across replicas.

GitHub documents rate-limit responses as 403 or 429. The scanner treats either as shared `Busy` (429), not proof loss or outage. Whether GitHub can use 403 for another condition on these public endpoints is **UNVERIFIED**; the behavior is fail-toward-retry and never turns the response into proof success.

## Current implementation bounds

- Up to 10 integrations per account.
- Up to 5 reports retained per integration, each at most 1 MiB as compact UTF-8 JSON.
- The API scanner client accepts at most 8 MiB of identity-encoded response bytes before JSON decoding.
- Scanner-side archive and parser bounds are documented in `readme/code-guard.md` and the threat model.
