# Production API ingress: design proposal (Phase 8.1)

**Status: draft for Claude review; no deployment or implementation is approved.**

## Goal and current state

In production, each browser request must reach the API through a dedicated ingress that derives the client address from its network peer, overwrites the forwarding header, and is the only network peer the API trusts. The API port must not be reachable directly from the Internet or from untrusted containers. This avoids both client-forged addresses and a single rate-limit IP bucket for every browser.

Today, the browser calls the same-origin `/api/*` path and Next.js rewrites it to FastAPI (`apps/web/next.config.ts:19-22`). Compose publishes only web on loopback, keeps API on the internal `edge` network (`infra/docker-compose.yml:85-112, 229-234`), and the API image explicitly starts Uvicorn with `--no-proxy-headers` (`backend/Dockerfile:20`). `client_ip()` uses only `request.client.host` (`backend/app/core/security.py:97-100`). Therefore, local Compose API requests share the web container's peer address. This is documented local behavior, not a production ingress implementation.

## Proposed production request path

```mermaid
flowchart LR
    B[Browser] --> I[Trusted ingress]
    I -->|pages| W[Web]
    I -->|api and overwritten client header| A[API]
    A -->|trusted peer only| R[Rate limiter]
```

Production ingress routes browser `/api/*` requests directly to the API and page requests to Next.js. It replaces, rather than appends to or accepts, the client-address header using the socket peer it observed. The API enables Uvicorn proxy-header handling only for the ingress's fixed source address (or smallest fixed network required by the actual deployment). The API listener is reachable only from ingress on its API path; web and other services do not receive permission to reach it as a public-client path. The existing same-origin URL remains unchanged for the browser.

This requires production routing to bypass the current Next.js `/api/*` rewrite. If the deployment cannot route API requests directly through ingress, stop and design a different, explicitly trusted chain; do not infer that the current web-to-API rewrite preserves browser identity. Internal server-originated calls, if introduced, need a distinct service identity and bucket, not a client IP taken from an untrusted request header.

## Trust and failure rules

- Trust client-address metadata only when the TCP peer is the configured ingress. Never use a client-supplied `X-Forwarded-For` value as-is, accept an arbitrary chain, or trust all peers.
- The ingress must overwrite the header on every request, including when the client sends duplicate or malformed forwarding headers. The chosen header and parsing behavior must be tested against the exact deployed ingress and Uvicorn versions.
- On ingress identity/configuration failure, fail closed for rate-limit attribution; do not silently fall back to a client-provided address. Health checks and private internal calls must not create a bypass to API routes.
- Keep the current local Compose topology separate unless local ingress is deliberately added. README currently says it ignores forwarded headers and shares the web peer bucket (`README.md:67-70`).
- Preserve account-keyed limiting after authentication; `rate_limit()` records the bucket policy and `_load_session()` enforces it by user (`backend/app/core/security.py:114-130, 177-180`). IP attribution is one layer, not a replacement for account limits.

## Validation and release gates

Before public deployment, add configuration and integration coverage that demonstrates: direct API access is blocked; API requests from the sole ingress are accepted; other peers cannot influence client attribution; forged, duplicate, empty and multi-hop forwarding headers cannot choose a bucket; distinct clients get distinct IP buckets; IPv6 normalization matches the existing policy; and the web-to-API path does not accidentally bypass ingress. Verify the actual listener/network exposure and proxy-header settings in deployment configuration, not only in unit tests. Do not deploy publicly until the routing, overwrite behavior, fixed peer allowlist and these checks are reviewed.

## Sources

- Repository: `apps/web/next.config.ts:19-22`; `infra/docker-compose.yml:85-112, 229-234`; `backend/Dockerfile:20`; `backend/app/core/security.py:97-100, 114-130, 177-180`; `README.md:67-70`.
- Uvicorn, [Settings: Proxy headers](https://www.uvicorn.org/settings/): forwarding headers are handled only from configured `forwarded-allow-ips`; `*` trusts all peers. Verify option names and behavior against the pinned Uvicorn 0.58.0 before implementation.
- FastAPI, [Behind a Proxy](https://fastapi.tiangolo.com/advanced/behind-a-proxy/): documents the forwarded-header trust boundary and configuring trusted proxy IPs.

**UNVERIFIED:** no production ingress product, deployment topology, fixed ingress address, or public API publishing configuration is present in the inspected repository. The behavior of any eventual provider's header normalization and source-address allocation must be verified from that provider's official documentation.
