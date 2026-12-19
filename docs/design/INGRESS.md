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

## Reference Compose deployment (proposed policy)

Add an opt-in Compose override with nginx pinned by digest. Publish only port 443, terminate TLS there and set HSTS on every HTTPS response (initial max-age 86400). Use HTTP only on private upstream networks. Remove web port publication, isolate web from API and bind the API listener only to the ingress-facing interface. Allow only the fixed nginx peer. Preserve the /api prefix, replace X-Forwarded-For with $remote_addr and X-Forwarded-Proto with $scheme, strip Forwarded and X-Real-IP and reject unknown hosts.

Default to a 1 MiB body ceiling. For the nginx location matching `^/api/vaults/[^/]+/files/[^/]+/chunks/[0-9]+# Production API ingress: design proposal (Phase 8.1)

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

## Reference Compose deployment (proposed policy)

Add an opt-in Compose override with nginx pinned by digest. Publish only port 443, terminate TLS there and set HSTS on every HTTPS response (initial max-age 86400). Use HTTP only on private upstream networks. Remove web port publication, isolate web from API and bind the API listener only to the ingress-facing interface. Allow only the fixed nginx peer. Preserve the /api prefix, replace X-Forwarded-For with $remote_addr and X-Forwarded-Proto with $scheme, strip Forwarded and X-Real-IP and reject unknown hosts.

 set `client_max_body_size 1100k` and reuse all API forwarding controls. Cite `backend/app/modules/vault/storage.py:18-23` in the config. The API enforces exactly 1,048,604 bytes for PUT (1 MiB plus 28 bytes of encryption overhead, `backend/app/modules/vault/routes.py:315-339`). This is the only explicit inbound body cap above 1 MiB found in the route audit. Code Guard's report limit applies to a result (`backend/app/modules/codeguard/routes.py:27,107`). Vault item ciphertext is capped at 96 KiB of encoded characters (`backend/app/modules/vault/schemas.py:11,37`). Arbitrarily padded JSON acceptance is UNVERIFIED.

In Compose CI authenticate a writable member and create an uploading file with two full chunks. PUT 1,048,604 bytes at index 0 through nginx and assert 204. PUT 1,048,605 bytes at index 1 and assert 413. Use valid file metadata and the same authenticated session so authorization and index checks cannot mask size failures.

Start with a 10 s header timeout, 15 s body read idle timeout and 30 s upstream read idle timeout. Use a shared upstream zone and max_conns=32 per single-server upstream with upstream keepalive off. Test upload compatibility, slow requests, saturation and recovery before closing the flood threat. Capacity and digest are UNVERIFIED. See nginx [request limits](https://nginx.org/en/docs/http/ngx_http_core_module.html), [proxy settings](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) and [upstream limits](https://nginx.org/en/docs/http/ngx_http_upstream_module.html).

Run the override in CI with a test certificate and two distinct client addresses. In test_uvicorn_058_trusted_peer_chain, inject a known multi-hop chain directly from the allow-listed peer in an isolated fixture. Record which address Uvicorn selects and assert the reviewed result (currently UNVERIFIED). Repeat from an untrusted peer and require the socket address. Separately require a single actual sender through nginx for all forged chains below. Check HSTS on success and error.

## Validation and release gates

Before public deployment, add configuration and integration coverage that demonstrates: direct API access is blocked; API requests from the sole ingress are accepted; other peers cannot influence client attribution; forged, duplicate, empty and multi-hop forwarding headers cannot choose a bucket; distinct clients get distinct IP buckets; IPv6 normalization matches the existing policy; and the web-to-API path does not accidentally bypass ingress. Verify the actual listener/network exposure and proxy-header settings in deployment configuration, not only in unit tests. Do not deploy publicly until the routing, overwrite behavior, fixed peer allowlist and these checks are reviewed.

## Sources

- Repository: `apps/web/next.config.ts:19-22`; `infra/docker-compose.yml:85-112, 229-234`; `backend/Dockerfile:20`; `backend/app/core/security.py:97-100, 114-130, 177-180`; `README.md:67-70`.
- Uvicorn, [Settings: Proxy headers](https://www.uvicorn.org/settings/): forwarding headers are handled only from configured `forwarded-allow-ips`; `*` trusts all peers. Verify option names and behavior against the pinned Uvicorn 0.58.0 before implementation.
- FastAPI, [Behind a Proxy](https://fastapi.tiangolo.com/advanced/behind-a-proxy/): documents the forwarded-header trust boundary and configuring trusted proxy IPs.

**UNVERIFIED:** no production ingress product, deployment topology, fixed ingress address, or public API publishing configuration is present in the inspected repository. The behavior of any eventual provider's header normalization and source-address allocation must be verified from that provider's official documentation.
