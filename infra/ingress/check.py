"""Checks for the reference ingress (docs/design/INGRESS.md), run by CI inside throwaway containers.

    python check.py client-a <session-token-file>   # from 10.91.0.50
    python check.py client-b                        # from 10.91.0.51
    python check.py client-c                        # from 10.91.0.52 (saturation)

Standard library only, so it runs in the backend image. Every check prints one line; any failure
exits non-zero. Client A exhausts its own sign-in rate-limit bucket while forging forwarding
headers; client B, a different address, must still have a fresh bucket.
"""
import base64
import http.client
import os
import socket
import ssl
import sys
import time
import uuid

INGRESS = "10.91.0.10"
API_DIRECT = ("10.90.0.20", 8000)
ORIGIN = "https://localhost"
CA = "/run/ingress-ca.crt"
CHUNK_MAX = 1024 * 1024 + 12 + 16       # storage.MAX_CHUNK_BYTES
NGINX_CHUNK_MAX = 1100 * 1024           # client_max_body_size 1100k
AUTH_LIMIT = 10                         # settings.rate_limit_auth per window
FAILED = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail and not ok else ""))
    if not ok:
        FAILED.append(name)


class Conn(http.client.HTTPSConnection):
    def __init__(self, sni="localhost"):
        ctx = ssl.create_default_context(cafile=CA)
        super().__init__(INGRESS, 8443, context=ctx, timeout=20)
        self.sni = sni

    def connect(self):
        sock = socket.create_connection((INGRESS, 8443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.sni)


def request(method, path, body=None, headers=(), cookie=None):
    c = Conn()
    c.putrequest(method, path, skip_host=True)
    names = {k.lower() for k, _ in headers}
    if "host" not in names:
        c.putheader("Host", "localhost")
    c.putheader("Origin", ORIGIN)
    if cookie:
        c.putheader("Cookie", f"aegis_session={cookie}")
    for k, v in headers:                 # repeated names are sent as separate header lines
        c.putheader(k, v)
    data = body if isinstance(body, bytes) else (body.encode() if body else b"")
    if method in ("POST", "PUT") or data:
        c.putheader("Content-Length", str(len(data)))
    c.endheaders(data or None)
    r = c.getresponse()
    out = r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    c.close()
    return out


def b64(n):
    return base64.urlsafe_b64encode(os.urandom(n)).rstrip(b"=").decode()


def env(ct=48, **extra):
    return {"v": 1, "iv": b64(12), "ct": b64(ct), **extra}


def jpost(path, obj, cookie):
    import json
    return request("POST", path, json.dumps(obj), [("Content-Type", "application/json")], cookie)


def client_a(token):
    # TLS, routing and HSTS on success and on errors.
    s, h, _ = request("GET", "/")
    check("web page served through ingress", s == 200, s)
    check("HSTS on a page", h.get("strict-transport-security") == "max-age=86400")
    s, h, _ = request("GET", "/api/health")
    check("API reachable through ingress", s == 200, s)
    s, h, _ = request("GET", "/api/no-such-route")
    check("HSTS on an error response", s == 404 and h.get("strict-transport-security") == "max-age=86400", s)
    s, _, _ = request("GET", "/", headers=[("Host", "evil.example")])
    check("unknown Host header refused (421)", s == 421, s)
    try:
        Conn(sni="evil.example").connect()
        check("unknown TLS server name refused", False, "handshake succeeded")
    except ssl.SSLError:
        check("unknown TLS server name refused", True)

    # Default body ceiling 1 MiB (POST /api/health is a 405 from the API when it gets through).
    s, _, _ = request("POST", "/api/health", b"x" * (1024 * 1024))
    check("1 MiB body passes the default ceiling", s == 405, s)
    s, _, _ = request("POST", "/api/health", b"x" * (1024 * 1024 + 1))
    check("1 MiB + 1 body refused by nginx (413)", s == 413, s)

    # Vault chunk path: exact API cap through the ingress, as a signed-in writable member.
    setup = {"public_key": b64(32), "enc_private_key": env(64),
             "recovery": {"salt": b64(16), "wrapped_uk": env(48)},
             "personal_vault": {"id": str(uuid.uuid4()), "wrapped_vk": env(48, epk=b64(32))}}
    s, _, b = jpost("/api/vault/setup", setup, token)
    check("vault setup as seeded user", s == 201, (s, b[:200]))
    vid, iid, fid = setup["personal_vault"]["id"], str(uuid.uuid4()), str(uuid.uuid4())
    s, _, b = jpost(f"/api/vault/vaults/{vid}/items", {"id": iid, "enc_key": env(48), "data": env()}, token)
    check("vault item created", s == 201, (s, b[:200]))
    last = 12 + 16 + 64 * 1024
    s, _, b = jpost(f"/api/vault/vaults/{vid}/items/{iid}/files",
                    {"id": fid, "enc_key": env(48), "enc_meta": env(1040), "chunk_count": 2,
                     "total_bytes": CHUNK_MAX + last}, token)
    check("vault file created", s == 201, (s, b[:200]))
    put = [("Content-Type", "application/octet-stream")]
    base = f"/api/vault/vaults/{vid}/files/{fid}/chunks"
    s, _, b = request("PUT", f"{base}/0", os.urandom(CHUNK_MAX), put, token)
    check("full chunk (1,048,604 bytes) accepted (204)", s == 204, (s, b[:200]))
    s, _, _ = request("PUT", f"{base}/1", os.urandom(CHUNK_MAX + 1), put, token)
    check("chunk one byte over the API cap refused (413)", s == 413, s)
    s, _, _ = request("PUT", f"{base}/1", os.urandom(NGINX_CHUNK_MAX + 1), put, token)
    check("chunk over the nginx outer bound refused (413)", s == 413, s)

    # Forwarding headers can't choose the rate-limit bucket. All of these count against this client.
    forged = [[("X-Forwarded-For", "203.0.113.7")],
              [("X-Forwarded-For", "203.0.113.7"), ("X-Forwarded-For", "198.51.100.9")],
              [("X-Forwarded-For", "")],
              [("X-Forwarded-For", "10.90.0.10, 203.0.113.7")],
              [("Forwarded", "for=203.0.113.7")],
              [("X-Real-IP", "203.0.113.7")]]
    statuses = [request("POST", "/api/auth/login/options", "{}", forged[i % len(forged)]
                        + [("Content-Type", "application/json")])[0] for i in range(AUTH_LIMIT)]
    check("first 10 sign-in requests answered 200 despite forged headers", statuses == [200] * AUTH_LIMIT, statuses)
    s, _, _ = request("POST", "/api/auth/login/options", "{}",
                      [("X-Forwarded-For", "10.91.0.51"), ("Content-Type", "application/json")])
    check("11th request limited even when claiming another client's address", s == 429, s)

    # Slow headers: nginx drops a client that stalls past client_header_timeout (10 s).
    sock = ssl.create_default_context(cafile=CA).wrap_socket(
        socket.create_connection((INGRESS, 8443), 5), server_hostname="localhost")
    sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
    sock.settimeout(20)
    start = time.monotonic()
    try:
        data = sock.recv(1024)
    except (ConnectionError, ssl.SSLError):
        data = b""
    waited = time.monotonic() - start
    check("stalled request headers dropped after ~10 s", 8 <= waited <= 15 and not data.startswith(b"HTTP/1.1 2"),
          f"{waited:.1f}s {data[:40]!r}")


def client_c():
    """Burst tolerance (not proof of saturation, and no per-response latency bound): a burst well
    above max_conns=32 in flight must get only 200s or 502s from nginx, with at least one 200 during
    the burst, and the API must answer normally right after. /api/health is fast, so this burst may
    never reach the connection cap; capacity on a real host stays an open risk (threat model)."""
    from concurrent.futures import ThreadPoolExecutor

    def one(_):
        try:
            return request("GET", "/api/health")[0]
        except (OSError, http.client.HTTPException) as exc:
            return type(exc).__name__

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=128) as pool:
        results = list(pool.map(one, range(512)))
    took = time.monotonic() - start
    counts = {r: results.count(r) for r in set(results)}
    print(f"INFO burst of 512 requests, 128 at a time: {counts} in {took:.1f}s")
    check("burst answered with only 200 or 502", set(results) <= {200, 502}, counts)
    check("at least one success during the burst", counts.get(200, 0) >= 1, counts)
    check("whole burst finished within 60 s", took < 60, f"{took:.1f}s")
    after = [request("GET", "/api/health")[0] for _ in range(5)]
    check("API answers normally after the burst", after == [200] * 5, after)


def client_b():
    s, _, _ = request("POST", "/api/auth/login/options", "{}", [("Content-Type", "application/json")])
    check("a different client has its own bucket (200)", s == 200, s)
    try:
        socket.create_connection(API_DIRECT, 3).close()
        check("API not reachable directly", False, "connected to 10.90.0.20:8000")
    except OSError:
        check("API not reachable directly", True)


if __name__ == "__main__":
    if sys.argv[1] == "client-a":
        client_a(open(sys.argv[2]).read().strip())
    elif sys.argv[1] == "client-c":
        client_c()
    else:
        client_b()
    sys.exit(1 if FAILED else 0)
