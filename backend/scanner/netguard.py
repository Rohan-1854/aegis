"""SSRF-hardened outbound HTTP for the scanner worker.

Every request to a URL we didn't choose ourselves goes through safe_request():
  * only http/https on ports 80/443, no credentials in the URL
  * the hostname is resolved once, every resolved IP must be public, and we
    connect to that exact IP (defeats DNS-rebinding between check and use)
  * redirects are followed manually and each hop is re-validated
  * short timeouts and a hard cap on response size
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from collections import deque

import certifi
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

ALLOWED_PORTS = {80, 443}
# Pinned CA bundle: consistent across OSes (Windows' store lacks some roots until fetched).
_TLS = ssl.create_default_context(cafile=certifi.where())
USER_AGENT = "AegisScanner/0.1 (+security research; no tracking)"

# Ranges that are "global" by ipaddress but still must never be reached.
_EXTRA_BLOCKED = [
    ipaddress.ip_network("100.64.0.0/10"),  # carrier-grade NAT
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64 can map to internal IPv4
    ipaddress.ip_network("192.88.99.0/24"),  # 6to4 relays, retired (RFC 7526)
    ipaddress.ip_network("168.63.129.16/32"),  # Azure's internal host service: public range, reachable only inside
    ipaddress.ip_network("fec0::/10"),  # old site-local addresses, still used inside some networks
    ipaddress.ip_network("2002::/16"),  # 6to4 can wrap an internal IPv4
]


class BlockedRequest(Exception):
    """The request was refused for safety reasons."""


class BudgetExceeded(BlockedRequest):
    """A connection budget is spent. Callers must not treat this as "nothing there":
    the scan fails as a whole (scanner/sitescan.py) and the API treats it as unavailable."""


# The DoH resolver we chose ourselves. Only our own lookups (doh(), first hop, this host) draw
# on the resolver allowance; the same host reached as a user target or redirect is an
# ordinary destination with ordinary limits (review chat.md #36).
RESOLVER_HOSTS = frozenset({"cloudflare-dns.com"})


class ConnectionBudget:
    """Sliding-window budget on outbound connection attempts, charged before DNS or connecting.

    Three caps, all checked on every attempt:
    - overall ceiling on every connection, resolver lookups included;
    - destinations: per host (covers redirect targets and probes, whoever asked for them)
      and in total;
    - resolver: a separate bounded allowance for our own DoH lookups.
    Memory is bounded: at most `max_hosts` tracked hosts; when full, only hosts whose
    window has fully expired are dropped, never live budgets, and a new host is refused if
    none can be dropped (fail closed). In-memory because the scanner runs as one process;
    several replicas need a shared, isolated coordinator first (chat.md #32). Starting
    values are policy, to be checked against local measurements before release.
    """

    def __init__(self, per_host: int = 60, targets_limit: int = 600, resolver_limit: int = 1200,
                 overall_limit: int = 1800, window: float = 60.0, max_hosts: int = 10_000, clock=time.monotonic):
        self.per_host, self.targets_limit, self.resolver_limit = per_host, targets_limit, resolver_limit
        self.overall_limit, self.window, self.max_hosts, self.clock = overall_limit, window, max_hosts, clock
        self._hosts: dict[str, deque[float]] = {}
        self._all: deque[float] = deque()
        self._targets: deque[float] = deque()
        self._resolver: deque[float] = deque()
        self._lock = threading.Lock()

    def _prune(self, q: deque[float], now: float) -> None:
        while q and q[0] <= now - self.window:
            q.popleft()

    def take(self, host: str, *, resolver: bool = False) -> None:
        host = host.lower().rstrip(".")
        if resolver and host not in RESOLVER_HOSTS:
            raise BlockedRequest("resolver allowance is only for the configured DoH resolver")
        with self._lock:
            now = self.clock()
            for q in (self._all, self._targets, self._resolver):
                self._prune(q, now)
            if len(self._all) >= self.overall_limit:
                raise BudgetExceeded("overall connection budget spent")
            if resolver:
                if len(self._resolver) >= self.resolver_limit:
                    raise BudgetExceeded("resolver allowance spent")
                self._resolver.append(now)
                self._all.append(now)
                return
            if len(self._targets) >= self.targets_limit:
                raise BudgetExceeded("destination budget spent")
            q = self._hosts.get(host)
            if q is None:
                if len(self._hosts) >= self.max_hosts:
                    for h in [h for h, hq in self._hosts.items() if not hq or hq[-1] <= now - self.window]:
                        del self._hosts[h]
                    if len(self._hosts) >= self.max_hosts:
                        raise BudgetExceeded("too many destinations in this window")
                q = self._hosts[host] = deque()
            self._prune(q, now)
            if len(q) >= self.per_host:
                raise BudgetExceeded("per-host connection budget spent")
            q.append(now)
            self._targets.append(now)
            self._all.append(now)


BUDGET = ConnectionBudget()


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    return not any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version)


def resolve_public(host: str, port: int, *, resolver: bool = False) -> str:
    """Resolve host and return one IP, refusing if ANY answer is non-public.

    Every outbound connection resolves through here first, so this is where an attempt is
    charged to the connection budget (before DNS, before connecting)."""
    BUDGET.take(host, resolver=resolver)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise BlockedRequest(f"cannot resolve {host}") from e
    ips = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
    if not ips:
        raise BlockedRequest(f"cannot resolve {host}")
    for ip in ips:
        if not is_public_ip(ip):
            raise BlockedRequest(f"{host} resolves to a non-public address")
    return str(sorted(ips, key=lambda x: x.version)[0])  # prefer IPv4


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout, context=_TLS)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        # Certificate is validated against the real hostname (SNI + hostname check).
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


DEADLINE = 15.0  # whole safe_request call, every hop included (policy value; see _Watchdog)
# Lookups in flight at once, abandoned ones included (they run until the OS resolver gives up).
# Below the scanner container's pids_limit (128, infra/docker-compose.yml), which counts threads.
MAX_LOOKUPS = 32
_lookups = threading.BoundedSemaphore(MAX_LOOKUPS)


class _Watchdog:
    """Ends a call that runs past its deadline or whose scan was abandoned. The per-operation
    `timeout` bounds each wait, not the total: a server sending one byte just inside it keeps a
    connection open for bytes x timeout (measured on loopback: 20 bytes at 0.5 s gaps under a 1 s
    timeout took 9.5 s; headers dripped the same way, 10 s). So a thread shuts the socket down
    once the deadline passes or the scan is abandoned. A read already blocked returns by its own
    `timeout` at the latest (on Windows it was observed to return at the next received byte), and
    every later read fails at once, so a call ends within deadline + timeout + TICK."""

    TICK = 0.1

    def __init__(self, deadline: float, cancelled):
        self.end = time.monotonic() + deadline
        self.cancelled = cancelled
        self.reason: str | None = None
        self.conn = None
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def remaining(self) -> float:
        return self.end - time.monotonic()

    def watch(self, conn) -> None:
        with self._lock:
            self.conn = conn

    def _run(self) -> None:
        while not self._done.wait(self.TICK):
            reason = "deadline" if self.remaining() <= 0 else "cancelled" if self.cancelled() else None
            if reason:
                with self._lock:
                    self.reason = reason
                    sock = getattr(self.conn, "sock", None)
                    if sock is not None:
                        try:  # the plain socket's shutdown: no TLS state touched from this thread
                            socket.socket.shutdown(sock, socket.SHUT_RDWR)
                        except OSError:
                            pass
                return

    def stop(self) -> None:
        self._done.set()
        self._thread.join()

    def check(self, cancelled) -> None:
        """Raise if this call may not start new network work (before a lookup or a connect)."""
        if self.reason:
            raise BlockedRequest(self.reason)
        if cancelled():
            raise BlockedRequest("cancelled")
        if self.remaining() <= 0:
            raise BlockedRequest("deadline")

    def resolve(self, cancelled, fn, *args, **kwargs):
        """Run a blocking lookup (getaddrinfo can't be interrupted) in a helper thread and stop
        waiting at the deadline or on cancellation. The abandoned lookup ends by the OS resolver's
        own timeout; its answer is discarded, so it can never lead to a connection."""
        box: dict = {}
        if not _lookups.acquire(blocking=False):  # full: refuse rather than add another thread
            raise BlockedRequest("resolver busy")

        def run():
            try:
                box["ok"] = fn(*args, **kwargs)
            except BaseException as e:  # re-raised in the caller's thread
                box["err"] = e
            finally:
                _lookups.release()  # when the lookup really ends, not when the caller gives up

        t = threading.Thread(target=run, daemon=True)
        try:
            t.start()
        except BaseException:
            _lookups.release()
            raise
        while t.is_alive():
            t.join(min(self.TICK, max(0.0, self.remaining())))
            if t.is_alive():
                self.check(cancelled)
        if "err" in box:
            raise box["err"]
        return box["ok"]


@dataclass
class Hop:
    url: str
    status: int
    location: str | None = None


@dataclass
class FetchResult:
    hops: list[Hop] = field(default_factory=list)
    final_url: str = ""
    status: int = 0
    body: bytes = b""
    stopped_reason: str | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)  # final response only

    def header(self, name: str) -> str | None:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), None)

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]


def validate_url(url: str) -> tuple[str, str, int, str]:
    try:
        return _validate_url(url)
    except ValueError as e:  # "http://[", names too long for DNS, invalid ports...
        raise BlockedRequest("invalid address") from e


def _validate_url(url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise BlockedRequest("only http/https allowed")
    if parts.username or parts.password:
        raise BlockedRequest("credentials in URL not allowed")
    host = parts.hostname
    if not host:
        raise BlockedRequest("missing host")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as e:
        raise BlockedRequest("invalid port") from e
    if port not in ALLOWED_PORTS:
        raise BlockedRequest(f"port {port} not allowed")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return scheme, host.encode("idna").decode(), port, path


def safe_request(
    url: str,
    method: str = "GET",
    *,
    max_redirects: int = 5,
    follow_if=lambda next_url: True,
    max_body: int = 512_000,
    timeout: float = 4.0,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    truncate: bool = False,
    resolver: bool = False,
    cancelled=lambda: False,
    deadline: float = DEADLINE,
) -> FetchResult:
    """Fetch url safely. `follow_if(next_url)` decides whether to follow each redirect.
    `cancelled()` is checked before every hop's lookup and connection (cooperative: an open
    connection is not interrupted, but no new one starts once it returns True).
    `deadline` bounds the whole call, DNS lookups included (to deadline + timeout + TICK); past
    it, or once `cancelled()` is True, no lookup is waited for, no connection is opened, and an
    open one is shut down (see _Watchdog)."""
    dog = _Watchdog(deadline, cancelled)
    try:
        return _request(url, method, max_redirects, follow_if, max_body, timeout, headers, body,
                        truncate, resolver, cancelled, dog)
    finally:
        dog.stop()


def _request(url, method, max_redirects, follow_if, max_body, timeout, headers, body, truncate,
             resolver, cancelled, dog: _Watchdog) -> FetchResult:
    result = FetchResult()
    current = url
    for hop in range(max_redirects + 1):
        dog.check(cancelled)
        scheme, host, port, path = validate_url(current)
        # redirects are ordinary targets
        ip = dog.resolve(cancelled, resolve_public, host, port, resolver=resolver and hop == 0)
        dog.check(cancelled)  # the lookup may have outlived the deadline or the scan: no connect then
        cls = _PinnedHTTPS if scheme == "https" else _PinnedHTTP
        conn = cls(host, ip, port, max(0.01, min(timeout, dog.remaining())))
        dog.watch(conn)
        try:
            hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close", **(headers or {})}
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            status = resp.status
            location = resp.getheader("Location")
            resp_headers = resp.getheaders()
            content = resp.read(max_body + 1) if method != "HEAD" and not (300 <= status < 400) else b""
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
            if dog.reason:
                raise BlockedRequest(dog.reason) from e
            raise BlockedRequest(f"request failed: {type(e).__name__}") from e
        finally:
            conn.close()
        if dog.reason:  # a shut-down read can end as a clean EOF; never treat that as the body
            raise BlockedRequest(dog.reason)

        try:
            next_url = urljoin(current, location) if location and 300 <= status < 400 else None
        except ValueError as e:
            raise BlockedRequest("invalid redirect") from e
        result.hops.append(Hop(current, status, next_url))
        result.final_url, result.status = current, status
        if not next_url:
            if len(content) > max_body:
                if not truncate:
                    raise BlockedRequest("response too large")
                content = content[:max_body]  # caller only needs the start (e.g. headers checks)
            result.body = content
            result.headers = resp_headers
            return result
        if not follow_if(next_url):
            result.final_url = next_url  # where it points, without visiting it
            result.stopped_reason = "not_followed"
            return result
        current = next_url
    result.stopped_reason = "too_many_redirects"
    return result


@dataclass
class TLSInfo:
    ok: bool
    error: str | None = None          # verification failure, in OpenSSL's words
    version: str | None = None        # e.g. TLSv1.3
    not_after: str | None = None      # certificate expiry, as reported by the server
    issuer: str | None = None
    error_is_certificate: bool = False  # a real certificate problem, not a network blip


def tls_probe(host: str, timeout: float = 5.0) -> TLSInfo:
    """Connect to host:443 (pinned, public IP only) and report on its certificate."""
    _, host, port, _ = validate_url(f"https://{host}/")
    ip = resolve_public(host, port)
    try:
        raw = socket.create_connection((ip, port), timeout)
    except OSError as e:
        return TLSInfo(ok=False, error=f"no HTTPS service ({type(e).__name__})")
    try:
        with _TLS.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
            return TLSInfo(ok=True, version=tls.version(), not_after=cert.get("notAfter"),
                           issuer=issuer.get("organizationName") or issuer.get("commonName"))
    except ssl.SSLCertVerificationError as e:
        return TLSInfo(ok=False, error=e.verify_message or "certificate not trusted", error_is_certificate=True)
    except (ssl.SSLError, OSError) as e:
        return TLSInfo(ok=False, error=f"TLS handshake failed ({type(e).__name__})")
    finally:
        raw.close()


def legacy_tls_accepted(host: str, timeout: float = 5.0) -> bool | None:
    """Best effort: does the server still accept TLS 1.0/1.1? None = couldn't test locally."""
    _, host, port, _ = validate_url(f"https://{host}/")
    ip = resolve_public(host, port)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # we only ask "would you talk TLS 1.1?"
    try:
        ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        # Deliberate: this probe asks whether the server still accepts TLS 1.0/1.1 (RFC 8996), so it must offer
        # legacy ciphers. Never used for data; run only for verified owners (scanner/sitescan.py run()).
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # nosemgrep: python.lang.security.audit.insecure-transport.ssl.no-set-ciphers.no-set-ciphers
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((ip, port), timeout) as raw, ctx.wrap_socket(raw, server_hostname=host):
            return True
    except ssl.SSLError:
        return False
    except OSError:
        return None
