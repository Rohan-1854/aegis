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
]


class BlockedRequest(Exception):
    """The request was refused for safety reasons."""


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    return not any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version)


def resolve_public(host: str, port: int) -> str:
    """Resolve host and return one IP, refusing if ANY answer is non-public."""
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
) -> FetchResult:
    """Fetch url safely. `follow_if(next_url)` decides whether to follow each redirect."""
    result = FetchResult()
    current = url
    for _ in range(max_redirects + 1):
        scheme, host, port, path = validate_url(current)
        ip = resolve_public(host, port)
        cls = _PinnedHTTPS if scheme == "https" else _PinnedHTTP
        conn = cls(host, ip, port, timeout)
        try:
            hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close", **(headers or {})}
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            status = resp.status
            location = resp.getheader("Location")
            resp_headers = resp.getheaders()
            content = resp.read(max_body + 1) if method != "HEAD" and not (300 <= status < 400) else b""
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise BlockedRequest(f"request failed: {type(e).__name__}") from e
        finally:
            conn.close()

        next_url = urljoin(current, location) if location and 300 <= status < 400 else None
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
