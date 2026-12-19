"""Count the connection attempts one Site Scan makes, with no network traffic (threat model,
per-website budget row; chat.md #79-#83).

    cd backend && python -m tools.count_scan_attempts

Every outbound connection is charged to netguard.BUDGET in resolve_public() before DNS and before
connecting, so counting BUDGET.take() calls counts attempts. getaddrinfo is stubbed to answer one
public address and socket.create_connection refuses immediately, so no packet leaves the machine.
That models an unreachable site: each check fails at its first connection, and the scanner's own
retries (e.g. the second TLS probe) are included. It does not model redirect chains, which need
real responses; their worst case is code-derived (up to 6 hops for http and https, 3 for
security.txt; chat.md #31)."""
import collections
import socket

from scanner import netguard, sitescan


def count(deep: bool) -> collections.Counter:
    charges: collections.Counter = collections.Counter()
    real_take = netguard.BUDGET.take

    def take(host, *, resolver=False):
        charges["resolver" if resolver else "target"] += 1
        return real_take(host, resolver=resolver)

    def refuse(*a, **k):
        raise ConnectionRefusedError("refused (measurement)")

    saved = (netguard.BUDGET.take, socket.getaddrinfo, socket.create_connection)
    netguard.BUDGET.take = take
    socket.getaddrinfo = lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", port))]
    socket.create_connection = refuse
    try:
        netguard.BUDGET.__init__()
        try:
            sitescan.run("victim.test", deep)
        except Exception:
            pass  # an unreachable site may end the scan; the attempts made so far are what count
    finally:
        netguard.BUDGET.take, socket.getaddrinfo, socket.create_connection = saved
    return charges


if __name__ == "__main__":
    for deep in (False, True):
        c = count(deep)
        print(f"{'deep' if deep else 'passive'}: {c['target']} attempts at the site, {c['resolver']} DoH lookups")
