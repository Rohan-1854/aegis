"""Sliding windows for a dedicated Redis instance. Zero means admitted."""
import hashlib
import hmac
import ipaddress
import secrets

from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry

from app.core.config import Settings


def network_key(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "unknown"
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.IPv6Network((int(address), 64), strict=False))
    return str(address)


# Prune, count and admit in a single atomic operation. Use Redis time so
# differences between API worker clocks cannot change the window.
# Opt into Redis script flags so an over-limit server rejects the entire
# script before the initial trim can permit a later allocating write.
_ADMIT = """#!lua
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
local window = tonumber(ARGV[1])
local key = KEYS[1]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
if redis.call('ZCARD', key) >= tonumber(ARGV[2]) then
    local first = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    return math.max(1, math.ceil((first[2] + window - now) / 1000))
end
redis.call('ZADD', key, now, ARGV[3])
redis.call('PEXPIRE', key, window)
return 0
"""


class RedisLimiter:
    def __init__(self, settings: Settings):
        password = settings.redis_password.get_secret_value()
        if not password or not settings.redis_host:
            raise ValueError("Redis host and password are required for shared rate limiting")
        # Rotating the password starts fresh windows. Old buckets expire normally.
        self._key = hmac.digest(password.encode(), b"aegis/limiter/v1", "sha256")
        self.client = Redis(
            host=settings.redis_host, port=settings.redis_port, username="limiter", password=password,
            socket_connect_timeout=0.5, socket_timeout=0.5, retry=Retry(NoBackoff(), 0),
            protocol=2, max_connections=32,
        )

    def retry_after(self, key: str, limit: int, window: int) -> int:
        digest = hmac.new(self._key, key.encode(), hashlib.sha256).hexdigest()
        return int(self.client.eval(_ADMIT, 1, "rl:" + digest, window * 1000, limit, secrets.token_hex(16)))
