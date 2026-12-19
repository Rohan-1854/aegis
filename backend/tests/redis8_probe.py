"""Disposable Redis 8 CI probe. Never target a deployment."""
import os
import sys

import pytest
from fastapi import HTTPException
from redis.exceptions import NoPermissionError, OutOfMemoryError

from app.core import security
from app.core.config import Settings
from app.core import limits
from app.core.limits import RedisLimiter


def probe(stage):
    shared = RedisLimiter(Settings(redis_host="127.0.0.1", redis_port=int(os.environ["TEST_REDIS_PORT"]),
                                   redis_password=os.environ["TEST_REDIS_PASSWORD"]))
    try:
        if stage == "before":
            assert shared.retry_after("restart", 1, 180) == 0
            seconds, micros = shared.client.time()
            assert seconds > 0 and 0 <= micros < 1_000_000
            with pytest.raises(NoPermissionError):
                shared.client.config_get("maxmemory")
        elif stage == "after":
            remaining = shared.retry_after("restart", 1, 180)
            print("Remaining seconds after restart:", remaining)
            assert 0 < remaining <= 180
        elif stage == "pressure":
            updated = limits._ADMIT
            assert updated.startswith("#!lua\n")
            limits._ADMIT = updated.removeprefix("#!lua")
            try:
                print("Legacy script admitted:", shared.retry_after("baseline", 1, 30) == 0)
            except OutOfMemoryError:
                print("Legacy script refused on memory pressure")
            finally:
                limits._ADMIT = updated
            with pytest.raises(OutOfMemoryError):
                shared.retry_after("pressure", 1, 30)
            security.limiter = shared
            for bucket in ("auth", "vault_keys"):
                with pytest.raises(HTTPException) as failure:
                    security._enforce(bucket, "ip:unknown", 1)
                assert failure.value.status_code == 503
        else:
            raise ValueError("Unknown stage")
    finally:
        shared.client.close()


if __name__ == "__main__":
    probe(sys.argv[1])
