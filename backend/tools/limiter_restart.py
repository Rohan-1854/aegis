"""CI only. Check a real limiter window on either side of a clean Redis restart."""
import argparse
import os
import time

from redis.exceptions import BusyLoadingError, ConnectionError, TimeoutError

from app.core.config import Settings
from app.core.limits import RedisLimiter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("seed", "verify"))
    phase = parser.parse_args().phase
    key = os.environ["TEST_RESTART_KEY"]
    limiter = RedisLimiter(Settings(redis_host="127.0.0.1", redis_port=int(os.environ["TEST_REDIS_PORT"]),
                                    redis_password=os.environ["TEST_REDIS_PASSWORD"]))
    try:
        for _ in range(30):
            try:
                if limiter.client.ping():
                    break
            except (BusyLoadingError, ConnectionError, TimeoutError):
                pass
            time.sleep(1)
        else:
            raise RuntimeError("Limiter did not become ready")
        if phase == "seed" and limiter.retry_after(key, 1, 300) != 0:
            raise RuntimeError("Fresh restart-test bucket already occupied")
        if limiter.retry_after(key, 1, 300) <= 0:
            raise RuntimeError(f"Limiter window missing during {phase}")
        print(f"Limiter restart check: {phase} passed")
    finally:
        limiter.client.close()


if __name__ == "__main__":
    main()
