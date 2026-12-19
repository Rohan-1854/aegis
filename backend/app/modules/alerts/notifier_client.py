"""Pinned, worker-initiated API for the isolated notifier."""
from __future__ import annotations

import httpx

from app.core.config import get_settings
from app.core.scanner_client import InternalServiceUnavailable, internal_client
from app.modules.alerts import senders


def _post(path: str, payload: dict, timeout: float = 10) -> dict:
    s = get_settings()
    try:
        with internal_client(s.notifier_url, s.notifier_ca_file, s.notifier_token, timeout,
                             token_header="X-Notifier-Token") as client:
            response = client.post(path, json=payload)
    except httpx.TimeoutException:
        raise senders.DeliveryTimeout() from None
    except (httpx.HTTPError, InternalServiceUnavailable) as e:
        raise senders.SendError(f"notifier: {type(e).__name__}") from None
    if response.status_code == 410:
        raise senders.GoneError("destination unavailable")
    if 400 <= response.status_code < 500 and response.status_code != 429:
        raise senders.RejectedError()
    if response.status_code != 200:
        raise senders.SendError(f"notifier: http_{response.status_code}")
    try:
        result = response.json()
    except ValueError:
        raise senders.SendError("notifier: invalid response") from None
    if not isinstance(result, dict):
        raise senders.SendError("notifier: invalid response")
    return result


def deliver(payload: dict) -> None:
    if _post("/v1/deliver", payload) != {"status": "accepted"}:
        raise senders.SendError("notifier: invalid response")


def telegram_updates(offset: int) -> tuple[list[dict], int]:
    result = _post("/v1/telegram/updates", {"offset": offset}, timeout=10)
    updates = result.get("updates")
    next_offset = result.get("next_offset")
    if (not isinstance(updates, list) or len(updates) > 50
            or isinstance(next_offset, bool) or not isinstance(next_offset, int) or next_offset < offset):
        raise senders.SendError("notifier: invalid update response")
    bounded = []
    for update in updates:
        if (not isinstance(update, dict) or set(update) != {"update_id", "chat_id", "text"}
                or isinstance(update["update_id"], bool) or not isinstance(update["update_id"], int)
                or isinstance(update["chat_id"], bool) or not isinstance(update["chat_id"], int)
                or update["chat_id"] <= 0 or not isinstance(update["text"], str)
                or len(update["text"]) > 128):
            raise senders.SendError("notifier: invalid update response")
        bounded.append(update)
    if bounded and next_offset <= max(update["update_id"] for update in bounded):
        raise senders.SendError("notifier: invalid update response")
    return bounded, next_offset
