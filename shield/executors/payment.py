"""Charge a card through the payment service. The reply is rebuilt, never passed on."""

from __future__ import annotations

import http.client
import json
import re
import urllib.request

CHARGE_ID = re.compile(r"[A-Za-z0-9_-]{1,40}")
MAX_REPLY = 65536


class PaymentError(Exception):
    """The charge did not succeed. Carries nothing."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class PaymentExecutor:
    """Implements Executor. `url` is the payment service base URL."""

    def __init__(self, url: str, timeout: float = 10.0) -> None:
        self._url = url.rstrip("/") + "/charge"
        self._timeout = timeout
        # No proxy from the environment and no redirects: card data goes to `url` only.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def execute(self, run_id: str, values: dict[str, str], amount: float, idem_key: str) -> dict:
        # The payment service should deduplicate on (run_id, idem_key): a lost reply is retried.
        body = {
            "run_id": run_id,
            "card_number": values["card_number"],
            "card_expiry": values["card_expiry"],
            "full_name": values["full_name"],
            "amount_eur": amount,
            "idem_key": idem_key,
        }
        request = urllib.request.Request(
            self._url,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                reply = json.loads(response.read(MAX_REPLY))
        except (OSError, ValueError, http.client.HTTPException):
            raise PaymentError() from None
        if not isinstance(reply, dict) or reply.get("status") != "charged":
            raise PaymentError()
        return {"status": "charged", "charge_id": _clean_id(reply.get("charge_id"), values)}


def _clean_id(charge_id: object, values: dict[str, str]) -> str:
    """A charge id that could carry a value back to the agent is withheld.

    The money has moved by now, so this is not a failure: a retry would charge twice.
    """
    if not isinstance(charge_id, str) or not CHARGE_ID.fullmatch(charge_id):
        return "withheld"
    seen = _squash(charge_id)
    for value in map(_squash, values.values()):
        parts = [value]
        if value.isdigit() and len(value) > 8:
            parts = [value[i : i + 8] for i in range(len(value) - 7)]
        if any(part and part in seen for part in parts):
            return "withheld"
    return charge_id


def _squash(text: str) -> str:
    return "".join(c for c in text.lower() if c.isalnum())
