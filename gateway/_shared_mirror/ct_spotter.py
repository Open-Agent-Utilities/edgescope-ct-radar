"""Authenticated, bounded fallback for EdgeScope's certificate inventory."""
from __future__ import annotations

from collections import deque
from http.client import HTTPException as HTTPClientError
import json
import os
from pathlib import Path
from threading import Lock
from time import monotonic
import urllib.error
import urllib.parse
import urllib.request

from .edge_tools import CTProviderError

API_URL = "https://api.certspotter.com/v1/issuances"
CREDENTIAL_NAME = "edgescope-certspotter-token"
MAX_BYTES = 2 * 1024 * 1024
WINDOW_SECONDS = 3600
TOTAL_LIMIT = 10
PUBLIC_LIMIT = 4


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, message, headers, new_url):
        return None


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def read_key():
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if not directory:
        return None
    try:
        with (Path(directory) / CREDENTIAL_NAME).open(encoding="ascii") as handle:
            key = handle.read(513).strip()
    except (OSError, UnicodeError):
        return None
    if not key or len(key) > 512 or any(not 33 <= ord(char) <= 126 for char in key):
        return None
    return key


class CertSpotterSource:
    def __init__(self, key):
        self._key = key
        self._attempts = deque()
        self._lock = Lock()
        self._retry_at = 0

    @property
    def enabled(self):
        return bool(self._key)

    def _spend(self, public):
        with self._lock:
            now = monotonic()
            while self._attempts and now - self._attempts[0][0] >= WINDOW_SECONDS:
                self._attempts.popleft()
            if now < self._retry_at:
                raise CTProviderError("provider_cooldown")
            if len(self._attempts) >= TOTAL_LIMIT or (
                public and sum(is_public for _, is_public in self._attempts) >= PUBLIC_LIMIT
            ):
                raise CTProviderError("provider_budget")
            self._attempts.append((now, public))

    def _retry_later(self, error):
        try:
            delay = int(error.headers.get("Retry-After", "300"))
        except (TypeError, ValueError, AttributeError):
            delay = 300
        delay = min(WINDOW_SECONDS, max(30, delay)) if error.code == 429 else WINDOW_SECONDS
        with self._lock:
            self._retry_at = max(self._retry_at, monotonic() + delay)

    def fetch(self, domain, *, public):
        if not self.enabled:
            raise CTProviderError("not_configured")
        self._spend(public)
        query = urllib.parse.urlencode({
            "domain": domain, "include_subdomains": "true", "expand": "dns_names",
        })
        request = urllib.request.Request(
            API_URL + "?" + query,
            headers={"Accept": "application/json", "User-Agent": "EdgeScope CT lookup/1.0",
                     "Authorization": "Bearer " + self._key},
        )
        try:
            with _opener.open(request, timeout=16) as response:
                payload = response.read(MAX_BYTES + 1)
            if len(payload) > MAX_BYTES:
                raise CTProviderError("response_too_large")
            issuances = json.loads(payload)
        except urllib.error.HTTPError as error:
            if error.code in (401, 403, 429):
                self._retry_later(error)
            code = error.code
            error.close()
            raise CTProviderError(f"http_{code}") from None
        except TimeoutError:
            raise CTProviderError("timeout") from None
        except (OSError, ValueError, HTTPClientError):
            raise CTProviderError("unavailable") from None
        if not isinstance(issuances, list):
            raise CTProviderError("invalid_response")

        entries = []
        for issuance in issuances:
            names = issuance.get("dns_names") if isinstance(issuance, dict) else None
            if not isinstance(names, list):
                raise CTProviderError("invalid_response")
            valid = [name for name in names if isinstance(name, str) and not any(
                separator in name for separator in ("\r", "\n"))]
            entries.append({"name_value": "\n".join(valid), "not_before": issuance.get("not_before")})
        return entries
