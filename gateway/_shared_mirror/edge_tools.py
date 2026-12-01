"""Public CT inventory with explicit source and availability."""
from __future__ import annotations

import asyncio
from collections import deque
from datetime import date
from threading import Lock
from time import monotonic
from http.client import HTTPException as HTTPClientError
import json
import urllib.parse
import urllib.request

from .public_utility import utc_now

CT_BYTES = 6 * 1024 * 1024


class CTProviderError(RuntimeError):
    """Stable public reason for an incomplete provider result."""

    def __init__(self, reason, *, fallback_reason=None, fallback_source="Cert Spotter"):
        super().__init__(reason)
        self.fallback_reason = fallback_reason
        self.fallback_source = fallback_source


def fetch_crt_sh(domain):
    query = urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
    request = urllib.request.Request("https://crt.sh/?" + query,
                                     headers={"User-Agent": "EdgeScope CT lookup/1.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=16) as response:
            payload = response.read(CT_BYTES + 1)
        if len(payload) > CT_BYTES:
            raise CTProviderError("response_too_large")
        entries = json.loads(payload)
    except urllib.error.HTTPError as error:
        raise CTProviderError(f"http_{error.code}") from None
    except TimeoutError:
        raise CTProviderError("timeout") from None
    except (OSError, ValueError, HTTPClientError):
        raise CTProviderError("unavailable") from None
    if not isinstance(entries, list):
        raise CTProviderError("invalid_response")
    return [entry for entry in entries if isinstance(entry, dict)]


_CRT_LIVE_URL = "https://crt.live/api/v1/domain/"
_CRT_LIVE_LIMIT = 200
_CRT_LIVE_MAX_PER_MINUTE = 30
_crt_live_requests = deque()
_crt_live_lock = Lock()
_crt_live_retry_at = 0


class _NoIndexRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, message, headers, new_url):
        return None


_crt_live_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoIndexRedirect())


def fetch_crt_live(domain):
    """Read one bounded page of log-entry days from the public name index."""
    global _crt_live_retry_at
    with _crt_live_lock:
        now = monotonic()
        while _crt_live_requests and now - _crt_live_requests[0] >= 60:
            _crt_live_requests.popleft()
        if now < _crt_live_retry_at or len(_crt_live_requests) >= _CRT_LIVE_MAX_PER_MINUTE:
            raise CTProviderError("provider_budget")
        _crt_live_requests.append(now)

    query = urllib.parse.urlencode({"sort":"name","limit":_CRT_LIVE_LIMIT})
    url = _CRT_LIVE_URL + urllib.parse.quote(domain, safe="") + "?" + query
    request = urllib.request.Request(url, headers={"Accept":"application/json","User-Agent":"EdgeScope CT lookup/1.0"})
    try:
        with _crt_live_opener.open(request, timeout=8) as response:
            payload = response.read(256 * 1024 + 1)
        if len(payload) > 256 * 1024:
            raise CTProviderError("response_too_large")
        document = json.loads(payload)
    except urllib.error.HTTPError as error:
        if error.code == 429:
            try:
                delay = int(error.headers.get("Retry-After", "60"))
            except (TypeError, ValueError, AttributeError):
                delay = 60
            with _crt_live_lock:
                _crt_live_retry_at = max(_crt_live_retry_at, monotonic() + min(3600, max(30, delay)))
        code = error.code
        error.close()
        raise CTProviderError(f"http_{code}") from None
    except TimeoutError:
        raise CTProviderError("timeout") from None
    except (OSError, ValueError, HTTPClientError):
        raise CTProviderError("unavailable") from None
    apex = document.get("apex") if isinstance(document, dict) else None
    if not isinstance(apex, str) or not (domain == apex or domain.endswith("." + apex)):
        raise CTProviderError("invalid_response")
    names = document.get("names")
    if (not isinstance(names, list) or len(names) > _CRT_LIVE_LIMIT
            or type(document.get("has_more")) is not bool or type(document.get("total_capped")) is not bool):
        raise CTProviderError("invalid_response")
    days = {}
    for entry in names:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or "\n" in name or "\r" in name:
            continue
        name = name.strip().lower().rstrip(".")
        if name.startswith("*.") or not name.endswith("." + domain):
            continue
        try:
            value = entry.get("first_seen")
            day = date.fromisoformat(value).isoformat()
            if day != value:
                day = None
        except (ValueError, TypeError):
            day = None
        if name not in days or (day and (not days[name] or day < days[name])):
            days[name] = day
    return days, document["has_more"] or document["total_capped"]


async def observe_inventory(domain, summarize, record, observations):
    async def lookup():
        try:
            result = await asyncio.to_thread(summarize, domain)
        except RuntimeError as error:
            reason = str(error) if isinstance(error, CTProviderError) else "unavailable"
            unknown = {"domain": domain, "status": "unknown", "provider_error": reason, "total_certs": None,
                       "unique_subdomains": None, "subdomains": [], "subdomain_observations": [],
                       "timestamp_source": "crt.sh", "observed_at": utc_now()}
            if isinstance(error, CTProviderError) and error.fallback_reason:
                unknown["fallback_source"] = error.fallback_source
                unknown["fallback_error"] = error.fallback_reason
            return unknown
        entries = await asyncio.to_thread(record, domain, result["subdomain_observations"])
        return {**result, "status": "observed", "subdomain_observations": entries, "observed_at": utc_now()}

    return await observations.get(("ct",domain), lookup, ttl=1200,
                                  cache_if=lambda snapshot: snapshot["status"] == "observed")


def limit_inventory(result, limit):
    kept = result["subdomains"][:limit]
    display_limited = result["unique_subdomains"] is not None and result["unique_subdomains"] > len(kept)
    return {**result, "limit": limit, "subdomains": kept,
            "subdomain_observations": result["subdomain_observations"][:limit],
            "display_truncated": display_limited,
            "truncated": display_limited or result.get("provider_sample_limited", False)}


EDGE_PAGE = {
    "title": "Subdomain finder",
    "nav": "Subdomain finder",
    "description": "Find subdomains in public certificate logs and see when each name was observed.",
    "button": "Find subdomains",
    "kind": "ct",
    "notes": (
        "EdgeScope checks crt.sh first. If it returns no matching names or is unavailable, the public crt.live index can supply dated names. A configured Cert Spotter account handles crt.sh outages. Each fallback identifies its source and reads one page.",
        "A name in a certificate can be old, retired or still in use.",
        "The log-entry timestamp, certificate validity start and EdgeScope’s first local observation come from separate events. The dates describe the returned sample.",
        "The free page displays up to 30 names. Results show the number found in the provider response and whether the display was capped.",
    ),
}
