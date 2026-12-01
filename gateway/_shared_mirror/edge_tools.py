"""Public CT inventory with explicit source and availability."""
from __future__ import annotations

import asyncio
from http.client import HTTPException as HTTPClientError
import json
import urllib.parse
import urllib.request

from .public_utility import utc_now

CT_BYTES = 6 * 1024 * 1024


class CTProviderError(RuntimeError):
    """Stable public reason for an incomplete provider result."""

    def __init__(self, reason, *, fallback_reason=None):
        super().__init__(reason)
        self.fallback_reason = fallback_reason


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
                unknown["fallback_source"] = "Cert Spotter"
                unknown["fallback_error"] = error.fallback_reason
            return unknown
        entries = await asyncio.to_thread(record, domain, result["subdomain_observations"])
        return {**result, "status": "observed", "subdomain_observations": entries, "observed_at": utc_now()}

    return await observations.get(("ct",domain), lookup, ttl=1200,
                                  cache_if=lambda snapshot: snapshot["status"] == "observed")


def limit_inventory(result, limit):
    kept = result["subdomains"][:limit]
    return {**result, "limit": limit, "subdomains": kept,
            "subdomain_observations": result["subdomain_observations"][:limit],
            "truncated": result["unique_subdomains"] is not None and result["unique_subdomains"] > len(kept)}


EDGE_PAGE = {
    "title": "Subdomain finder",
    "nav": "Subdomain finder",
    "description": "Find subdomains in public certificate logs and see when each name was observed.",
    "button": "Find subdomains",
    "kind": "ct",
    "notes": (
        "EdgeScope reads public Certificate Transparency entries from crt.sh. When the configured Cert Spotter fallback is used, it searches one page of unexpired certificates.",
        "A name in a certificate can be old, retired or still in use.",
        "The log-entry timestamp, certificate validity start and EdgeScope’s first local observation come from separate events. The dates describe the returned sample.",
        "The free page displays up to 30 names. Results show the number found in the provider response and whether the display was capped.",
    ),
}
