"""Compare two supplied receipts from the static script inventory."""
from datetime import datetime, timezone

from . import script_inventory
from .public_utility import utc_now


DESCRIPTION = "Compare two supplied EdgeScope static script inventory receipts for the same page."
MAX_URL_LENGTH = script_inventory.MAX_RECEIPT_URL_LENGTH
MAX_BODY_BYTES = 2 * script_inventory.MAX_REFERENCES * 6 * (MAX_URL_LENGTH + 64) + 32 * 1024
_COVERAGE_FLAGS = (
    "truncated",
    "base_unresolvable",
    "inert_markup_incomplete",
)
_URL = {"type": "string", "minLength": 1, "maxLength": MAX_URL_LENGTH}
_RECEIPT = {
    "type": "object",
    "required": ["page_url", "observed_utc", "evidence", "references", "coverage"],
    "properties": {
        "page_url": _URL,
        "observed_utc": {"type": "string", "minLength": 1, "maxLength": 40},
        "evidence": {"const": script_inventory.EVIDENCE},
        "inventory_version": {"type": "integer", "const": script_inventory.VERSION},
        "references": {
            "type": "array", "maxItems": script_inventory.MAX_REFERENCES,
            "items": {
                "type": "object", "required": ["url", "occurrences"],
                "properties": {"url": _URL, "occurrences": {"type": "integer", "minimum": 1}},
            },
        },
        "coverage": {
            "type": "object", "required": [*_COVERAGE_FLAGS, "unresolved", "reference_limit"],
            "properties": {
                **{name: {"type": "boolean"} for name in _COVERAGE_FLAGS},
                "unresolved": {"type": "integer", "minimum": 0},
                "reference_limit": {"type": "integer", "const": script_inventory.MAX_REFERENCES},
            },
        },
    },
}
SCHEMA = {
    "type": "object", "required": ["baseline", "current"], "additionalProperties": False,
    "properties": {"baseline": _RECEIPT, "current": _RECEIPT},
}


def _canonical_url(raw):
    if not isinstance(raw, str) or not 1 <= len(raw) <= MAX_URL_LENGTH:
        raise ValueError
    raw.encode("utf-8")
    origin, normalized = script_inventory._url(raw, max_length=MAX_URL_LENGTH)
    if normalized != raw:
        raise ValueError
    return origin


def _observation_time(raw):
    if not isinstance(raw, str) or not 1 <= len(raw) <= 40:
        raise ValueError
    observed = datetime.fromisoformat(raw.removesuffix("Z") + "+00:00" if raw.endswith("Z") else raw)
    if observed.tzinfo is None:
        raise ValueError
    return observed.astimezone(timezone.utc).isoformat()


def _read_receipt(raw, label):
    try:
        if not isinstance(raw, dict) or raw.get("evidence") != script_inventory.EVIDENCE:
            raise ValueError
        version = raw.get("inventory_version", 1)
        if type(version) is not int or version != script_inventory.VERSION:
            raise ValueError
        page = raw["page_url"]
        page_origin = _canonical_url(page)
        timestamp = _observation_time(raw["observed_utc"])
        references = raw["references"]
        if not isinstance(references, list) or len(references) > script_inventory.MAX_REFERENCES:
            raise ValueError
        urls = set()
        for reference in references:
            if not isinstance(reference, dict):
                raise ValueError
            url, occurrences = reference["url"], reference["occurrences"]
            if (_canonical_url(url) == page_origin or url in urls
                    or type(occurrences) is not int or occurrences < 1):
                raise ValueError
            urls.add(url)
        coverage = raw["coverage"]
        if not isinstance(coverage, dict) or type(coverage.get("reference_limit")) is not int:
            raise ValueError
        if coverage["reference_limit"] != script_inventory.MAX_REFERENCES:
            raise ValueError
        if type(coverage["unresolved"]) is not int or coverage["unresolved"] < 0:
            raise ValueError
        if any(type(coverage[name]) is not bool for name in _COVERAGE_FLAGS):
            raise ValueError
        reasons = [name for name in _COVERAGE_FLAGS if coverage[name]]
        if coverage["unresolved"]:
            reasons.append("unresolved_references")
        return page, timestamp, urls, reasons
    except (KeyError, ValueError, OverflowError):
        raise ValueError(f"Send a supported EdgeScope inventory receipt as {label}.") from None


def compare(body):
    if set(body) != {"baseline", "current"}:
        raise ValueError("Send one baseline and one current script inventory receipt.")
    baseline_page, baseline_at, baseline_urls, baseline_reasons = _read_receipt(body["baseline"], "baseline")
    current_page, current_at, current_urls, current_reasons = _read_receipt(body["current"], "current")
    if baseline_page != current_page:
        raise ValueError("The baseline and current receipts must have the same normalized page URL.")
    only_current = sorted(current_urls - baseline_urls)
    only_baseline = sorted(baseline_urls - current_urls)
    return {
        "page_url": current_page, "observed_utc": utc_now(),
        "baseline_observed_utc": baseline_at, "current_observed_utc": current_at,
        "inventory_version": script_inventory.VERSION, "evidence": "supplied_static_inventory_pair",
        "status": "partial" if baseline_reasons or current_reasons else "complete",
        "added": [] if baseline_reasons else only_current,
        "removed": [] if current_reasons else only_baseline,
        "unconfirmed_additions": only_current if baseline_reasons else [],
        "unconfirmed_removals": only_baseline if current_reasons else [],
        "coverage": {"baseline": {"status": "partial" if baseline_reasons else "complete", "reasons": baseline_reasons},
                     "current": {"status": "partial" if current_reasons else "complete", "reasons": current_reasons}},
    }
