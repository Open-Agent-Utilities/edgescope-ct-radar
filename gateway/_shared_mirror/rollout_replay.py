"""Replay a supplied EdgeScope serving-asset rollout timeline."""
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from . import serving_asset
from .public_utility import utc_now

DESCRIPTION = "Assess supplied EdgeScope serving-asset receipts through baseline, deployment and optional rollback."
MAX_BODY_BYTES = 48 * 1024
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class Check(BaseModel):
    status: str = Field(max_length=32)


class Expected(BaseModel):
    sha256: Digest


class ObservedAsset(BaseModel):
    status: int | None = Field(default=None, strict=True)
    sha256: Digest | None = None
    cache_status: str | None = Field(default=None, max_length=40)


class Receipt(BaseModel):
    domain: str = Field(max_length=253)
    path: str = Field(max_length=512)
    vantage: str = Field(max_length=40)
    observed_utc: str = Field(max_length=40)
    status: Literal["pass", "fail", "unknown"]
    reason: str | None = Field(default=None, max_length=96)
    authorization: Check
    attestation: Check
    expected: Expected | None = None
    tls: Check | None = None
    http: ObservedAsset | None = None


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    phase: Literal["baseline", "deploy", "rollback"]
    receipt: Receipt


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    baseline_sha256: Digest
    candidate_sha256: Digest
    observations: list[Observation] = Field(min_length=2, max_length=12)


def _inline_schema():
    schema = Request.model_json_schema(mode="validation")
    models = schema.pop("$defs")

    def inline(value):
        if isinstance(value, dict):
            if "$ref" in value:
                return inline(models[value["$ref"].split("/")[-1]])
            return {key: inline(item) for key, item in value.items()}
        if isinstance(value, list):
            return [inline(item) for item in value]
        return value

    return inline(schema)


SCHEMA = _inline_schema()
ORDER = ("baseline", "deploy", "rollback")


def _timestamp(value):
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if when.tzinfo is None:
            raise ValueError
        return when.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Supply timezone-aware observation timestamps.") from None


def _assessment(receipt, expected, baseline, phase):
    if receipt.status == "unknown":
        return "unknown", receipt.reason or "source_observation_unknown"
    if (receipt.authorization.status != "verified" or receipt.attestation.status != "verified"
            or receipt.tls is None or receipt.tls.status != "verified"):
        return "unknown", "verification_evidence_missing"
    if receipt.expected is None or receipt.expected.sha256 != expected:
        return "unknown", "expected_digest_mismatch"
    if receipt.http is None or receipt.http.status != 200 or receipt.http.sha256 is None:
        return "unknown", "complete_http_evidence_missing"
    digest, cache = receipt.http.sha256, receipt.http.cache_status
    if receipt.status == "pass" and digest == expected:
        return "matches", None
    if receipt.status == "fail" and receipt.reason == "asset_digest_mismatch" and digest != expected:
        if phase == "deploy" and digest == baseline and cache in ("HIT", "STALE", "UPDATING"):
            return "cached_baseline", "observed_baseline_at_cache"
        return "differs", "asset_digest_mismatch"
    return "unknown", "inconsistent_receipt"


def replay(body):
    baseline, candidate = body.baseline_sha256, body.candidate_sha256
    if baseline == candidate:
        raise ValueError("Baseline and candidate digests must differ.")
    phases = [ORDER.index(item.phase) for item in body.observations]
    if phases != sorted(phases) or phases.count(0) != 1 or 1 not in phases:
        raise ValueError("Send one baseline, then deployments, then any rollback observations.")

    timeline = []
    previous = None
    tied = False
    latest_allowed = datetime.now(timezone.utc) + timedelta(minutes=5)
    for item in body.observations:
        source = item.receipt
        if (source.domain, source.path, source.vantage) != (
                serving_asset.release_proof.DEMO_HOST, serving_asset.ASSET_PATH, "edgescope_vps"):
            raise ValueError("Every observation must use the fixed pilot host, asset path and vantage.")
        when = _timestamp(source.observed_utc)
        if when > latest_allowed:
            raise ValueError("Observations cannot be more than five minutes ahead.")
        if previous is not None and when < previous:
            raise ValueError("Observation timestamps cannot move backwards.")
        tied = tied or when == previous
        previous = when
        expected = candidate if item.phase == "deploy" else baseline
        status, reason = _assessment(source, expected, baseline, item.phase)
        timeline.append({"phase": item.phase, "observed_utc": when.isoformat(), "status": status, "reason": reason,
                         "observed_sha256": source.http.sha256 if source.http else None,
                         "cache_status": source.http.cache_status if source.http else None})
    last = timeline[-1]
    deployments = [step for step in timeline if step["phase"] == "deploy"]
    seen_candidate = any(step["status"] == "matches" for step in deployments)
    status = "inconclusive"
    reason = "latest_evidence_unknown"
    if timeline[0]["status"] != "matches":
        reason = "baseline_unconfirmed"
    elif last["status"] == "matches":
        if last["phase"] == "deploy":
            status, reason = "deploy_verified", None
        elif seen_candidate:
            status, reason = "rollback_verified", None
        else:
            reason = "candidate_never_observed"
    elif last["status"] == "cached_baseline":
        status, reason = "deploy_pending", last["reason"]
    elif last["status"] == "differs":
        status, reason = "observed_mismatch", last["reason"]
    return {"receipt_version": 1, "observed_utc": utc_now(), "provenance": "caller_supplied_receipts",
            "domain": serving_asset.release_proof.DEMO_HOST, "path": serving_asset.ASSET_PATH,
            "vantage": "edgescope_vps", "status": status, "reason": reason,
            "baseline_sha256": baseline, "candidate_sha256": candidate,
            "ordering": "caller_order_with_equal_timestamps" if tied else "strict_timestamp_order",
            "candidate_observed": seen_candidate, "timeline": timeline}
