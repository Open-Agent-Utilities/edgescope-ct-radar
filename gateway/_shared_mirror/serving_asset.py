"""Verify the owned OAF-01 serving asset against GitHub Actions provenance."""
from __future__ import annotations

import base64
import binascii
import hashlib
from http.client import IncompleteRead
import json
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from . import release_proof
from .public_utility import utc_now


ASSET_PATH = "/assets/oaf01-release.js"
REPOSITORY = "Open-Agent-Utilities/edgescope-ct-radar"
WORKFLOW = ".github/workflows/oaf01-attest.yml"
REF = "refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
MAX_ASSET_BYTES = 16_384
MAX_BASE64 = ((MAX_ASSET_BYTES + 2) // 3) * 4
MAX_BUNDLE_BYTES = 32_768
MAX_BODY_BYTES = 64_000

DESCRIPTION = "Verify the fixed EdgeScope pilot asset against its GitHub Actions attestation and return a dated serving receipt."
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["artifact_base64", "bundle_json"],
    "properties": {
        "artifact_base64": {
            "type": "string", "minLength": 4, "maxLength": MAX_BASE64,
            "description": "Base64 of the original, identity-encoded CI asset.",
        },
        "bundle_json": {
            "type": "string", "minLength": 2, "maxLength": MAX_BUNDLE_BYTES,
            "description": "The original single Sigstore provenance bundle as a JSON string.",
        },
    },
}


def request_values(body):
    if set(body) != SCHEMA["properties"].keys():
        raise ValueError("Send the CI asset and one provenance bundle.")
    encoded, bundle = body["artifact_base64"], body["bundle_json"]
    if not isinstance(encoded, str) or not 4 <= len(encoded) <= MAX_BASE64:
        raise ValueError("The base64 asset must contain 1 to 16384 decoded bytes.")
    try:
        artifact = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Supply the asset as standard base64.") from None
    if not 1 <= len(artifact) <= MAX_ASSET_BYTES:
        raise ValueError("The asset must contain 1 to 16384 decoded bytes.")
    if not isinstance(bundle, str) or not 2 <= len(bundle) <= MAX_BUNDLE_BYTES:
        raise ValueError("Supply one UTF-8 provenance bundle of at most 32768 bytes.")
    try:
        size = len(bundle.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("The provenance bundle must be valid UTF-8.") from None
    if size > MAX_BUNDLE_BYTES:
        raise ValueError("The UTF-8 provenance bundle exceeds 32768 bytes.")
    try:
        parsed = json.loads(bundle)
    except (ValueError, RecursionError):
        raise ValueError("The provenance bundle must be a JSON object.") from None
    if not isinstance(parsed, dict):
        raise ValueError("The provenance bundle must be a JSON object.")
    return artifact, bundle


def verify_attestation(directory, artifact, bundle):
    verifier = directory / "gh"
    trust_root = directory / "trusted_root.jsonl"
    if not verifier.is_file() or not trust_root.is_file():
        return "attestation_verifier_unavailable"
    try:
        with TemporaryDirectory(prefix="edgescope-asset-") as workdir:
            expected = Path(workdir) / "expected.js"
            attestation = Path(workdir) / "bundle.json"
            expected.write_bytes(artifact)
            attestation.write_text(bundle, encoding="utf-8")
            result = subprocess.run(
                [str(verifier), "attestation", "verify", str(expected),
                 "--bundle", str(attestation), "--custom-trusted-root", str(trust_root),
                 "--repo", REPOSITORY, "--signer-workflow", f"{REPOSITORY}/{WORKFLOW}",
                 "--source-ref", REF, "--cert-oidc-issuer", ISSUER,
                 "--predicate-type", "https://slsa.dev/provenance/v1", "--deny-self-hosted-runners"],
                cwd=workdir,
                env={"PATH": "/usr/bin:/bin", "HOME": workdir,
                     "GH_CONFIG_DIR": workdir, "GH_PROMPT_DISABLED": "1",
                     "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=6, check=False,
            )
    except (OSError, subprocess.TimeoutExpired):
        return "attestation_verifier_unavailable"
    return None if result.returncode == 0 else "attestation_not_verified"


def _asset_response(response, _domain):
    metadata = {"status": response.status}
    cache = response.headers.get_all("CF-Cache-Status", [])
    if len(cache) == 1 and re.fullmatch(r"[A-Z_-]{1,24}", cache[0]):
        metadata["cache_status"] = cache[0]
    ages = response.headers.get_all("Age", [])
    if len(ages) == 1 and re.fullmatch(r"[0-9]{1,8}", ages[0]):
        metadata["age_seconds"] = int(ages[0])
    if response.status != 200 or response.headers.get_all("Content-Range"):
        return {**metadata, "reason": "unexpected_http_response"}
    if [value.strip().lower() for value in response.headers.get_all("Content-Encoding", [])] not in ([], ["identity"]):
        return {**metadata, "reason": "non_identity_encoding"}

    lengths = response.headers.get_all("Content-Length", [])
    transfers = response.headers.get_all("Transfer-Encoding", [])
    length = None
    if len(lengths) == 1 and not transfers and re.fullmatch(r"[0-9]{1,9}", lengths[0]):
        length = int(lengths[0])
        if length > MAX_ASSET_BYTES:
            return {**metadata, "reason": "asset_too_large"}
    elif lengths or [value.strip().lower() for value in transfers] != ["chunked"] or not response.chunked:
        return {**metadata, "reason": "unverifiable_body_length"}

    try:
        body = response.read(MAX_ASSET_BYTES + 1)
    except IncompleteRead:
        return {**metadata, "reason": "incomplete_body"}
    if len(body) > MAX_ASSET_BYTES:
        return {**metadata, "reason": "asset_too_large"}
    if length is not None and len(body) != length:
        return {**metadata, "reason": "incomplete_body"}
    return {**metadata, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}


def observe(directory, key_hash, artifact, bundle):
    domain = release_proof.DEMO_HOST
    authorization = release_proof.authorize_host(domain, key_hash)
    base = {
        "domain": domain, "path": ASSET_PATH,
        "authorization": authorization, "vantage": "edgescope_vps",
        "expected": None, "tls": None, "http": None,
        "attestation": {"status": "unverified"},
    }

    def receipt(status, reason=None, **fields):
        return {**base, **fields, "status": status, "reason": reason, "observed_utc": utc_now()}

    if authorization["status"] != "verified":
        return receipt("unknown", "authorization_not_verified")
    reason = verify_attestation(directory, artifact, bundle)
    if reason:
        return receipt("unknown", reason)

    digest = hashlib.sha256(artifact).hexdigest()
    base["expected"] = {"sha256": digest, "bytes": len(artifact)}
    base["attestation"] = {
        "status": "verified", "repository": REPOSITORY, "workflow": WORKFLOW,
        "source_ref": REF, "issuer": ISSUER,
    }
    address, reason = release_proof.public_address(domain)
    if not address:
        return receipt("unknown", reason)
    tls, http, reason = release_proof.https_observation(
        domain, address, asset_path=ASSET_PATH, read_response=_asset_response,
    )
    if http is None or "sha256" not in http:
        return receipt("unknown", reason or (http or {}).get("reason"), tls=tls, http=http)
    if http["sha256"] != digest:
        return receipt("fail", "asset_digest_mismatch", tls=tls, http=http)
    return receipt("pass", tls=tls, http=http)
