---
name: edgescope-serving-proof
description: Verify the CI-attested asset served by the fixed EdgeScope pilot. Use for a deploy, stale-cache check, or rollback when the original asset and signed GitHub Actions bundle are available.
---

# Verify the served EdgeScope asset

1. Connect EdgeScope at `https://edge-compliance-node.org/mcp` with an eligible caller key. Confirm the request is for EdgeScope’s built-in pilot host and asset. Obtain the exact original bytes from the authorized CI run and its corresponding single Sigstore provenance bundle.
2. Call `esc_serving_asset` with `artifact_base64` holding the original bytes and `bundle_json` holding the original bundle as a JSON string. Preserve the artifact bytes exactly. The route chooses the fixed serving origin and path. Verify both arguments before calling and keep the caller key out of the evidence.
3. Store the timestamp, expected and observed digest, attestation state, cache headers, and result. A `pass` confirms the attested bytes from the observed vantage. A verified `fail` with `asset_digest_mismatch` can indicate stale cache while the candidate is at origin. An `unknown` result requires investigation of the reported evidence gap. When checking cache expiry or rollback, repeat the same observation against the expected bundle for that phase and store a new receipt.
4. Pair each receipt with the exact release and phase. A newer observation appends evidence to the run. Preserve earlier failures and unknowns for the audit trail.

Dry-run against the controlled pilot fixture: with the baseline asset at the edge, a valid candidate bundle produces `asset_digest_mismatch`. The same candidate produces `pass` after the edge serves it. Pairing an artifact with a different bundle produces `unknown` before an HTTPS observation.
