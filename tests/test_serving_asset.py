"""Provenance and response boundaries for the fixed serving-asset proof."""
from hashlib import sha256
from http.client import HTTPResponse
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from _shared_mirror import serving_asset as asset


class Socket:
    def __init__(self, response):
        self.response = response

    def makefile(self, _mode):
        return BytesIO(self.response)


def read(headers, body=b"", *, status="200 OK"):
    response = HTTPResponse(Socket(f"HTTP/1.1 {status}\r\n{headers}\r\n".encode() + body))
    response.begin()
    return asset._asset_response(response, "edge-compliance-node.org")


class ServingAssetTests(TestCase):
    def test_request_has_only_bounded_artifact_and_one_bundle_object(self):
        fields = {"artifact_base64": "YWJj", "bundle_json": "{}"}
        self.assertEqual(asset.request_values(fields), (b"abc", "{}", None, None))
        signed = '{"description":"release — baseline"}'
        self.assertEqual(asset.request_values({**fields, "bundle_json": signed}), (b"abc", signed, None, None))
        for changes in ({"domain": "example.org"}, {"artifact_base64": "????"},
                        {"artifact_base64": "AAAA" * 5500}, {"bundle_json": "[]"},
                        {"bundle_json": '{"value":"' + "é" * 16384 + '"}'},
                        {"bundle_json": '{"value":"\ud800"}'}, {"bundle_json": " " * 33000}):
            with self.subTest(changes=list(changes)), self.assertRaises(ValueError):
                asset.request_values({**fields, **changes})

    def test_requires_full_identity_response(self):
        self.assertEqual(read("Content-Length: 3\r\nCF-Cache-Status: HIT\r\nAge: 5\r\n", b"abc"),
                         {"status": 200, "sha256": sha256(b"abc").hexdigest(), "bytes": 3,
                          "cache_status": "HIT", "age_seconds": 5})
        self.assertEqual(read("Transfer-Encoding: chunked\r\n", b"3\r\nabc\r\n0\r\n\r\n")["sha256"],
                         sha256(b"abc").hexdigest())
        incomplete = read("Transfer-Encoding: chunked\r\n", b"3\r\nabc\r\n")
        self.assertEqual(incomplete["reason"], "incomplete_body")
        self.assertNotIn("sha256", incomplete)
        for headers, body, status, reason in (
            ("Content-Length: 9\r\n", b"abc", "200 OK", "incomplete_body"),
            ("Content-Length: 16385\r\n", b"", "200 OK", "asset_too_large"),
            ("Content-Length: 3\r\nContent-Encoding: gzip\r\n", b"abc", "200 OK", "non_identity_encoding"),
            ("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n", b"abc", "200 OK", "unverifiable_body_length"),
            ("Content-Length: 3\r\nContent-Length: 3\r\n", b"abc", "200 OK", "unverifiable_body_length"),
            ("Connection: close\r\n", b"abc", "200 OK", "unverifiable_body_length"),
            ("Content-Length: 3\r\nContent-Range: bytes 0-2/9\r\n", b"abc", "200 OK", "unexpected_http_response"),
            ("Content-Length: 3\r\n", b"abc", "206 Partial Content", "unexpected_http_response"),
            ("Content-Length: 3\r\n", b"abc", "302 Found", "unexpected_http_response"),
        ):
            with self.subTest(reason=reason, headers=headers):
                data = read(headers, body, status=status)
                self.assertEqual(data["reason"], reason)
                self.assertNotIn("sha256", data)

    def test_bad_attestation_or_lost_authority_does_not_probe(self):
        with patch.object(asset.release_proof, "public_address") as dns:
            with patch.object(asset, "verify_attestation", return_value="attestation_not_verified"):
                result = asset.observe(Path("."), "key", b"abc", "{}")
                self.assertEqual(result["status"], "unknown")
                self.assertEqual(result["reason"], "attestation_not_verified")
                self.assertIsNone(result["expected"])
            with patch.object(asset.release_proof, "authorize_host", return_value={"status": "required"}):
                result = asset.observe(Path("."), "key", b"abc", "{}")
                self.assertEqual(result["reason"], "authorization_not_verified")
            dns.assert_not_called()

    def test_only_a_complete_different_digest_fails(self):
        with patch.object(asset, "verify_attestation", return_value=None), \
             patch.object(asset.release_proof, "public_address", return_value=("1.1.1.1", None)), \
             patch.object(asset.release_proof, "https_observation") as probe:
            tls = {"status": "verified"}
            probe.return_value = (tls, read("Content-Length: 3\r\n", b"abc"), None)
            match = asset.observe(Path("."), "key", b"abc", "{}")
            self.assertEqual(match["status"], "pass")
            probe.assert_called_once_with("edge-compliance-node.org", "1.1.1.1",
                                          asset_path=asset.ASSET_PATH, read_response=asset._asset_response)
            mismatch = asset.observe(Path("."), "key", b"xyz", "{}")
            self.assertEqual(mismatch["status"], "fail")
            self.assertEqual(mismatch["reason"], "asset_digest_mismatch")
            probe.return_value = (tls, {"status": 200, "reason": "incomplete_body"}, None)
            self.assertEqual(asset.observe(Path("."), "key", b"abc", "{}")["status"], "unknown")

    def test_verifier_uses_owned_paths_and_fixed_identity(self):
        with TemporaryDirectory() as workdir:
            directory = Path(workdir)
            self.assertEqual(asset.verify_attestation(directory, b"abc", "{}"), "attestation_verifier_unavailable")
            (directory / "gh").touch()
            (directory / "trusted_root.jsonl").touch()
            with patch.object(asset.subprocess, "run") as process:
                process.return_value.returncode = 1
                self.assertEqual(asset.verify_attestation(directory, b"abc", "{}"), "attestation_not_verified")
                args = process.call_args.args[0]
                self.assertEqual(args[0], str(directory / "gh"))
                for flag, exact in (("--repo", asset.REPOSITORY), ("--source-ref", "refs/heads/main"),
                                    ("--signer-workflow", f"{asset.REPOSITORY}/{asset.WORKFLOW}"),
                                    ("--cert-oidc-issuer", asset.ISSUER)):
                    self.assertEqual(args[args.index(flag) + 1], exact)
                self.assertNotIn("GH_TOKEN", process.call_args.kwargs["env"])
                self.assertFalse(Path(args[3]).exists())
