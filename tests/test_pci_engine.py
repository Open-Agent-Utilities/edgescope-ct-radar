"""Unit tests for EdgeScope v2.0.0 Hybrid PCI DSS 4.0.1 Compliance Engine."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

GATEWAY_DIR = Path(__file__).resolve().parents[1] / "gateway"
SHARED_DIR = Path(__file__).resolve().parents[2] / "_shared"
sys.path.insert(0, str(GATEWAY_DIR))
sys.path.insert(0, str(SHARED_DIR))

import paid_catalog
import pci_engine
import signing


class PciEngineTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.key_path = Path(self.tmp.name) / "test-es-ed25519.pem"

    def tearDown(self):
        self.tmp.cleanup()

    def test_ssrf_blocks_private_loopback_cgnat_and_bad_ports(self):
        for bad in ("127.0.0.1", "10.0.0.1", "172.16.5.1", "192.168.0.1", "169.254.169.254", "100.64.0.10", "::1", "fe80::1"):
            self.assertFalse(pci_engine.is_global_ip(bad))
        for good in ("1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"):
            self.assertTrue(pci_engine.is_global_ip(good))
        for bad_url in ("http://127.0.0.1/pay", "https://localhost/pay", "https://example.com:8443/pay", "https://user:pass@example.com/pay"):
            with self.assertRaises(ValueError):
                pci_engine.normalize_public_url(bad_url)

    async def test_ssrf_blocks_private_ip_on_redirect_hop(self):
        class FakeResp:
            def __init__(self, status_code, headers=None):
                self.status_code = status_code
                self.headers = headers or {}
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def aiter_bytes(self, chunk_size=16384):
                yield b""

        class FakeClient:
            def stream(self, method, url, **kw):
                return FakeResp(302, {"location": "http://169.254.169.254/latest/meta-data/"})

        with patch.object(pci_engine, "resolve_global_ips", side_effect=lambda h, p: ["93.184.216.34"]):
            with self.assertRaises(ValueError):
                await pci_engine._ssrf_safe_get(FakeClient(), "https://shop.example.com/checkout", max_bytes=1024)

    def test_dynamic_rolling_sdk_excluded_from_sri_and_gtm_flagged(self):
        demo = pci_engine.synthetic_tampered_demo(mode="production", signing_key_path=self.key_path)
        scripts_by_host = {s["host"]: s for s in demo["requirement_6_4_3"]["scripts"]}
        self.assertEqual(scripts_by_host["js.stripe.com"]["sri_status"], "excluded_rolling_sdk")
        self.assertEqual(scripts_by_host["www.googletagmanager.com"]["sri_status"], "tag_manager_high_risk")
        self.assertEqual(scripts_by_host["cdn.jsdelivr.net"]["sri_status"], "missing_sri_recommended")
        # Ensure recommended SRI tags NEVER include js.stripe.com!
        sri_urls = [x["url"] for x in demo["remedies"]["sri_snippets"]]
        self.assertNotIn("https://js.stripe.com/v3/", sri_urls)
        self.assertIn("https://cdn.jsdelivr.net/npm/cleave.js@1.6.0/dist/cleave.min.js", sri_urls)
        codes = [f["code"] for f in demo["findings"]]
        self.assertIn("high_risk_tag_manager_on_checkout", codes)
        self.assertIn("third_party_scripts_missing_sri", codes)
        # Ensure CSV export contains merchant sign-off columns
        self.assertIn("business_justification,authorized_by", demo["remedies"]["csv_643_inventory"])

    def test_csp_report_parsing_legacy_modern_and_extension_noise(self):
        legacy = json.dumps({
            "csp-report": {
                "document-uri": "https://shop.example.com/checkout",
                "blocked-uri": "https://evil-skimmer.example/steal.js",
                "effective-directive": "script-src",
                "disposition": "enforce",
            }
        }).encode()
        r1 = pci_engine.parse_csp_reports(legacy)
        self.assertEqual(len(r1), 1)
        self.assertEqual(r1[0]["format"], "legacy_csp_report")
        self.assertFalse(r1[0]["is_extension_noise"])

        modern = json.dumps([
            {
                "type": "csp-violation",
                "url": "https://shop.example.com/checkout",
                "body": {
                    "documentURL": "https://shop.example.com/checkout",
                    "blockedURL": "chrome-extension://abcdef/inject.js",
                    "effectiveDirective": "script-src",
                    "disposition": "enforce",
                },
            },
            {
                "type": "csp-violation",
                "url": "https://shop.example.com/checkout",
                "body": {
                    "documentURL": "https://shop.example.com/checkout",
                    "blockedURL": "https://unknown-cdn.example/loader.js",
                    "effectiveDirective": "script-src",
                    "disposition": "enforce",
                },
            },
        ]).encode()
        r2 = pci_engine.parse_csp_reports(modern)
        self.assertEqual(len(r2), 2)
        self.assertTrue(r2[0]["is_extension_noise"])
        self.assertFalse(r2[1]["is_extension_noise"])

    def test_ed25519_sign_verify_tamper_and_issuer_key_pinned(self):
        demo = pci_engine.synthetic_tampered_demo(mode="production", signing_key_path=self.key_path)
        rcpt = demo["signed_receipt"]
        v_pinned = signing.verify_receipt(rcpt, key_path=self.key_path)
        self.assertTrue(v_pinned["valid"])
        self.assertTrue(v_pinned["issuer_key_pinned"])

        pub_b64 = signing.public_key_document(key_path=self.key_path)["public_key_b64"]
        v_supplied = signing.verify_receipt(rcpt, public_key_b64=pub_b64, key_path=self.key_path)
        self.assertTrue(v_supplied["valid"])
        self.assertFalse(v_supplied["issuer_key_pinned"])

        tampered = dict(rcpt, verdict="PASS_BASELINE")
        v_bad = signing.verify_receipt(tampered, key_path=self.key_path)
        self.assertFalse(v_bad["valid"])
        self.assertEqual(v_bad["reason"], "signature_mismatch")

    def test_edgescope_pricing_and_legacy_retention(self):
        self.assertEqual(paid_catalog.price_euros("edgescope", "starter"), 49)
        self.assertEqual(paid_catalog.price_euros("edgescope", "builder"), 99)
        self.assertEqual(paid_catalog.price_euros("edgescope", "pro"), 199)
        self.assertEqual(paid_catalog.allowed_amounts_cents("edgescope", "starter"), {900, 4900})
        self.assertEqual(paid_catalog.allowed_amounts_cents("edgescope", "builder"), {1900, 9900})
        self.assertEqual(paid_catalog.allowed_amounts_cents("edgescope", "pro"), {4900, 19900})
        # Siblings untouched
        self.assertEqual(paid_catalog.price_euros("mig", "starter"), 29)
        self.assertEqual(paid_catalog.price_euros("registrylens", "starter"), 39)
        self.assertEqual(paid_catalog.price_euros("onchainwatch", "starter"), 9)


if __name__ == "__main__":
    unittest.main()
