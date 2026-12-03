from contextlib import ExitStack, closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

import main as gateway
from _shared_mirror.public_utility import domain_name
from test_wordpress_presence import read


class ScopeRepairs(TestCase):
    def setUp(self):
        self.scratch = TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        database = str(Path(self.scratch.name) / "edgescope.db")
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(gateway, "DB_PATH", database))
        stack.enter_context(patch.object(gateway, "_verified_keys", gateway.VerifiedFreeKeys(database, "es_")))
        gateway.migrate()
        gateway._verified_keys.initialize()
        self.client = TestClient(gateway.app)

    def test_existing_or_new_watch_has_one_owner_slot(self):
        first = gateway.issue_key("free", email="test@example.com")
        second = gateway.issue_key("free", email="test@example.com")
        other = gateway.issue_key("free", email="other@example.com")
        def watch(key, domain):
            return self.client.post("/v1/watches", headers={"Authorization": f"Bearer {key}"},
                                    json={"domain": domain, "email": "test@example.com"})
        with patch.object(gateway, "summarize_inventory", side_effect=gateway.CTProviderError("unavailable")):
            self.assertEqual(watch(first, "one.example.com").status_code, 503)
        with closing(gateway.conn()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM watches").fetchone()[0], 0)
        with patch.object(gateway, "summarize_inventory", return_value={"subdomains": ["child.one.example.com"]}) as read:
            self.assertEqual(watch(first, "one.example.com").json()["data"]["status"], "created")
            self.assertEqual(watch(first, "ONE.EXAMPLE.COM.").json()["data"]["status"], "existing")
            self.assertEqual(watch(second, "one.example.com").json()["data"]["status"], "created")
            self.assertEqual(watch(other, "one.example.com").status_code, 403)
        self.assertEqual(read.call_count, 2)
        with closing(gateway.conn()) as db:
            self.assertEqual(
                {row["owner_key_hash"] for row in db.execute("SELECT owner_key_hash FROM watches")},
                {sha256(raw.encode()).hexdigest() for raw in (first, second)},
            )

    def test_paid_watch_enrollment_checks_limit_before_provider(self):
        key = gateway.issue_key("watchdog", email="test@example.com")
        headers = {"Authorization": f"Bearer {key}"}
        plan = {**gateway.TIERS["watchdog"], "domains": 1}
        with patch.dict(gateway.TIERS, {"watchdog": plan}),                 patch.object(gateway, "summarize_inventory", return_value={"subdomains": []}) as provider:
            first = self.client.post("/v1/watches", headers=headers,
                                     json={"domain": "one.example.com", "email": "test@example.com"})
            second = self.client.post("/v1/watches", headers=headers,
                                      json={"domain": "two.example.com", "email": "test@example.com"})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 402)
        provider.assert_called_once()

    def test_serving_asset_route_forwards_optional_commit_claim(self):
        key = gateway.issue_key("free")
        headers = {"Authorization": f"Bearer {key}"}
        body = {"artifact_base64": "YWJj", "bundle_json": "{}"}
        path, commit = "/assets/oau01-baseline.js", "a" * 40
        result = {"authorization": {"status": "required"}}
        with patch.object(gateway.serving_asset, "observe", return_value=result) as observe:
            for claim in (body, {**body, "expected_path": path, "source_commit": commit}):
                response = self.client.post("/v1/releases/serving-asset", headers=headers, json=claim)
                self.assertEqual(response.status_code, 200)
        self.assertEqual(observe.call_args_list[0].kwargs, {"expected_path": None, "source_commit": None})
        self.assertEqual(observe.call_args.kwargs, {"expected_path": path, "source_commit": commit})

    def test_serving_asset_mcp_keeps_the_claim_and_caller(self):
        key = gateway.issue_key("free")
        headers = {"Authorization": f"Bearer {key}"}
        body = {"artifact_base64": "YWJj", "bundle_json": "{}", "expected_path": "/assets/oau01-baseline.js",
                "source_commit": "a" * 40}

        def fixture_proxy(_base, path, token, payload=None):
            self.assertEqual(token, key)
            self.assertEqual(payload, body)
            response = self.client.post(path, headers=headers, json=payload)
            response.raise_for_status()
            return response.json()

        with patch.object(gateway, "_proxy", side_effect=fixture_proxy), \
                patch.object(gateway.serving_asset, "observe", return_value={"authorization": {"status": "required"}}) as observe:
            response = self.client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "esc_serving_asset", "arguments": body}})
        self.assertFalse(response.json()["result"]["isError"])
        self.assertEqual(observe.call_args.kwargs, {"expected_path": body["expected_path"], "source_commit": body["source_commit"]})

    def test_wildcard_does_not_inherit_the_concrete_ct_timestamp(self):
        result = gateway._summarize_entries("example.com", [
            {"name_value": "*.dev.example.com", "entry_timestamp": "2020-01-01T00:00:00+00:00"},
            {"name_value": "dev.example.com", "entry_timestamp": "2024-01-01T00:00:00+00:00"},
        ], "fixture")
        self.assertEqual(result["subdomains"], ["dev.example.com"])
        self.assertEqual(result["subdomain_observations"][0]["earliest_ct_entry_utc"], "2024-01-01T00:00:00+00:00")

    def test_idna_and_wordpress_challenge(self):
        self.assertEqual(domain_name("faß.de"), "xn--fa-hia.de")
        self.assertNotEqual(domain_name("faß.de"), domain_name("fass.de"))
        html_response = read(b"<html><body>Please wait</body></html>", headers="cf-mitigated: challenge\r\n")
        self.assertEqual(html_response["verdict"], "inconclusive")
        self.assertEqual(html_response["reason"], "http_challenge")
