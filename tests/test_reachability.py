"""Diagnostics and durable recovery receipts for authorized reachability checks."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import errno
from types import SimpleNamespace
from pathlib import Path
import sqlite3
import ssl
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch

from _shared_mirror import reachability, release_proof


HOST = "edge-compliance-node.org"
VERIFIED = {"status": "verified", "expires_utc": "2099-12-01T10:00:00+00:00"}


def sample(seconds, status="reachable", *, stage=None, reason=None, http=200, authorization="verified"):
    return {"observed_utc": f"2026-12-01T10:00:{seconds:02d}.000001+00:00",
            "authorization": {"status": authorization}, "tls": VERIFIED, "address_family": "ipv4",
            "http_status": http, "status": status, "stage": stage, "reason": reason,
            "address_coverage": "complete", "attempts": []}


def sample_https(code=None, reason=None, *, tls=VERIFIED, challenge=False):
    addresses = ([("8.8.8.8", "ipv4")], True, None)
    response = (code, challenge) if code is not None else None
    with patch.object(reachability, "_addresses", return_value=addresses), patch.object(
        release_proof, "https_observation", return_value=(tls, response, reason)
    ) as https, patch.object(reachability.network_context, "lookup", return_value=None):
        result = reachability.observe(HOST, "key")
        https.assert_called_once_with(HOST, "8.8.8.8", read_response=reachability._http_details, diagnose=True)
        return result


class DiagnosticTests(TestCase):
    def test_dns_distinguishes_negative_resolver_and_excluded_answers(self):
        for answers, reason, status in (
            ([("nxdomain", [])], "dns_name_unresolved", "failed"),
            ([("answered", []), ("answered", [])], "dns_no_address", "failed"),
            ([("unavailable", []), ("answered", [])], "dns_resolver_unavailable", "unknown"),
            ([("resolution_failed", []), ("answered", [])], "dns_resolution_failed", "unknown"),
            ([("answered", [(HOST,"10.0.0.1")]), ("answered", [])], "dns_addresses_excluded", "unknown"),
        ):
            with self.subTest(reason=reason), patch.object(release_proof, "dns_lookup", side_effect=answers), patch.object(
                release_proof, "https_observation"
            ) as https:
                result=reachability.observe(HOST, "key")
                self.assertEqual((result["status"], result["stage"], result["reason"]), (status,"dns",reason))
                https.assert_not_called()

    def test_public_ipv6_fallback(self):
        ipv6 = "2606:4700::1111"
        with patch.object(release_proof, "dns_lookup", side_effect=[("answered",[]),("answered",[(HOST,ipv6)])]):
            self.assertEqual(reachability._addresses(HOST), ([(ipv6,"ipv6")],True,None))

    def test_ownership_precedes_address_lookup(self):
        with patch.object(release_proof, "dns_lookup", return_value=("answered",[])) as dns:
            result = reachability.observe("global-transit-authority.org","b"*64)
            self.assertEqual(result["status"],"authorization_required")
            dns.assert_called_once_with("_open-agents-release.global-transit-authority.org","TXT")

    def test_distinct_https_results(self):
        for code, reason, status, stage in (
            (204,None,"reachable",None), (302,None,"redirected","http"), (403,None,"http_client_error","http"),
            (503,None,"failed","http"), (None,"tcp_unavailable","failed","tcp"),
            (None,"certificate_verification_failed","failed","tls"),
            (None,"tls_handshake_unavailable","failed","tls"),
            (None,"http_response_unavailable","failed","http"), (None,"probe_network_unavailable","unknown","probe"),
            (None,"tcp_timeout","unknown","tcp"),
        ):
            with self.subTest(code=code, reason=reason):
                result=sample_https(code, reason)
                self.assertEqual((result["status"],result["stage"]), (status,stage))

    def test_dual_stack_disagreement_does_not_open_an_incident(self):
        ipv6 = "2606:4700::1111"
        with patch.object(release_proof, "dns_lookup", side_effect=[("answered",[(HOST,"8.8.8.8")]),("answered",[(HOST,ipv6)])]), patch.object(
            release_proof,"https_observation",side_effect=lambda domain,address,**_:
                (VERIFIED,(200,False),None) if address==ipv6 else (None,None,"tcp_unavailable")
        ):
            result=reachability.observe(HOST,"key")
        self.assertEqual(result["status"],"partial")
        self.assertEqual({row["status"] for row in result["attempts"]},{"reachable","failed"})

    def test_unattempted_addresses_prevent_definite_failure(self):
        records=[(HOST,f"8.8.8.{i}") for i in range(1,7)]
        with patch.object(release_proof,"dns_lookup",side_effect=[("answered",records),("answered",[])]), patch.object(
            release_proof,"https_observation",return_value=(None,None,"tcp_unavailable")
        ) as https:
            result=reachability.observe(HOST,"key")
        self.assertEqual((result["status"],result["address_coverage"]),("unknown","partial"))
        self.assertEqual(https.call_count,4)

    def test_challenge_and_path_failures_are_uncertain(self):
        challenge = SimpleNamespace(status=503, headers=MagicMock())
        challenge.headers.get_all.return_value=["challenge"]
        self.assertEqual(reachability._http_details(challenge,HOST),(503,True))
        self.assertEqual(sample_https(503,challenge=True)["reason"],"http_challenge")
        self.assertEqual(sample_https(reason="network_path_unreachable")["status"],"unknown")

    def test_network_and_tls_diagnostic_preserve_legacy_errors(self):
        with patch.object(release_proof.socket, "create_connection", side_effect=ConnectionRefusedError):
            self.assertEqual(release_proof.https_observation(HOST,"8.8.8.8")[2],"tls_unavailable")
            self.assertEqual(release_proof.https_observation(HOST,"8.8.8.8",diagnose=True)[2],"tcp_unavailable")
        with patch.object(release_proof.socket, "create_connection", side_effect=OSError(errno.ENETUNREACH,"fixture")):
            self.assertEqual(release_proof.https_observation(HOST,"8.8.8.8",diagnose=True)[2],"network_path_unreachable")
        stream=MagicMock()
        stream.__enter__.return_value=stream
        stream.do_handshake.side_effect=ssl.SSLError(ssl.SSL_ERROR_SSL,"fixture")
        with patch.object(release_proof.socket,"create_connection"), patch.object(release_proof.ssl,"create_default_context") as context:
            context.return_value.wrap_socket.return_value=stream
            self.assertEqual(release_proof.https_observation(HOST,"8.8.8.8",diagnose=True)[2],"tls_handshake_unavailable")


class TimelineTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)/"reachability.sqlite"
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE api_keys(key_hash TEXT PRIMARY KEY,active INTEGER)")
            db.executemany("INSERT INTO api_keys VALUES (?,1)", [("a",),("b",)])
            db.execute(reachability.CREATE_TABLE)

    def connect(self):
        db = sqlite3.connect(self.path,timeout=5)
        db.row_factory = sqlite3.Row
        return db

    def retest(self, current, *, actor="a", domain=HOST, limit=3):
        return reachability.record(self.connect,actor,limit,domain,current)

    def test_failure_dedup_uncertainty_and_recovery(self):
        first=self.retest(sample(1,"failed",stage="dns",reason="dns_no_address",http=None))
        repeat=self.retest(sample(2,"failed",stage="http",reason="http_server_error",http=503))
        redirect=self.retest(sample(3,"redirected",stage="http",http=302))
        uncertain=self.retest(sample(4,"unknown",stage="probe",http=None))
        restricted=self.retest(sample(5,"http_client_error",stage="http",http=403))
        for item in (repeat,redirect,uncertain,restricted):
            self.assertTrue(item["incident_open"])
            self.assertIsNone(item["event"])
            self.assertEqual(item["latest_failure"],first["event"])
        recovered=self.retest(sample(6))
        self.assertFalse(recovered["incident_open"])
        self.assertEqual(recovered["event"]["recovers_event_id"],first["event"]["id"])
        self.assertIsNone(self.retest(sample(7))["event"])
        self.assertTrue(self.retest(sample(8,"failed"))["incident_open"])

    def test_concurrent_retries_and_stale_failures(self):
        fail=sample(2,"failed",stage="tls",http=None)
        with ThreadPoolExecutor(max_workers=5) as pool:
            outcomes=list(pool.map(self.retest,[fail]*5))
        events=[value["event"] for value in outcomes if value["event"]]
        self.assertEqual(len(events),1)
        self.retest(sample(3))
        stale=self.retest(fail)
        self.assertEqual(stale["tracking"],"stale_observation")
        self.assertFalse(stale["incident_open"])
        self.assertIsNone(stale["event"])

    def test_partial_coverage_cannot_close_a_saved_incident(self):
        failure=self.retest(sample(1,"failed"))
        partial=self.retest({**sample(2),"address_coverage":"partial"})
        self.assertEqual(partial["latest_failure"],failure["event"])
        self.assertTrue(partial["incident_open"])
        self.assertIsNone(partial["event"])

    def test_forget_releases_only_the_callers_history(self):
        self.retest(sample(1,"failed"))
        other=self.retest(sample(1,"failed"),actor="b")
        self.assertEqual(reachability.forget(self.connect,"a",HOST)["status"],"forgotten")
        self.assertIsNone(self.retest(sample(2))["latest_failure"])
        self.assertEqual(self.retest(sample(2),actor="b")["latest_failure"],other["event"])

    def test_scope_revocation_and_limit(self):
        self.retest(sample(1,"failed"))
        other=self.retest(sample(2),actor="b")
        self.assertIsNone(other["latest_failure"])
        revoked=self.retest(sample(3,"authorization_required",authorization="required"))
        self.assertIsNone(revoked["latest_failure"])
        limited=self.retest(sample(4),domain="global-transit-authority.org",limit=1)
        self.assertEqual((limited["status"],limited["tracking"]),("reachable","host_limit"))
        with closing(self.connect()) as db, db:
            db.execute("UPDATE api_keys SET active=0 WHERE key_hash='a'")
        with self.assertRaises(reachability.InactiveKey):
            self.retest(sample(5))
