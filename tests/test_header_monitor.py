"""Regression cases for atomic, caller-scoped header monitor transitions."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from _shared_mirror import header_monitor


HOST = "edge-compliance-node.org"
HEADER = "x-content-type-options"
EXPECTED = "nosniff"
LIVE_CERT = {"status": "verified", "expires_utc": "2099-12-01T10:00:00+00:00"}


def sample(seconds, value=EXPECTED, *, status=200, authorization="verified"):
    return {"observed_utc": f"2026-12-01T10:00:{seconds:02d}.000001+00:00",
            "authorization": {"status": authorization}, "tls": LIVE_CERT if status else None,
            "http": {"status": status, "headers": {HEADER: [] if value is None else [value]}} if status else None}


class HeaderMonitorTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name)/"monitor.sqlite"
        with closing(self.connect()) as conn, conn:
            conn.execute("CREATE TABLE api_keys(key_hash TEXT PRIMARY KEY, active INTEGER)")
            conn.executemany("INSERT INTO api_keys VALUES (?,1)", [("key-a",),("key-b",)])
            conn.execute(header_monitor.CREATE_TABLE)

    def connect(self):
        connection=sqlite3.connect(self.db,timeout=5)
        connection.row_factory=sqlite3.Row
        return connection

    def retest(self, snapshot, *, actor="key-a", expected=EXPECTED, limit=3):
        return header_monitor.record(self.connect,actor,limit,HOST,HEADER,expected,snapshot)

    def test_change_and_recovery_with_immutable_baseline(self):
        assert self.retest(sample(1,None))["status"]=="baseline_required"
        baseline=self.retest(sample(2))
        assert baseline["status"]=="baseline_saved" and baseline["event"] is None
        change=self.retest(sample(3,None))
        assert change["status"]=="changed" and change["event"]["observation"]["header"]["status"]=="missing"
        repeated=self.retest(sample(4,"different"))
        assert repeated["status"]=="still_changed" and repeated["event"] is None
        unknown=self.retest(sample(5,status=None))
        assert unknown["status"]=="unknown" and unknown["latest_change"]==change["event"]
        recovery=self.retest(sample(6))
        assert recovery["status"]=="recovered" and recovery["event"]["recovers_event_id"]==change["event"]["id"]
        assert recovery["baseline"]==baseline["baseline"] and recovery["latest_change"]==change["event"]
        steady=self.retest(sample(7))
        assert steady["status"]=="unchanged" and steady["latest_recovery"]==recovery["event"]
        assert self.retest(sample(8,None))["event"]["id"].endswith(":3")

    def test_same_or_older_sample_is_not_applied_twice(self):
        self.retest(sample(1))
        newest=self.retest(sample(4,None))
        duplicate=self.retest(sample(4,None))
        stale=self.retest(sample(3))
        assert duplicate["status"]=="already_observed" and duplicate["event"] is None
        assert stale["status"]=="stale_observation" and stale["event"] is None
        assert stale["latest_change"]==newest["event"] and stale["state"]=="changed"

    def test_concurrent_retries_record_one_transition(self):
        self.retest(sample(1))
        def drift(_index):
            return self.retest(sample(2,None))
        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes=list(pool.map(drift,range(6)))
        events=[result["event"] for result in outcomes if result["event"]]
        assert len(events)==1
        assert all(result["latest_change"]==events[0] for result in outcomes)

    def test_unavailable_consent_does_not_read_saved_state(self):
        baseline=self.retest(sample(1))
        for value in ("required","unknown"):
            result=self.retest(sample(2,status=None,authorization=value))
            assert result["monitor_id"] is None and result["baseline"] is None
        assert self.retest(sample(3))["baseline"]==baseline["baseline"]

    def test_key_scope_cap_and_revocation(self):
        baseline=self.retest(sample(1),limit=1)
        other=self.retest(sample(2),actor="key-b",limit=1)
        assert baseline["monitor_id"]!=other["monitor_id"]
        limited=self.retest(sample(3,"unsafe-url"),expected="unsafe-url",limit=1)
        assert limited["status"]=="monitor_limit" and limited["baseline"] is None
        with closing(self.connect()) as db, db:
            db.execute("UPDATE api_keys SET active=0 WHERE key_hash='key-a'")
        with self.assertRaises(header_monitor.InactiveKey):
            self.retest(sample(4,None))

    def test_verified_non_200_is_unknown(self):
        initial=self.retest(sample(1))
        redirect=self.retest(sample(2,None,status=301))
        error=self.retest(sample(3,None,status=503))
        assert redirect["status"]==error["status"]=="unknown"
        assert redirect["reason"]==error["reason"]=="unexpected_http_status"
        assert error["baseline"]==initial["baseline"]

    def test_request_constraints_reuse_release_proof(self):
        assert header_monitor.request_values({"domain":HOST,"header":HEADER,"expected":" nosniff "})==(HOST,HEADER,EXPECTED)
        for arguments in ({"domain":"127.0.0.1","header":HEADER,"expected":EXPECTED},
                          {"domain":HOST,"header":"set-cookie","expected":"x"},
                          {"domain":HOST,"header":HEADER,"expected":"abc\nnext"},
                          {"domain":HOST,"header":[],"expected":"x"}):
            with self.assertRaises(ValueError):
                header_monitor.request_values(arguments)
