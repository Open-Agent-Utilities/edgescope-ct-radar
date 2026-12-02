"""Verify the owned demo release sequence using genuine CI assets and offline provenance."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from _shared_mirror import serving_asset as asset


FILES = {
    "/assets/oau01-baseline.js": ("oaf01-baseline.js", "baseline-bundle.json"),
    "/assets/oau01-candidate.js": ("oaf01-candidate.js", "candidate-bundle.json"),
}


@contextmanager
def owned_https(served, requested):
    domain = asset.release_proof.DEMO_HOST

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            requested.append(self.path)
            body = served.get(self.path)
            if self.headers.get("Host") != domain or body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "text/html" if self.path == asset.PAGE_PATH else "application/javascript")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with TemporaryDirectory(prefix="edgescope-owned-https-") as directory:
        key, cert = (Path(directory) / filename for filename in ("localhost.key", "localhost.crt"))
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                        "-subj", f"/CN={domain}", "-addext", f"subjectAltName=DNS:{domain}",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=15)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        client_context = ssl.create_default_context(cafile=str(cert))
        create_connection = socket.create_connection
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            local = server.server_address
            server.socket = server_context.wrap_socket(server.socket, server_side=True)
            worker = Thread(target=server.serve_forever)
            worker.start()

            def connect(address, timeout):
                assert address == ("192.0.2.10", 443), address
                return create_connection(local, timeout)

            try:
                with patch.object(asset.release_proof, "public_address", return_value=("192.0.2.10", None)), \
                     patch.object(asset.release_proof.ssl, "create_default_context", return_value=client_context), \
                     patch.object(asset.release_proof.socket, "create_connection", side_effect=connect):
                    yield
            finally:
                server.shutdown()
                worker.join()


def run(fixtures, trust, commit):
    claims = {path: ((fixtures / script).read_bytes(), (fixtures / bundle).read_text())
              for path, (script, bundle) in FILES.items()}
    served = {path: claim[0] for path, claim in claims.items()}
    requested, receipts = [], []
    baseline, candidate = FILES

    def check(label, claim, status, reason=None, *, source_commit=commit, expected_path=None, paths=None):
        artifact, bundle = claims[claim]
        wanted = expected_path or claim
        requested.clear()
        receipt = asset.observe(trust, "owned-fixture", artifact, bundle, expected_path=wanted,
                                source_commit=source_commit)
        assert (receipt["status"], receipt["reason"]) == (status, reason), (label, receipt)
        assert receipt["expected"]["path"] == wanted and receipt["expected"]["source_commit"] == source_commit
        assert receipt["attestation"]["workflow"] == asset.WORKFLOW
        if paths is not None:
            assert requested == paths, (label, requested)
        receipt["vantage"] = "owned_local_https"
        receipts.append({"case": label, "receipt": receipt})

    def page(path):
        return asset.PAGE_PREFIX + path.encode("ascii") + asset.PAGE_SUFFIX

    prior_commit = ("0" if commit[0] != "0" else "1") + commit[1:]
    with owned_https(served, requested):
        served[asset.PAGE_PATH] = page(baseline)
        check("baseline_deployment", baseline, "pass", paths=[asset.PAGE_PATH, baseline])
        check("stale_baseline_page", candidate, "fail", "page_script_path_mismatch", paths=[asset.PAGE_PATH])
        check("attested_sibling_with_wrong_path", baseline, "fail", "page_script_path_mismatch",
              expected_path=candidate, paths=[asset.PAGE_PATH])
        served[asset.PAGE_PATH] = page(candidate)
        check("candidate_deployment", candidate, "pass", paths=[asset.PAGE_PATH, candidate])
        check("attested_sibling_bytes_at_the_expected_current_path", baseline, "fail", "asset_digest_mismatch",
              expected_path=candidate, paths=[asset.PAGE_PATH, candidate])
        check("bundle_source_differs_from_expected", candidate, "unknown", "attestation_not_verified",
              source_commit=prior_commit, paths=[])
        with patch.object(asset, "WORKFLOW", ".github/workflows/not-the-signing-workflow.yml"):
            check("wrong_workflow", candidate, "unknown", "attestation_not_verified", paths=[])
        with patch.object(asset.release_proof, "authorize_host", return_value={"status": "required"}):
            check("missing_host_authorization", candidate, "unknown", "authorization_not_verified", paths=[])
        served[candidate] = served[baseline]
        check("different_bytes_for_expected_path", candidate, "fail", "asset_digest_mismatch",
              paths=[asset.PAGE_PATH, candidate])
        served[asset.PAGE_PATH] = page(baseline)
        check("rollback_deployment", baseline, "pass", paths=[asset.PAGE_PATH, baseline])
    return {"source_commit": commit, "receipts": receipts}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--trust", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    if not asset.SOURCE_COMMIT.fullmatch(args.source_commit):
        parser.error("Use a full lowercase Git commit.")
    print(json.dumps(run(args.fixtures, args.trust, args.source_commit), indent=2))
