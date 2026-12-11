"""One owner-authorized live HTTPS observation and deterministic release receipt."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.client import HTTPException, HTTPResponse
import errno
import hashlib
import hmac
import ipaddress
import json
import re
import socket
import ssl
import subprocess
from threading import Event, Timer
from urllib.parse import urlencode

from . import pq_release
from .public_utility import domain_name, utc_now


DEMO_HOST = "edge-compliance-node.org"
PROOF_PREFIX = "_open-agents-release."
PROOF_DAYS = 30
PROOF_VALUE = re.compile(r'"oa-release-v1=([0-9]{1,7})\.([0-9a-f]{64})"')
REVISION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}")
HEADER_VALUE = re.compile(r"[\x20-\x7e]{1,512}")
HEADERS = (
    "cache-control", "content-security-policy", "permissions-policy",
    "referrer-policy", "strict-transport-security", "x-content-type-options",
    "x-frame-options", "x-release-revision",
)

DESCRIPTION = "Verify HTTPS, certificate validity and expected response headers on an authorized host. Optionally compare negotiated TLS key exchange to a saved observation."
SCHEMA = {
    "type": "object",
    "required": ["domain"],
    "additionalProperties": False,
    "properties": {
        "domain": {"type": "string", "maxLength": 253 - len(PROOF_PREFIX)},
        "release_ref": {"type": "string", "maxLength": 128, "description": "Caller-supplied commit or deployment identifier."},
        "expected_status": {"type": "integer", "minimum": 200, "maximum": 599, "default": 200},
        "minimum_certificate_days": {"type": "integer", "minimum": 0, "maximum": 90, "default": 0},
        "expected_headers": {
            "type": "object", "additionalProperties": False, "maxProperties": 5,
            "properties": {header: {"type": "string", "maxLength": 512} for header in HEADERS},
        },
        "pq": pq_release.SCHEMA,
    },
}


def owner_hostname(value):
    domain = domain_name(value)
    if len(PROOF_PREFIX + domain) > 253:
        raise ValueError("This host name is too long for the DNS ownership record.")
    return domain


def request_values(body):
    if set(body) - SCHEMA["properties"].keys():
        raise ValueError("Send only fields listed in the tool schema.")
    domain = owner_hostname(body.get("domain"))
    release_ref = body.get("release_ref")
    if "release_ref" in body and (not isinstance(release_ref, str) or not REVISION.fullmatch(release_ref)):
        raise ValueError("Use a commit or deployment identifier of 1–128 characters for release_ref.")
    status = body.get("expected_status", 200)
    if type(status) is not int or not 200 <= status <= 599:
        raise ValueError("Expected HTTP status must be an integer from 200 to 599.")
    days = body.get("minimum_certificate_days", 0)
    if type(days) is not int or not 0 <= days <= 90:
        raise ValueError("Minimum certificate days must be an integer from 0 to 90.")
    headers = body.get("expected_headers", {})
    if not isinstance(headers, dict) or len(headers) > 5:
        raise ValueError("Send up to five expected response headers.")
    if any(name not in HEADERS or not isinstance(value, str) or not HEADER_VALUE.fullmatch(value)
           or not value.strip() for name, value in headers.items()):
        raise ValueError("Use a supported lower-case header and a printable value of up to 512 characters.")
    return domain, release_ref, status, days, {key: value.strip() for key, value in headers.items()}


def _token(key_hash, domain, expires_day):
    context = f"open-agents-release-v1\0{domain}\0{expires_day}".encode("ascii")
    return "oa-release-v1=" + str(expires_day) + "." + hmac.new(
        bytes.fromhex(key_hash), context, hashlib.sha256,
    ).hexdigest()


def _challenge(key_hash, domain, today):
    expiry = today + PROOF_DAYS
    return {"record": PROOF_PREFIX + domain, "type": "TXT", "value": _token(key_hash, domain, expiry),
            "expires_utc": datetime.fromtimestamp(expiry * 86400, timezone.utc).isoformat()}


def dns_lookup(name, kind):
    record_type = {"A": 1, "TXT": 16, "AAAA": 28}[kind]
    query = urlencode({"name": name, "type": kind})
    # DNS consent is read over verified HTTPS. The resolver is fixed and its
    # address is pinned, so neither the environment nor a redirect can reroute it.
    command = ["/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=https",
               "--resolve", "cloudflare-dns.com:443:1.1.1.1", "--connect-timeout", "2",
               "--max-time", "4", "--max-filesize", "65536", "--fail", "--silent",
               "--header", "Accept: application/dns-json", "https://cloudflare-dns.com/dns-query?" + query]
    try:
        result = subprocess.run(command, capture_output=True, timeout=5, check=False)
        if result.returncode or len(result.stdout) > 65536:
            return "unavailable", []
        response = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return "unavailable", []
    if not isinstance(response, dict) or response.get("TC") is True:
        return "unavailable", []
    status = response.get("Status")
    if type(status) is not int or not 0 <= status <= 4095:
        return "unavailable", []
    questions = response.get("Question")
    if not isinstance(questions, list) or len(questions) != 1 or not isinstance(questions[0], dict):
        return "unavailable", []
    question = questions[0]
    question_name = question.get("name")
    if not isinstance(question_name, str) or question_name.rstrip(".").lower() != name or question.get("type") != record_type:
        return "unavailable", []
    if status == 3:
        return "nxdomain", []
    if status != 0:
        return "resolution_failed", []
    answer = response.get("Answer", [])
    if not isinstance(answer, list):
        return "unavailable", []
    records = []
    for item in answer:
        if not isinstance(item, dict):
            return "unavailable", []
        if item.get("type") != record_type:
            continue
        owner, value = item.get("name"), item.get("data")
        if not isinstance(owner, str) or not isinstance(value, str):
            return "unavailable", []
        records.append((owner.rstrip(".").lower(), value))
    return "answered", records


def dns_answers(name, kind):
    status, records = dns_lookup(name, kind)
    return records if status in {"answered", "nxdomain"} else None


def authorize_host(domain, key_hash, *, allow_demo=True):
    if allow_demo and domain == DEMO_HOST:
        return {"status": "verified", "method": "operator_authorized"}
    answers = dns_answers(PROOF_PREFIX + domain, "TXT")
    if answers is None:
        return {"status": "unknown", "reason": "ownership_dns_unavailable"}
    today = int(datetime.now(timezone.utc).timestamp()) // 86400
    for owner, value in answers:
        match = PROOF_VALUE.fullmatch(value)
        if owner != PROOF_PREFIX + domain or not match:
            continue
        expiry = int(match[1])
        if today < expiry <= today + PROOF_DAYS and hmac.compare_digest(
            value[1:-1], _token(key_hash, domain, expiry),
        ):
            return {"status": "verified", "method": "dns_txt",
                    "expires_utc": datetime.fromtimestamp(expiry * 86400, timezone.utc).isoformat()}
    return {"status": "required", "challenge": _challenge(key_hash, domain, today)}


def _public_ipv4(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    return str(address) if address.is_global and not (address.is_multicast or address.is_reserved) else None


def _public_ipv6(value):
    try:
        address = ipaddress.IPv6Address(value)
    except ValueError:
        return None
    if (address.scope_id is None and address.is_global
            and address in ipaddress.IPv6Network("2000::/3")
            and address.sixtofour is None and address.teredo is None):
        return str(address)
    return None


def public_address(domain, *, allow_ipv6=False, stable_ipv4=False):
    ipv4 = dns_answers(domain, "A")
    # A recursive ANSWER can include the A target of the requested alias.
    addresses = (address for _, value in ipv4 or [] if (address := _public_ipv4(value)))
    address = min(addresses, default=None) if stable_ipv4 else next(addresses, None)
    if address:
        return address, None
    if allow_ipv6:
        ipv6 = dns_answers(domain, "AAAA")
        address = next((address for _, value in ipv6 or [] if (address := _public_ipv6(value))), None)
        if address:
            return address, None
        if ipv6 is None:
            return None, "address_dns_unavailable"
    if ipv4 is None:
        return None, "address_dns_unavailable"
    return None, "no_public_address" if allow_ipv6 else "no_public_ipv4"


def _abort(stream, expired):
    expired.set()
    try:
        stream.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _release_response(response, _domain):
    headers = {}
    for header, value in response.getheaders():
        header = header.lower()
        if header in HEADERS:
            headers.setdefault(header, []).append(value.strip(" \t"))
    return {"status": response.status, "headers": headers}


_LOCAL_CONNECTIVITY_ERRORS = {
    errno.EACCES, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT, errno.ENETDOWN,
    errno.EPERM, errno.ENOBUFS,
    errno.ENOMEM, errno.EMFILE, errno.ENFILE,
}


def https_observation(domain, address, *, read_response=_release_response, diagnose=False,
                      asset_path=None):
    # SNI and certificate verification use the authorized name. The socket
    # only receives the resolved literal, and the request has no redirects,
    # credentials or caller-supplied path and headers.
    tls = {"status": "unknown"}
    phase = "local"
    expired = Event()
    try:
        context = ssl.create_default_context()
        phase = "tcp"
        with socket.create_connection((address, 443), timeout=3) as raw:
            phase = "tls"
            with context.wrap_socket(raw, server_hostname=domain, do_handshake_on_connect=False) as stream:
                deadline = Timer(5, _abort, args=(stream, expired))
                deadline.daemon = True
                deadline.start()
                try:
                    stream.do_handshake()
                    public_certificate = stream.getpeercert()
                    valid_until = datetime.fromtimestamp(ssl.cert_time_to_seconds(public_certificate["notAfter"]), timezone.utc)
                    tls = {"status": "verified", "protocol": stream.version(), "expires_utc": valid_until.isoformat(),
                           "leaf_sha256": hashlib.sha256(stream.getpeercert(binary_form=True)).hexdigest()}
                    phase = "http"
                    # The asset pilot has a fixed target, and observes the asset
                    # normally served by the cache instead of forcing validation.
                    request_headers = ("Accept-Encoding: identity\r\n" if asset_path
                                       else "Accept: text/html,*/*;q=0.1\r\nCache-Control: no-cache\r\n")
                    request = (f"GET {asset_path or '/'} HTTP/1.1\r\nHost: {domain}\r\n"
                               f"{request_headers}"
                               "User-Agent: EdgeScope-ReleaseProof/1.0\r\nConnection: close\r\n\r\n")
                    stream.sendall(request.encode("ascii"))
                    with HTTPResponse(stream, method="GET") as response:
                        response.begin()
                        return tls, read_response(response, domain), None
                finally:
                    deadline.cancel()
    except ssl.SSLCertVerificationError as error:
        return {"status": "invalid", "reason": "certificate_verification_failed",
                "verify_code": error.verify_code}, None, "certificate_verification_failed"
    except (OSError, HTTPException, ValueError, KeyError) as error:
        if not diagnose:
            return tls, None, "https_response_unavailable" if tls["status"] == "verified" else "tls_unavailable"
        if expired.is_set():
            return tls, None, phase + "_timeout"
        if phase == "local" or isinstance(error, (ValueError, KeyError)):
            return tls, None, "probe_unavailable"
        # OpenSSL error numbers are not operating system errno values.
        if isinstance(error, OSError) and not isinstance(error, ssl.SSLError):
            if error.errno in _LOCAL_CONNECTIVITY_ERRORS:
                return tls, None, "probe_network_unavailable"
            if error.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH}:
                return tls, None, "network_path_unreachable"
            if isinstance(error, TimeoutError):
                return tls, None, phase + "_timeout"
        return tls, None, {"tcp": "tcp_unavailable", "tls": "tls_handshake_unavailable",
                           "http": "http_response_unavailable"}[phase]


def observe(domain, key_hash, *, read_response=_release_response, post_quantum=False):
    scope = authorize_host(domain, key_hash)
    base = {"authorization": scope, "tls": None, "http": None}
    if scope["status"] != "verified":
        if post_quantum:
            base["pq"] = pq_release.observation(domain, unavailable=scope.get("reason", "authorization_required"))
        return {**base, "observed_utc": utc_now()}
    address, reason = public_address(domain, stable_ipv4=True) if post_quantum else public_address(domain)
    if not address:
        if post_quantum:
            base["pq"] = pq_release.observation(domain, unavailable=reason)
        return {**base, "reason": reason, "observed_utc": utc_now()}
    tls, http, reason = https_observation(domain, address, read_response=read_response)
    snapshot = {**base, "tls": tls, "http": http, "reason": reason, "observed_utc": utc_now()}
    if post_quantum:
        snapshot["pq"] = pq_release.observation(domain, address)
    return snapshot


def observe_pq(domain, key_hash):
    return observe(domain, key_hash, post_quantum=True)


def receipt(domain, release_ref, status, days, expected_headers, observation, *, pq_baseline=None):
    authorization = observation["authorization"]
    tls = observation["tls"]
    http = observation["http"]
    expiry_check = None
    if tls and tls["status"] == "verified":
        expiry = datetime.fromisoformat(tls["expires_utc"])
        checked_at = datetime.fromisoformat(observation["observed_utc"])
        expiry_check = expiry >= checked_at + timedelta(days=days)

    header_checks = None
    http_check = None
    if http is not None:
        http_check = http["status"] == status
        header_checks = {}
        for header, wanted in expected_headers.items():
            values = http["headers"].get(header, [])
            state = "match" if values == [wanted] else ("different" if values else "missing")
            header_checks[header] = {"status": state, "expected": wanted,
                                     "observed": [value[:512] for value in values[:3]],
                                     "truncated": len(values) > 3 or any(len(value) > 512 for value in values)}

    if authorization["status"] == "required":
        outcome = "authorization_required"
    elif (tls and tls["status"] == "invalid") or expiry_check is False or http_check is False:
        outcome = "fail"
    elif http is None:
        outcome = "unknown"
    elif any(item["status"] != "match" for item in header_checks.values()):
        outcome = "fail"
    else:
        outcome = "pass"
    result = {"domain": domain, "release_ref": release_ref, "observed_utc": observation["observed_utc"],
            "request": {"method": "GET", "path": "/", "port": 443},
            "status": outcome, "reason": observation.get("reason") or authorization.get("reason"),
            "authorization": authorization, "tls": tls,
            "certificate_check": {"minimum_days": days, "matched": expiry_check},
            "http": {"status": http["status"] if http else None, "expected_status": status, "matched": http_check},
            "headers": header_checks}
    if "pq" in observation:
        evidence = observation["pq"]
        result["post_quantum"] = {"observation": evidence, "comparison": (
            pq_release.comparison(pq_baseline, evidence) if pq_baseline is not None else None)}
    return result
