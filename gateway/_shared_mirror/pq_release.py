"""Negotiated TLS key exchange for an authorized, address-pinned release probe."""

from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import os
import re
from select import select
import subprocess
from time import monotonic

from .public_utility import domain_name


OPENSSL = "/usr/bin/openssl"
PROFILE = "tls13-x25519mlkem768-x25519-p256-v1"
VANTAGE = "edgescope_vps"
PROTOCOL = "TLSv1.3"
GROUPS = {"X25519MLKEM768": "hybrid_negotiated", "X25519": "classical_negotiated", "P-256": "classical_negotiated"}
REASONS = (
    "authorization_required", "ownership_dns_unavailable", "address_dns_unavailable", "no_public_ipv4",
    "probe_client_unavailable", "probe_client_changed", "probe_timeout", "handshake_unverified",
    "negotiated_group_unavailable",
)
VERSION = re.compile(r"OpenSSL (\d{1,2})\.(\d{1,2})\.\d{1,4}[a-z]?")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)")
FIELDS = {
    "domain": {"type": "string", "maxLength": 253},
    "peer_ipv4": {"type": ["string", "null"], "maxLength": 15, "format": "ipv4"},
    "vantage": {"type": "string", "minLength": 1, "maxLength": 64},
    "profile": {"type": "string", "minLength": 1, "maxLength": 64},
    "client_version": {"type": ["string", "null"], "maxLength": 32},
    "client_build_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
    "observed_utc": {"type": "string", "format": "date-time", "maxLength": 32},
    "protocol": {"enum": [PROTOCOL, None]},
    "group": {"enum": [*GROUPS, None]},
    "status": {"enum": ["hybrid_negotiated", "classical_negotiated", "unknown"]},
    "reason": {"enum": [*REASONS, None]},
}
SCHEMA = {
    "type": "object", "additionalProperties": False,
    "description": "Capture negotiated TLS key exchange. Optionally compare to a prior observation saved by the caller.",
    "properties": {"baseline": {"type": "object", "additionalProperties": False,
                                "required": list(FIELDS), "properties": FIELDS}},
}


def _when(value):
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise ValueError("Invalid PQ observation timestamp.")
    return datetime.fromisoformat(value)


def _ipv4(value):
    return isinstance(value, str) and str(ipaddress.IPv4Address(value)) == value


def baseline_value(body):
    if not isinstance(body, dict) or set(body) - {"baseline"}:
        raise ValueError("Send pq as an object with an optional baseline observation.")
    if "baseline" not in body:
        return None
    baseline = body["baseline"]
    if not isinstance(baseline, dict) or set(baseline) != FIELDS.keys():
        raise ValueError("Send the saved post_quantum.observation as your PQ baseline.")
    if domain_name(baseline["domain"]) != baseline["domain"]:
        raise ValueError("Invalid PQ baseline hostname.")
    for field in ("profile", "vantage"):
        if not isinstance(baseline[field], str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", baseline[field]):
            raise ValueError("Invalid PQ baseline probe identity.")
    client = baseline["client_version"]
    if client is not None and (not isinstance(client, str) or not VERSION.fullmatch(client)):
        raise ValueError("Invalid PQ baseline client.")
    build = baseline["client_build_sha256"]
    if build is not None and (not isinstance(build, str) or not re.fullmatch(r"[0-9a-f]{64}", build)):
        raise ValueError("Invalid PQ baseline client build.")
    if (client is None) != (build is None):
        raise ValueError("Provide the client version and build together.")
    address = baseline["peer_ipv4"]
    if address is not None and not _ipv4(address):
        raise ValueError("Invalid PQ baseline address.")
    _when(baseline["observed_utc"])
    status, group, protocol, reason = (baseline[field] for field in ("status", "group", "protocol", "reason"))
    if status == "unknown":
        if group is not None or protocol is not None or reason not in REASONS:
            raise ValueError("Invalid unknown PQ baseline.")
    elif (not isinstance(group, str) or group not in GROUPS or status != GROUPS[group]
          or protocol != PROTOCOL or reason is not None or address is None or build is None):
        raise ValueError("Invalid completed PQ baseline.")
    return baseline


def _process(arguments, *, timeout, version=False):
    # TLS application output is peer-controlled. Only read the brief diagnostic stream.
    stdout = subprocess.PIPE if version else subprocess.DEVNULL
    stderr = subprocess.DEVNULL if version else subprocess.PIPE
    with subprocess.Popen([OPENSSL, *arguments], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                          env={"LC_ALL": "C", "OPENSSL_CONF": "/dev/null"}) as process:
        pipe = process.stdout if version else process.stderr
        deadline = monotonic() + timeout
        content = bytearray()
        try:
            while True:
                remaining = deadline - monotonic()
                if remaining <= 0 or not select([pipe], [], [], remaining)[0]:
                    raise TimeoutError
                block = os.read(pipe.fileno(), min(1024, 4097 - len(content)))
                if not block:
                    return process.wait(timeout=max(0, deadline - monotonic())), bytes(content)
                content.extend(block)
                if len(content) > 4096:
                    raise ValueError("TLS probe diagnostics exceeded their limit.")
        finally:
            if process.poll() is None:
                process.kill()


def client_build():
    try:
        code, output = _process(["version", "-a"], timeout=2, version=True)
        line = output.decode("ascii").strip()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    match = VERSION.match(line)
    if code or not match or tuple(map(int, match.groups())) < (3, 5) or not line[match.end():].startswith(" "):
        return None
    return match[0], sha256(output).hexdigest()


def _verified_group(code, diagnostics):
    lines = diagnostics.decode("utf-8", errors="replace").splitlines()
    if (code or lines.count("CONNECTION ESTABLISHED") != 1
            or [line for line in lines if line.startswith("Verification:")] != ["Verification: OK"]
            or [line for line in lines if line.startswith("Protocol version:")] != [f"Protocol version: {PROTOCOL}"]):
        return None, "handshake_unverified"
    candidates = [line for line in lines if line.startswith(("Negotiated TLS1.3 group:", "Peer Temp Key:"))]
    if len(candidates) != 1:
        return None, "negotiated_group_unavailable"
    kind, _, group = candidates[0].partition(": ")
    if kind == "Peer Temp Key":
        match = re.fullmatch(r"(?:ECDH, )?(X25519|prime256v1|secp256r1|P-256), \d{1,4} bits", group)
        if not match:
            return None, "negotiated_group_unavailable"
        group = match[1]
    if group in ("secp256r1", "prime256v1"):
        group = "P-256"
    return (group, None) if group in GROUPS else (None, "negotiated_group_unavailable")


def _handshake(domain, address):
    return _process(["s_client", "-connect", f"{address}:443", "-servername", domain,
                     "-verify_hostname", domain, "-verify_return_error", "-purpose", "sslserver",
                     "-tls1_3", "-groups", "X25519MLKEM768:X25519:P-256", "-brief", "-no-interactive"], timeout=5)


def observation(domain, address=None, *, unavailable=None):
    client = None
    group = None
    if unavailable is None:
        client = client_build()
        if not client or not _ipv4(address) or domain_name(domain) != domain:
            unavailable = "probe_client_unavailable"
        else:
            try:
                group, unavailable = _verified_group(*_handshake(domain, address))
                if group and client != client_build():
                    client, group, unavailable = None, None, "probe_client_changed"
            except (TimeoutError, subprocess.TimeoutExpired):
                unavailable = "probe_timeout"
            except (OSError, ValueError):
                unavailable = "probe_client_unavailable"
    return {"domain": domain, "peer_ipv4": address, "vantage": VANTAGE, "profile": PROFILE,
            "client_version": client[0] if client else None, "client_build_sha256": client[1] if client else None,
            "observed_utc": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "protocol": PROTOCOL if group else None, "group": group,
            "status": GROUPS[group] if group else "unknown", "reason": unavailable}


def comparison(baseline, current):
    reason = None
    if "unknown" in (baseline["status"], current["status"]):
        reason = "evidence_unavailable"
    else:
        for field in ("domain", "peer_ipv4", "vantage", "profile", "client_version", "client_build_sha256"):
            if baseline[field] != current[field]:
                reason = f"{field}_changed"
                break
        if reason is None and _when(baseline["observed_utc"]) >= _when(current["observed_utc"]):
            reason = "baseline_not_earlier"
    if reason:
        status = "inconclusive"
    else:
        outcomes = {(True, True): "preserved", (True, False): "regressed",
                    (False, True): "improved", (False, False): "unchanged_classical"}
        status = outcomes[(baseline["status"] == "hybrid_negotiated", current["status"] == "hybrid_negotiated")]
    return {"status": status, "reason": reason, "baseline_source": "caller_supplied"}
