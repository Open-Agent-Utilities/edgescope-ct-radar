"""EdgeScope v2.0.0 Hybrid PCI DSS 4.0.1 (Requirements 6.4.3 & 11.6.1) Engine.

Performs SSRF-safe server-side HTML capture, external script SHA-384 integrity
calculation (excluding rolling payment SDKs so checkouts never break), exact
HTTP security header fingerprinting, actionable CSP/SRI/Cloudflare Worker
generation, real-user CSP violation ingestion (legacy csp-report + Reporting API),
and Ed25519 signed QSA evidence receipts.
"""
from __future__ import annotations

import asyncio
import base64
import csv
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import io
import ipaddress
import json
import re
import socket
import ssl
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

import signing
from _shared_mirror.public_utility import domain_name, utc_now

SCOPE_DISCLAIMER = (
    "Covers static HTML, fetched external script SHA-384 integrity, and HTTP security headers. "
    "Pair with the live real-user CSP violation collector and enforcing CSP/Worker to cover runtime "
    "DOM injections and active blocking. Decision-support evidence only; does not guarantee QSA audit passage."
)

MAX_REDIRECTS = 3
MAX_HTML_BYTES = 512 * 1024
MAX_SCRIPTS_FETCHED = 30
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_URL_LENGTH = 2048
AMBIGUOUS_RE = re.compile(r"[\\\x00-\x20\x7f]")

# Rolling payment SDKs & mutable vendor loaders: NEVER pin static SRI hashes on these
# because silent vendor security updates would break live merchant checkouts.
DYNAMIC_MUTABLE_HOSTS = frozenset({
    "js.stripe.com",
    "m.stripe.network",
    "checkout.stripe.com",
    "www.paypal.com",
    "www.paypalobjects.com",
    "www.sandbox.paypal.com",
    "checkoutshopper-live.adyen.com",
    "checkoutshopper-test.adyen.com",
    "js.braintreegateway.com",
    "assets.braintreegateway.com",
    "web.squarecdn.com",
    "sandbox.web.squarecdn.com",
    "js.squareup.com",
    "cdn.checkout.com",
    "x.klarnacdn.net",
    "pay.google.com",
    "applepay.cdn-apple.com",
    "cdn.shopify.com",
    "shop.app",
    "challenges.cloudflare.com",
    "static.cloudflareinsights.com",
    "www.google.com",
    "www.gstatic.com",
    "hcaptcha.com",
    "js.hcaptcha.com",
})

# High-risk marketing / tag-manager hosts that can dynamically load arbitrary unreviewed scripts on payment pages.
TAG_MANAGER_HOSTS = frozenset({
    "www.googletagmanager.com",
    "googletagmanager.com",
    "www.google-analytics.com",
    "connect.facebook.net",
    "snap.licdn.com",
    "analytics.tiktok.com",
    "static.hotjar.com",
    "cdn.segment.com",
    "cdn.heapanalytics.com",
    "bat.bing.com",
    "sc-static.net",
    "s.pinimg.com",
    "static.ads-twitter.com",
})

PAYMENT_IFRAME_HINTS = (
    ("stripe.com", "Stripe Elements / Checkout"),
    ("stripe.network", "Stripe"),
    ("adyen.com", "Adyen Drop-in"),
    ("braintreegateway.com", "Braintree Hosted Fields"),
    ("paypal.com", "PayPal"),
    ("squareup.com", "Square Web Payments"),
    ("squarecdn.com", "Square Web Payments"),
    ("checkout.com", "Checkout.com Frames"),
    ("klarna.com", "Klarna"),
    ("klarnacdn.net", "Klarna"),
)

SECURITY_HEADERS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "reporting-endpoints",
)

EXTENSION_NOISE_PREFIXES = (
    "chrome-extension://",
    "moz-extension://",
    "safari-extension://",
    "safari-web-extension://",
    "ms-browser-extension://",
    "about:blank",
    "blob:chrome-extension://",
    "wasm-eval",
)


def is_global_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return addr.is_global and not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


def normalize_public_url(raw: str) -> tuple[str, str, int]:
    if not isinstance(raw, str):
        raise ValueError("Send a public HTTP(S) URL.")
    value = raw.strip()
    if not value or len(value) > MAX_URL_LENGTH or AMBIGUOUS_RE.search(value):
        raise ValueError("Send a valid public HTTP(S) URL without spaces or control characters.")
    if "://" not in value:
        value = "https://" + value
    parsed = urlsplit(value)
    if parsed.scheme not in ("https", "http"):
        raise ValueError("Only http and https URLs are supported.")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise ValueError("URL must not include credentials or fragments.")
    if not parsed.hostname:
        raise ValueError("URL must include a public hostname.")
    host = domain_name(parsed.hostname)
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if port not in (80, 443):
        raise ValueError("Only standard HTTP/HTTPS ports 80 and 443 are allowed.")
    authority = host if (parsed.scheme == "https" and port == 443) or (parsed.scheme == "http" and port == 80) else f"{host}:{port}"
    clean = urlunsplit((parsed.scheme, authority, parsed.path or "/", parsed.query, ""))
    return clean, host, port


def resolve_global_ips(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve hostname {host}.") from exc
    ips = []
    for info in infos:
        ip = info[4][0]
        if not is_global_ip(ip):
            raise ValueError(f"Blocked non-public IP address ({ip}) for hostname {host}.")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise ValueError(f"No public IP addresses found for {host}.")
    return ips


class _CheckoutHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base_href: str | None = None
        self.scripts: list[dict] = []
        self.inline_scripts: list[dict] = []
        self.iframes: list[str] = []
        self._in_inert: list[str] = []
        self._current_inline: dict | None = None
        self._inline_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        t = tag.lower()
        if t in ("template", "noscript"):
            self._in_inert.append(t)
            return
        if self._in_inert:
            return
        amap = {}
        for k, v in attrs:
            amap.setdefault(k.lower(), v or "")
        if t == "base" and self.base_href is None and "href" in amap:
            self.base_href = amap["href"].strip()
        elif t == "iframe" and amap.get("src"):
            self.iframes.append(amap["src"].strip())
        elif t == "script":
            stype = amap.get("type", "").strip().lower()
            if stype not in ("", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript"):
                return
            if "src" in amap and amap["src"].strip():
                self.scripts.append({
                    "raw_src": amap["src"].strip(),
                    "integrity": amap.get("integrity", "").strip() or None,
                    "crossorigin": amap.get("crossorigin", "").strip() or None,
                    "nonce_present": bool(amap.get("nonce", "").strip()),
                    "async": "async" in amap,
                    "defer": "defer" in amap,
                })
            else:
                self._current_inline = {
                    "nonce_present": bool(amap.get("nonce", "").strip()),
                }
                self._inline_buf = []

    def handle_data(self, data: str):
        if self._current_inline is not None:
            self._inline_buf.append(data)

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t in self._in_inert:
            idx = len(self._in_inert) - 1 - self._in_inert[::-1].index(t)
            del self._in_inert[idx:]
            return
        if t == "script" and self._current_inline is not None:
            body = "".join(self._inline_buf).strip()
            if body:
                digest = base64.b64encode(hashlib.sha384(body.encode("utf-8")).digest()).decode("ascii")
                self.inline_scripts.append({
                    "bytes": len(body.encode("utf-8")),
                    "nonce_present": self._current_inline["nonce_present"],
                    "sha384": f"sha384-{digest}",
                })
            self._current_inline = None
            self._inline_buf = []


async def _ssrf_safe_get(
    client: httpx.AsyncClient,
    raw_url: str,
    *,
    max_bytes: int,
    max_redirects: int = MAX_REDIRECTS,
    timeout: float = 2.2,
) -> tuple[str, int, dict[str, str], bytes, list[str]]:
    url, host, port = normalize_public_url(raw_url)
    chain = [url]
    for _ in range(max_redirects + 1):
        await asyncio.to_thread(resolve_global_ips, host, port)
        async with client.stream("GET", url, timeout=timeout, follow_redirects=False) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc or len(chain) > max_redirects:
                    raise ValueError("Too many redirects or missing redirect location.")
                next_url = urljoin(url, loc.strip())
                url, host, port = normalize_public_url(next_url)
                chain.append(url)
                continue
            buf = bytearray()
            async for chunk in resp.aiter_bytes(chunk_size=16384):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    buf = buf[:max_bytes]
                    break
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return url, resp.status_code, headers, bytes(buf), chain
    raise ValueError("Exceeded maximum redirect hops.")


def _tls_posture_sync(host: str, timeout: float = 1.6) -> dict:
    try:
        ips = resolve_global_ips(host, 443)
    except ValueError as exc:
        return {"status": "blocked", "reason": str(exc)}
    ip = ips[0]
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    ctx = ssl.create_default_context()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, 443))
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
            return {
                "status": "verified",
                "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
                "expires": cert.get("notAfter"),
                "tls_version": ssock.version(),
            }
    except ssl.SSLCertVerificationError as exc:
        return {"status": "certificate_unverified", "reason": str(exc)[:140]}
    except Exception:
        return {"status": "unknown"}
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _classify_script_host(script_host: str, page_host: str) -> tuple[str, str]:
    if script_host == page_host or script_host.endswith("." + page_host):
        return "first_party", "application"
    if script_host in TAG_MANAGER_HOSTS or any(script_host.endswith("." + h) for h in TAG_MANAGER_HOSTS):
        return "third_party", "tag_manager_or_analytics"
    if script_host in DYNAMIC_MUTABLE_HOSTS or any(script_host.endswith("." + h) for h in DYNAMIC_MUTABLE_HOSTS):
        return "third_party", "rolling_payment_or_platform_sdk"
    return "third_party", "external_vendor_script"


def _build_remedies(
    *,
    page_host: str,
    scripts: list[dict],
    iframes: list[dict],
    site_token_placeholder: str = "YOUR_SITE_TOKEN",
) -> dict:
    script_hosts = sorted({s["host"] for s in scripts if s["origin_type"] == "third_party" and s["category"] != "tag_manager_or_analytics"})
    frame_hosts = sorted({f["host"] for f in iframes if f.get("host")})

    report_url = f"https://edge-compliance-node.org/v1/pci/csp-report/{site_token_placeholder}"
    script_src = " ".join(["'self'", *[f"https://{h}" for h in script_hosts]])
    frame_src = " ".join(["'self'", *[f"https://{h}" for h in frame_hosts]]) if frame_hosts else "'self'"
    csp_header = (
        f"default-src 'self'; script-src {script_src}; frame-src {frame_src}; "
        f"object-src 'none'; base-uri 'self'; frame-ancestors 'self'; "
        f"report-uri {report_url}; report-to edgescope-pci"
    )
    reporting_endpoints = f'edgescope-pci="{report_url}"'

    sri_snippets = []
    for s in scripts:
        if s["sri_status"] == "missing_sri_recommended" and s.get("computed_sha384"):
            sri_snippets.append({
                "url": s["url"],
                "sha384": s["computed_sha384"],
                "html_tag": f'<script src="{s["url"]}" integrity="{s["computed_sha384"]}" crossorigin="anonymous"></script>',
            })

    cf_worker = f"""// EdgeScope PCI DSS 4.0.1 (6.4.3 & 11.6.1) Cloudflare Worker
// Deploy on your checkout route (e.g. {page_host}/checkout*)
export default {{
  async fetch(request) {{
    const response = await fetch(request);
    const headers = new Headers(response.headers);
    headers.set("Content-Security-Policy", "{csp_header}");
    headers.set("Reporting-Endpoints", '{reporting_endpoints}');
    headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("X-Frame-Options", "SAMEORIGIN");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    return new Response(response.body, {{
      status: response.status,
      statusText: response.statusText,
      headers,
    }});
  }},
}};"""

    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(["script_url", "host", "origin_type", "category", "sri_status", "computed_sha384", "business_justification", "authorized_by", "observed_utc"])
    obs = utc_now()
    for s in scripts:
        writer.writerow([
            s["url"], s["host"], s["origin_type"], s["category"], s["sri_status"],
            s.get("computed_sha384") or "", "", "", obs,
        ])

    return {
        "recommended_csp": csp_header,
        "reporting_endpoints_header": reporting_endpoints,
        "csp_collector_url_template": report_url,
        "sri_snippets": sri_snippets,
        "cloudflare_worker_js": cf_worker,
        "csv_643_inventory": csv_buf.getvalue(),
    }


def _evaluate_audit(
    *,
    final_url: str,
    page_host: str,
    status_code: int,
    headers: dict[str, str],
    scripts: list[dict],
    inline_scripts: list[dict],
    iframes: list[dict],
    tls_info: dict,
    redirect_chain: list[str],
    is_synthetic_demo: bool = False,
    mode: str = "trial",
    signing_key_path=signing.DEFAULT_KEY_PATH,
) -> dict:
    # 1. Req 11.6.1 HTTP Security Header snapshot & fingerprint
    sec_snapshot = {h: headers.get(h) for h in SECURITY_HEADERS}
    header_fp = hashlib.sha256(signing.canonical_json(sec_snapshot)).hexdigest()

    csp_enforce = sec_snapshot.get("content-security-policy") or ""
    csp_ro = sec_snapshot.get("content-security-policy-report-only") or ""
    csp_any = csp_enforce or csp_ro

    findings: list[dict] = []
    deductions = 0

    def add_finding(req: str, code: str, severity: str, penalty: int, detail: str):
        nonlocal deductions
        deductions += penalty
        findings.append({
            "requirement": req, "code": code, "severity": severity,
            "penalty": penalty, "detail": detail,
        })

    # Req 11.6.1 checks
    if not csp_enforce and not csp_ro:
        add_finding("11.6.1", "missing_csp", "critical", 25, "No Content-Security-Policy header observed; payment page has no browser-enforced script allowlist.")
    elif not csp_enforce and csp_ro:
        add_finding("11.6.1", "csp_report_only_not_enforcing", "medium", 10, "Only Content-Security-Policy-Report-Only is set; unauthorized scripts are logged but not blocked.")

    def _script_directive(csp_val: str) -> str:
        parts = [seg.strip() for seg in csp_val.split(";") if seg.strip()]
        for seg in parts:
            if seg.lower().startswith("script-src"):
                return seg.lower()
        for seg in parts:
            if seg.lower().startswith("default-src"):
                return seg.lower()
        return ""
    _sd = _script_directive(csp_enforce) if csp_enforce else ""
    if _sd and ("'unsafe-inline'" in _sd or "'unsafe-eval'" in _sd):
        add_finding("6.4.3", "csp_allows_unsafe_inline_or_eval", "high", 15, "Enforced CSP permits 'unsafe-inline' or 'unsafe-eval', weakening 6.4.3 script authorization.")

    if csp_any and ("report-uri" not in csp_any.lower() and "report-to" not in csp_any.lower()):
        add_finding("11.6.1", "csp_missing_reporting_endpoint", "medium", 10, "CSP lacks report-uri or report-to directive for real-user tamper/violation telemetry.")

    if not sec_snapshot.get("strict-transport-security"):
        add_finding("11.6.1", "missing_hsts", "medium", 8, "Missing Strict-Transport-Security (HSTS) header.")
    if (sec_snapshot.get("x-content-type-options") or "").strip().lower() != "nosniff":
        add_finding("11.6.1", "missing_x_content_type_options", "medium", 8, "Missing X-Content-Type-Options: nosniff header.")
    if not sec_snapshot.get("x-frame-options") and "frame-ancestors" not in csp_any.lower():
        add_finding("11.6.1", "missing_clickjacking_protection", "medium", 7, "Neither X-Frame-Options nor CSP frame-ancestors is configured.")
    if not sec_snapshot.get("referrer-policy"):
        add_finding("11.6.1", "missing_referrer_policy", "low", 4, "Missing Referrer-Policy header.")

    if tls_info.get("status") == "certificate_unverified":
        add_finding("11.6.1", "tls_certificate_unverified", "critical", 25, "TLS certificate on port 443 failed verification.")

    # Req 6.4.3 script checks
    tag_mgrs = [s for s in scripts if s["category"] == "tag_manager_or_analytics"]
    missing_sri_pinned = [s for s in scripts if s["sri_status"] == "missing_sri_recommended"]
    rolling_sdks = [s for s in scripts if s["sri_status"] == "excluded_rolling_sdk"]
    unnonced_inline = [s for s in inline_scripts if not s["nonce_present"]]

    if tag_mgrs:
        hosts_str = ", ".join(sorted({s["host"] for s in tag_mgrs}))
        add_finding(
            "6.4.3", "high_risk_tag_manager_on_checkout", "critical", 25,
            f"Tag manager or marketing pixel detected ({hosts_str}). Remove tag managers from card-entry pages to avoid unauthorized dynamic script injection.",
        )
    if missing_sri_pinned:
        add_finding(
            "6.4.3", "third_party_scripts_missing_sri", "high", min(20, 6 * len(missing_sri_pinned)),
            f"{len(missing_sri_pinned)} non-rolling third-party script(s) lack Subresource Integrity (integrity=sha384-...).",
        )
    if unnonced_inline:
        add_finding(
            "6.4.3", "inline_scripts_without_nonce", "medium", 8,
            f"{len(unnonced_inline)} executable inline <script> block(s) lack a CSP nonce attribute.",
        )

    score = max(0, 100 - deductions)
    severities = {f["severity"] for f in findings}
    if "critical" in severities or score < 55:
        verdict = "CRITICAL_GAPS"
    elif findings or score < 85:
        verdict = "ACTION_REQUIRED"
    else:
        verdict = "PASS_BASELINE"

    inv_fp = hashlib.sha256(signing.canonical_json([
        {"url": s["url"], "sha384": s.get("computed_sha384"), "integrity": s.get("integrity")}
        for s in scripts
    ])).hexdigest()

    remedies = _build_remedies(page_host=page_host, scripts=scripts, iframes=iframes)

    audit_payload = {
        "target_url": final_url,
        "page_host": page_host,
        "http_status": status_code,
        "redirect_chain": redirect_chain,
        "is_synthetic_demo": is_synthetic_demo,
        "observed_utc": utc_now(),
        "ruleset_version": signing.RULESET_VERSION,
        "verdict": verdict,
        "pci_readiness_score": score,
        "findings": findings,
        "requirement_6_4_3": {
            "total_external_scripts": len(scripts),
            "first_party_scripts": sum(1 for s in scripts if s["origin_type"] == "first_party"),
            "third_party_scripts": sum(1 for s in scripts if s["origin_type"] == "third_party"),
            "rolling_payment_sdks_excluded_from_sri": len(rolling_sdks),
            "tag_managers_flagged": len(tag_mgrs),
            "scripts_missing_recommended_sri": len(missing_sri_pinned),
            "inline_script_count": len(inline_scripts),
            "payment_iframes_detected": iframes,
            "inventory_fingerprint_sha256": inv_fp,
            "scripts": scripts,
        },
        "requirement_11_6_1": {
            "header_fingerprint_sha256": header_fp,
            "security_headers": sec_snapshot,
            "tls": tls_info,
        },
        "remedies": remedies,
        "scope_disclaimer": SCOPE_DISCLAIMER,
    }

    receipt = signing.sign_receipt(
        target_url=final_url,
        audit_payload=audit_payload,
        mode=mode,
        key_path=signing_key_path,
    )

    return {**audit_payload, "signed_receipt": receipt}


async def audit_url(
    raw_url: str,
    *,
    mode: str = "trial",
    signing_key_path=signing.DEFAULT_KEY_PATH,
) -> dict:
    clean_url, initial_host, _ = normalize_public_url(raw_url)
    ua_headers = {"User-Agent": "Mozilla/5.0 (compatible; EdgeScopePCI/2.0; +https://edge-compliance-node.org)"}

    async with httpx.AsyncClient(headers=ua_headers, follow_redirects=False) as client:
        final_url, status_code, resp_headers, html_bytes, chain = await _ssrf_safe_get(
            client, clean_url, max_bytes=MAX_HTML_BYTES, max_redirects=MAX_REDIRECTS, timeout=2.2
        )
        final_host = urlsplit(final_url).hostname or initial_host

        parser = _CheckoutHTMLParser()
        parser.feed(html_bytes.decode("utf-8", errors="replace"))
        parser.close()
        base_url = urljoin(final_url, parser.base_href) if parser.base_href else final_url

        # Deduplicate scripts and classify
        seen_urls = set()
        script_records = []
        for s in parser.scripts:
            abs_url = urljoin(base_url, s["raw_src"])
            try:
                norm_s_url, s_host, _ = normalize_public_url(abs_url)
            except ValueError:
                continue
            if norm_s_url in seen_urls or len(script_records) >= MAX_SCRIPTS_FETCHED:
                continue
            seen_urls.add(norm_s_url)
            origin_type, category = _classify_script_host(s_host, final_host)
            script_records.append({
                "url": norm_s_url,
                "host": s_host,
                "origin_type": origin_type,
                "category": category,
                "declared_integrity": s["integrity"],
                "crossorigin": s["crossorigin"],
                "nonce_present": s["nonce_present"],
                "computed_sha384": None,
                "sri_status": "first_party_same_origin" if origin_type == "first_party" else "pending",
                "sri_guidance": "",
                "business_justification": "",
                "authorized_by": "",
            })

        # Detect payment iframes
        iframes = []
        for raw_if in parser.iframes[:20]:
            abs_if = urljoin(base_url, raw_if)
            try:
                norm_if, if_host, _ = normalize_public_url(abs_if)
            except ValueError:
                continue
            provider = next((label for suffix, label in PAYMENT_IFRAME_HINTS if if_host == suffix or if_host.endswith("." + suffix)), None)
            iframes.append({"url": norm_if, "host": if_host, "payment_provider": provider})

        # Fetch third-party non-rolling scripts in parallel for live SHA-384 computation + TLS posture
        sem = asyncio.Semaphore(6)

        async def _inspect_script(rec: dict):
            if rec["origin_type"] == "first_party":
                rec["sri_status"] = "first_party_same_origin"
                rec["sri_guidance"] = "First-party script served from your own origin; protect with CSP script-src 'self' and CI release hashes."
                return
            if rec["category"] == "rolling_payment_or_platform_sdk":
                rec["sri_status"] = "excluded_rolling_sdk"
                rec["sri_guidance"] = (
                    "Never pin SRI on rolling payment SDKs (silent vendor updates break checkout). "
                    "Satisfy 6.4.3 via strict CSP script-src/frame-src/connect-src + continuous 11.6.1 drift monitoring."
                )
                return
            if rec["category"] == "tag_manager_or_analytics":
                rec["sri_status"] = "tag_manager_high_risk"
                rec["sri_guidance"] = "Remove tag managers and marketing pixels from card-entry pages; they load unreviewed dynamic child scripts."
                return
            async with sem:
                try:
                    _, scode, _, sbytes, _ = await _ssrf_safe_get(
                        client, rec["url"], max_bytes=MAX_SCRIPT_BYTES, max_redirects=2, timeout=1.4
                    )
                    if scode == 200 and sbytes:
                        digest = "sha384-" + base64.b64encode(hashlib.sha384(sbytes).digest()).decode("ascii")
                        rec["computed_sha384"] = digest
                        if rec["declared_integrity"]:
                            rec["sri_status"] = "sri_verified_match" if digest in rec["declared_integrity"] else "sri_hash_mismatch"
                            rec["sri_guidance"] = "SRI attribute matches live script SHA-384." if rec["sri_status"] == "sri_verified_match" else "Declared integrity hash differs from fetched bytes."
                        else:
                            rec["sri_status"] = "missing_sri_recommended"
                            rec["sri_guidance"] = "Pin computed SHA-384 integrity attribute on this versioned third-party script."
                    else:
                        rec["sri_status"] = "fetch_non_200"
                        rec["sri_guidance"] = f"Script returned HTTP {scode}; verify availability."
                except Exception:
                    rec["sri_status"] = "fetch_unavailable"
                    rec["sri_guidance"] = "Script could not be fetched within 1.4s safety budget."

        tls_task = asyncio.to_thread(_tls_posture_sync, final_host, 1.5)
        try:
            await asyncio.wait_for(asyncio.gather(*[_inspect_script(r) for r in script_records]), timeout=3.0)
        except asyncio.TimeoutError:
            for r in script_records:
                if r["sri_status"] == "pending":
                    r["sri_status"] = "fetch_unavailable"
        tls_info = await tls_task

    return _evaluate_audit(
        final_url=final_url,
        page_host=final_host,
        status_code=status_code,
        headers=resp_headers,
        scripts=script_records,
        inline_scripts=parser.inline_scripts,
        iframes=iframes,
        tls_info=tls_info,
        redirect_chain=chain,
        is_synthetic_demo=False,
        mode=mode,
        signing_key_path=signing_key_path,
    )


def synthetic_tampered_demo(
    *,
    mode: str = "trial",
    signing_key_path=signing.DEFAULT_KEY_PATH,
) -> dict:
    """Deterministic synthetic checkout demo showing rolling Stripe SDK, GTM warning, unpinned script, and missing headers."""
    demo_scripts = [
        {
            "url": "https://js.stripe.com/v3/",
            "host": "js.stripe.com",
            "origin_type": "third_party",
            "category": "rolling_payment_or_platform_sdk",
            "declared_integrity": None,
            "crossorigin": None,
            "nonce_present": False,
            "computed_sha384": None,
            "sri_status": "excluded_rolling_sdk",
            "sri_guidance": "Never pin SRI on rolling payment SDKs (silent vendor updates break checkout). Satisfy 6.4.3 via strict CSP script-src/frame-src/connect-src + continuous 11.6.1 drift monitoring.",
            "business_justification": "Stripe Elements tokenized card input",
            "authorized_by": "Payments Engineering",
        },
        {
            "url": "https://www.googletagmanager.com/gtm.js?id=GTM-DEMO123",
            "host": "www.googletagmanager.com",
            "origin_type": "third_party",
            "category": "tag_manager_or_analytics",
            "declared_integrity": None,
            "crossorigin": None,
            "nonce_present": False,
            "computed_sha384": None,
            "sri_status": "tag_manager_high_risk",
            "sri_guidance": "Remove tag managers and marketing pixels from card-entry pages; they load unreviewed dynamic child scripts.",
            "business_justification": "",
            "authorized_by": "",
        },
        {
            "url": "https://cdn.jsdelivr.net/npm/cleave.js@1.6.0/dist/cleave.min.js",
            "host": "cdn.jsdelivr.net",
            "origin_type": "third_party",
            "category": "external_vendor_script",
            "declared_integrity": None,
            "crossorigin": None,
            "nonce_present": False,
            "computed_sha384": "sha384-2n0P4h8m8zD7q9m4F6v4y9k3a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0",
            "sri_status": "missing_sri_recommended",
            "sri_guidance": "Pin computed SHA-384 integrity attribute on this versioned third-party script.",
            "business_justification": "",
            "authorized_by": "",
        },
        {
            "url": "https://checkout.demo-merchant.example/assets/pay-form.js",
            "host": "checkout.demo-merchant.example",
            "origin_type": "first_party",
            "category": "application",
            "declared_integrity": None,
            "crossorigin": None,
            "nonce_present": False,
            "computed_sha384": None,
            "sri_status": "first_party_same_origin",
            "sri_guidance": "First-party script served from your own origin.",
            "business_justification": "Checkout UI controller",
            "authorized_by": "Storefront Team",
        },
    ]
    demo_headers = {
        "content-security-policy-report-only": "default-src 'self' https:; script-src 'self' 'unsafe-inline' https:",
        "x-frame-options": "SAMEORIGIN",
    }
    demo_iframes = [{"url": "https://js.stripe.com/v3/elements-inner-card.html", "host": "js.stripe.com", "payment_provider": "Stripe Elements / Checkout"}]
    return _evaluate_audit(
        final_url="https://checkout.demo-merchant.example/pay",
        page_host="checkout.demo-merchant.example",
        status_code=200,
        headers=demo_headers,
        scripts=demo_scripts,
        inline_scripts=[{"bytes": 412, "nonce_present": False, "sha384": "sha384-demoInlineBlock0001"}],
        iframes=demo_iframes,
        tls_info={"status": "verified", "issuer": "Let's Encrypt (Synthetic Demo)", "tls_version": "TLSv1.3"},
        redirect_chain=["https://checkout.demo-merchant.example/pay"],
        is_synthetic_demo=True,
        mode=mode,
        signing_key_path=signing_key_path,
    )


def parse_csp_reports(raw_bytes: bytes) -> list[dict]:
    """Parse both legacy application/csp-report and modern application/reports+json payloads."""
    if not raw_bytes or len(raw_bytes) > 32 * 1024:
        raise ValueError("CSP report payload must be between 1 byte and 32 KB.")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid JSON in CSP report payload.") from exc

    normalized: list[dict] = []

    def _classify_noise(blocked: str, source_file: str) -> bool:
        for val in (blocked.lower(), source_file.lower()):
            if any(val.startswith(p) for p in EXTENSION_NOISE_PREFIXES):
                return True
        return False

    if isinstance(payload, dict) and isinstance(payload.get("csp-report"), dict):
        rep = payload["csp-report"]
        blocked = str(rep.get("blocked-uri") or "")[:512]
        source_file = str(rep.get("source-file") or "")[:512]
        normalized.append({
            "format": "legacy_csp_report",
            "document_uri": str(rep.get("document-uri") or "")[:512],
            "blocked_uri": blocked,
            "violated_directive": str(rep.get("effective-directive") or rep.get("violated-directive") or "")[:120],
            "source_file": source_file,
            "disposition": str(rep.get("disposition") or "enforce")[:32],
            "is_extension_noise": _classify_noise(blocked, source_file),
        })
    elif isinstance(payload, list):
        for item in payload[:25]:
            if not isinstance(item, dict):
                continue
            body = item.get("body") if isinstance(item.get("body"), dict) else {}
            if item.get("type") not in (None, "csp-violation") and not body.get("blockedURL"):
                continue
            blocked = str(body.get("blockedURL") or body.get("blocked-uri") or "")[:512]
            source_file = str(body.get("sourceFile") or body.get("source-file") or "")[:512]
            normalized.append({
                "format": "reporting_api_v1",
                "document_uri": str(body.get("documentURL") or item.get("url") or "")[:512],
                "blocked_uri": blocked,
                "violated_directive": str(body.get("effectiveDirective") or body.get("violated-directive") or "")[:120],
                "source_file": source_file,
                "disposition": str(body.get("disposition") or "enforce")[:32],
                "is_extension_noise": _classify_noise(blocked, source_file),
            })
    else:
        raise ValueError("Unsupported CSP report schema.")
    return normalized
