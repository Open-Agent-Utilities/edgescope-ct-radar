"""EdgeScope — Certificate Transparency radar API.
Fourth product in Open Agents family. Cloned skeleton from BreachWatch.
Focus: crt.sh differential monitoring + TLS posture + watchlists.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from _shared_mirror import header_monitor, network_context, reachability, script_drift

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("ES_DB_PATH", str(BASE_DIR / "data" / "edgescope.db"))
ADMIN_USER = os.environ.get("ES_ADMIN_USER", "esadmin")
ADMIN_PASS = os.environ.get("ES_ADMIN_PASS", "Edgescope-adm1n-2026")
UA = {"User-Agent": "Mozilla/5.0 (compatible; EdgeScopeBot/1.0; +https://edge-compliance-node.org)"}

INGEST_TOKEN_FILE = BASE_DIR / "data" / "ingest_token.txt"
INGEST_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
if not INGEST_TOKEN_FILE.exists():
    INGEST_TOKEN_FILE.write_text("es-" + secrets.token_urlsafe(16))
_INGEST_TOKEN = INGEST_TOKEN_FILE.read_text().strip()

TIERS = {"free": {"monthly_quota": 30, "domains": 3, "cron_hours": 24},
         "watchdog": {"monthly_quota": 1000, "domains": 25, "cron_hours": 1},
         "soc": {"monthly_quota": 5000, "domains": 250, "cron_hours": 0.1}}
TIER_PRICES_EUR = {"watchdog": 29, "soc": 99}

NEWS_FEEDS = []  # not used for edgescope; reserved
CRT_URL = "https://crt.sh/?q=%.{d}&output=json"

app = FastAPI(title="EdgeScope CT Radar API", version="1.0.0", docs_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET","POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_sb.path.insert(0, "/home/hermes/apps/_shared")
from branding import mount_brand_routes
mount_brand_routes(app, 'edgescope')




def _conn():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); return c

_LOCK = threading.Lock()

conn = _conn  # alias


conn = _conn  # compat alias (self-serve IP guard)

def migrate():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS api_keys(key_hash TEXT PRIMARY KEY, prefix TEXT, tier TEXT,
            created_utc TEXT, active INT DEFAULT 1, label TEXT DEFAULT '', email TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS usage_month(month TEXT, key_hash TEXT, calls INT DEFAULT 0,
            PRIMARY KEY(month, key_hash));
        CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT,
            domain TEXT, created_utc TEXT, active INT DEFAULT 1, last_baseline TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS cert_log(id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT,
            subdomain TEXT, first_seen_utc TEXT, discovered_utc TEXT);
        CREATE INDEX IF NOT EXISTS idx_certlog_dom ON cert_log(domain);
        CREATE TABLE IF NOT EXISTS audits(domain TEXT PRIMARY KEY, result_json TEXT, audited_utc TEXT);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT,
            source TEXT, external_id TEXT, tier TEXT, email TEXT, payload_json TEXT DEFAULT '{}');
        """)
        c.execute(header_monitor.CREATE_TABLE)
        c.execute(reachability.CREATE_TABLE)
        c.execute(script_drift.CREATE_STATE)
        c.execute(script_drift.CREATE_EVENTS)
        c.execute(script_drift.CREATE_INDEX)
migrate()

def _h(x): return hashlib.sha256(x.encode()).hexdigest()
def _month():
    n = datetime.now(timezone.utc); return f"{n.year:04d}-{n.month:02d}"

def issue_key(tier, label="", email=""):
    raw = "es_" + secrets.token_urlsafe(24)
    with _LOCK, conn() as c:
        c.execute("INSERT OR REPLACE INTO api_keys VALUES(?,?,?,?,1,?,?)",
                  (_h(raw), raw[:6], tier, datetime.now(timezone.utc).isoformat(timespec="seconds"), label, email))
    return raw

def lookup_key(raw):
    return conn().execute("SELECT key_hash,tier,active FROM api_keys WHERE key_hash=?", (_h(raw),)).fetchone()

def usage(kh):
    r = conn().execute("SELECT calls FROM usage_month WHERE month=? AND key_hash=?", (_month(), kh)).fetchone()
    return r["calls"] if r else 0

def incr(kh, n=1):
    with _LOCK, conn() as c:
        c.execute("INSERT INTO usage_month VALUES(?,?,?) ON CONFLICT(month,key_hash) DO UPDATE SET calls=calls+?",
                  (_month(), kh, n, n))

def remaining(tier, kh):
    return max(0, TIERS[tier]["monthly_quota"] - usage(kh))

def record_inv(source, ext, tier, email, payload={}):
    with conn() as c:
        c.execute("INSERT INTO invoices(created_utc,source,external_id,tier,email,payload_json) VALUES(?,?,?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(timespec="seconds"), source, ext, tier, email, json.dumps(payload)))

def invoice_seen(ext):
    return conn().execute("SELECT 1 FROM invoices WHERE external_id=?", (ext,)).fetchone() is not None

async def auth_dep(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key",
            "free_key": "POST /keys/self-serve with {email}"})
    row = lookup_key(authorization.split(None, 1)[1].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    rem = remaining(row["tier"], row["key_hash"])
    if rem <= 0:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://edge-compliance-node.org/#pricing"})
    return row, rem

@app.middleware("http")
async def meter_mw(request, call_next):
    resp = await call_next(request)
    kr = getattr(request.state, "es_key", None)
    if kr is not None:
        incr(kr["key_hash"])
        resp.headers["X-QuotaRemaining"] = str(max(0, remaining(kr["tier"], kr["key_hash"])))
        resp.headers["X-ES-Tier"] = kr["tier"]
    return resp

def ok(data, **meta): return {"ok": True, "data": data, "meta": meta or {}}

def _selfserve_ip_guard(request, conn_):
    """Rate-limit free key minting: 5/day per IP.Best-effort; IP from CF/XFF headers."""
    ip = (request.headers.get("x-forwarded-for", request.headers.get("cf-connecting-ip", ""))
          .split(",")[0].strip() or (request.client.host if request.client else "unknown"))
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    conn_.execute("""CREATE TABLE IF NOT EXISTS key_ips(day TEXT, ip TEXT, n INT DEFAULT 0,
                     PRIMARY KEY(day, ip))""")
    row = conn_.execute("SELECT n FROM key_ips WHERE day=? AND ip=?", (day, ip)).fetchone()
    if row and row["n"] >= 5:
        raise HTTPException(429, detail={"error": "too_many_free_keys_from_ip",
            "retry": "tomorrow", "note": "paid tiers unaffected"})
    conn_.execute("""INSERT INTO key_ips(day,ip,n) VALUES(?,?,1)
                     ON CONFLICT(day,ip) DO UPDATE SET n=n+1""", (day, ip))
    conn_.commit()

# --------------------------------------------------------------------------
def http_get(url, timeout=30):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()

def ct_fetch(domain: str) -> list[dict]:
    return fetch_crt_sh(domain)

def ct_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _summarize_entries(domain: str, entries: list[dict], timestamp_source: str) -> dict:
    observations = {}
    for entry in entries:
        entry_time = ct_timestamp(entry.get("entry_timestamp"))
        not_before = ct_timestamp(entry.get("not_before"))
        names = entry.get("name_value")
        if not isinstance(names, str):
            continue
        for raw_name in names.splitlines():
            name = raw_name.strip().lower().removeprefix("*.").rstrip(".")
            if not name.endswith("." + domain) or len(name) > 253:
                continue
            if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")):
                continue
            previous_entry, previous_validity = observations.get(name, (None, None))
            if entry_time is not None and (previous_entry is None or entry_time < previous_entry):
                previous_entry = entry_time
            if not_before is not None and (previous_validity is None or not_before < previous_validity):
                previous_validity = not_before
            observations[name] = (previous_entry, previous_validity)
    names = sorted(observations)[:200]
    subdomain_observations = []
    for name in names:
        observed, validity = observations[name]
        subdomain_observations.append({
            "subdomain": name,
            "earliest_ct_entry_utc": observed.isoformat() if observed is not None else None,
            "earliest_cert_not_before_utc": validity.isoformat() if validity is not None else None,
        })
    return {
        "domain": domain, "total_certs": len(entries),
        "unique_subdomains": len(observations), "subdomains": names,
        "subdomain_observations": subdomain_observations,
        "timestamp_source": timestamp_source,
    }


def summarize(domain: str) -> dict:
    return _summarize_entries(domain, ct_fetch(domain), "crt.sh results")


def _summarize_crt_live(domain):
    days, limited = fetch_crt_live(domain)
    result = _summarize_entries(domain, [{"name_value": name} for name in days], "crt.live")
    if limited and not result["subdomains"]:
        raise CTProviderError("sample_no_matching_names")
    result["subdomain_observations"] = [
        {**entry, "earliest_ct_entry_date": days.get(entry["subdomain"])}
        for entry in result["subdomain_observations"]
    ]
    return {**result, "total_certs": None, "coverage": "ct_name_index_page",
            "provider_sample_limited": limited}


def summarize_inventory(domain: str, *, public=False) -> dict:
    try:
        primary = summarize(domain)
    except CTProviderError as error:
        if _certspotter.enabled:
            try:
                entries = _certspotter.fetch(domain, public=public)
            except CTProviderError as fallback:
                raise CTProviderError(str(error), fallback_reason=str(fallback)) from None
            return {**_summarize_entries(domain, entries, "Cert Spotter"),
                    "coverage": "unexpired_certificate_page", "provider_sample_limited": bool(entries)}
        try:
            return _summarize_crt_live(domain)
        except CTProviderError as fallback:
            raise CTProviderError(str(error), fallback_reason=str(fallback), fallback_source="crt.live") from None

    if not primary["subdomains"] and not _certspotter.enabled:
        try:
            secondary = _summarize_crt_live(domain)
            if secondary["subdomains"]:
                return secondary
        except CTProviderError as fallback:
            raise CTProviderError("no_matching_names", fallback_reason=str(fallback), fallback_source="crt.live") from None
    return primary


def summarize_public_inventory(domain: str) -> dict:
    return summarize_inventory(domain, public=True)


def record_local_discovery(domain, observations):
    if not observations:
        return observations
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    names = [entry["subdomain"] for entry in observations]
    with _LOCK, conn() as c:
        c.executemany("INSERT INTO cert_log(domain,subdomain,first_seen_utc,discovered_utc) "
                      "SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM cert_log WHERE domain=? AND subdomain=?)",
                      [(domain, name, now, now, domain, name) for name in names])
        placeholders = ",".join("?" for _ in names)
        rows = c.execute(f"SELECT subdomain, min(discovered_utc) AS discovered FROM cert_log "
                         f"WHERE domain=? AND subdomain IN ({placeholders}) GROUP BY subdomain",
                         (domain, *names)).fetchall()
    discovered = {row["subdomain"]: row["discovered"] for row in rows}
    return [{**entry, "first_discovered_by_edgescope_utc": discovered[entry["subdomain"]]} for entry in observations]

def tls_info(domain: str) -> dict:
    try:
        domain = domain_name(domain)
        ip, reason = release_proof.public_address(domain, allow_ipv6=True)
        if not ip:
            return {"has_tls": None, "status": "unknown", "note": reason}
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=12) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as ss:
                cert = ss.getpeercert()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        return {"has_tls": True, "status": "verified",
                "issuer": dict(x[0] for x in cert.get("issuer", [])).get("organizationName", ""),
                "expires_utc": expires.isoformat(), "days_remaining": days, "expiring_soon": days < 21}
    except ssl.SSLCertVerificationError:
        return {"has_tls": None, "status": "invalid", "note": "certificate_verification_failed"}
    except (OSError, ValueError, KeyError):
        return {"has_tls": None, "status": "unknown", "note": "tls_unavailable"}


def tier_limits(row):
    return TIERS[row["tier"]]

async def run_async(fn, *a):
    return await asyncio.get_event_loop().run_in_executor(None, fn, *a)

# --------------------------------------------------------------------------
@app.get("/health")
def health():
    return ok({"status": "up", "service": "EdgeScope", "version": "1.0.0"})

@app.get("/v1/certs/{domain}/subdomains")
async def certs_subdomains(request: Request, domain: str, limit: int = 100,
                            authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        domain = domain_name(domain)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    cap = min(tier_limits(row)["domains"] * 8, 30 if row["tier"] == "free" else 200)
    result = await observe_inventory(domain, summarize_inventory, record_local_discovery, _ct_observations)
    request.state.es_key = row
    return ok(limit_inventory(result, max(0, min(cap, limit))))

@app.get("/v1/certs/{domain}/new-since/{iso_ts}")
async def certs_new_since(request: Request, domain: str, iso_ts: str,
                           authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.es_key = row
    domain = domain.lower().strip()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
        raise HTTPException(400, detail={"error": "invalid_domain"})
    since = ct_timestamp(iso_ts)
    if since is None:
        raise HTTPException(400, detail={"error": "bad_timestamp", "expected": "ISO 8601"})
    result = await run_async(summarize, domain)
    observations = record_local_discovery(domain, result["subdomain_observations"])
    new_observations = []
    unknown_count = 0
    for observation in observations:
        earliest = ct_timestamp(observation["earliest_ct_entry_utc"])
        if earliest is None:
            unknown_count += 1
        elif earliest > since:
            new_observations.append(observation)
    return ok({"domain": domain, "since": iso_ts, "since_utc": since.isoformat(),
               "new_subdomains": [item["subdomain"] for item in new_observations], "count": len(new_observations),
               "new_subdomain_observations": new_observations, "evaluated_subdomains": len(observations),
               "unknown_timestamp_count": unknown_count, "truncated": result["unique_subdomains"] > len(observations),
               "timestamp_source": result["timestamp_source"],
               "note": "Compared the earliest dated CT entries in the returned crt.sh results. Undated names cannot be classified."})

@app.get("/v1/certs/{domain}/tls-posture")
async def tls_posture(request: Request, domain: str, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.es_key = row
    domain = domain.lower().strip()
    info = await run_async(tls_info, domain)
    info["weak_signal"] = info.get("days_remaining") is not None and info["days_remaining"] < 21
    return ok(info)

@app.post("/v1/watches")
async def add_watch(request: Request, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.es_key = row
    body = await request.json()
    email = (body.get("email") or "").strip().lower()
    domain = (body.get("domain") or "").strip().lower()
    if "@" not in email or not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
        raise HTTPException(400, detail={"error": "invalid", "need": "email + domain"})
    cnt = conn().execute("SELECT COUNT(*) c FROM watches WHERE email=? AND active=1",
                         (email,)).fetchone()["c"]
    if cnt >= tier_limits(row)["domains"] and row["tier"] == "free":
        raise HTTPException(402, detail={"error": "watch_quota_free",
            "message": "Free tier caps at 3 watched domains", "upgrade": "https://edge-compliance-node.org/#pricing"})
    with conn() as c:
        c.execute("INSERT INTO watches(email,domain,created_utc,active) VALUES(?,?,?,1)",
                  (email, domain, datetime.now(timezone.utc).isoformat(timespec="seconds")))
    # establish baseline immediately
    base = await run_async(summarize, domain)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for sd in base.get("subdomains", [])[:100]:
        with _LOCK, conn() as c:
            c.execute("INSERT INTO cert_log(domain,subdomain,first_seen_utc,discovered_utc) "
                      "SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM cert_log WHERE domain=? AND subdomain=?)",
                      (domain, sd, now, now, domain, sd))
    return ok({"watching": domain, "baseline_subdomains": len(base.get("subdomains", [])),
               "alerts_when": "new subdomain appears in CT log"})

@app.post("/keys/self-serve")
async def self_serve(request: Request):
    _selfserve_ip_guard(request, conn() if callable(conn) else conn)
    try: body = await request.json()
    except Exception: body = {}
    email = (body.get("email") or "").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(400, detail={"error": "invalid_email"})
    key = issue_key(tier="free", label=f"self-serve:{email}", email=email)
    record_inv(source="comp", ext=f"free:{email}", tier="free", email=email, payload={})
    return {"ok": True, "data": {"api_key": key, "tier": "free",
        "quota": TIERS["free"]["monthly_quota"], "docs": "https://edge-compliance-node.org/docs"}}

@app.post("/checkout/{tier}")
async def checkout(tier: str):
    import httpx as _hx
    amt = TIER_PRICES_EUR.get(tier)
    if not amt: raise HTTPException(404, detail={"error": "unknown_tier", "valid": list(TIER_PRICES_EUR)})
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    names = {"watchdog": "EdgeScope Watchdog", "soc": "EdgeScope SOC"}
    desc = {"watchdog": "25 watched domains, hourly CT checks, email alerts",
            "soc": "250 domains, 5-min checks, webhook alerts, DFS-grade posture reports"}
    form = {"mode": "subscription",
        "success_url": "https://edge-compliance-node.org/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://edge-compliance-node.org/#pricing",
        "client_reference_id": tier,
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(amt*100),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": names[tier],
        "line_items[0][price_data][product_data][description]": desc[tier]}
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400: raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"],
                                  "tier": tier, "price_eur": amt}}

@app.get("/pay/{tier}", include_in_schema=False)
async def pay_redirect(tier: str):
    j = await checkout(tier)
    return RedirectResponse(j["data"]["checkout_url"], status_code=303)

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(request: Request, session_id: str = ""):
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    if session_id and sk:
        import httpx as _hx
        async with _hx.AsyncClient(timeout=30) as cli:
            r = await cli.get(f"https://api.stripe.com/v1/checkout/sessions/{session_id}",
                              headers={"Authorization": f"Bearer {sk}"})
        if r.status_code == 200:
            sess = r.json()
            if sess.get("payment_status") == "paid":
                email = (sess.get("customer_details") or {}).get("email", "")
                tier = sess.get("client_reference_id", "watchdog")
                key = issue_key(tier=tier, label=f"stripe:{sess['id']}", email=email)
                record_inv(source="stripe", ext=sess["id"], tier=tier, email=email,
                           payload={**sess, "_issued_key": key})
                import html as _h
                return (f"<h2>You're in! 🛰️</h2><p>Tier: <b>{_h.escape(tier)}</b></p>"
                        f"<p>Your API key:</p><pre style='font-size:18px'>{_h.escape(key)}</pre>"
                        f"<p>Docs: <a href='/docs'>edge-compliance-node.org/docs</a></p>")
    return "<h2>Thanks!</h2><p>Key delivery in progress. Email support@edge-compliance-node.org if nothing in 10 min.</p>"

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    import hashlib, hmac as _hm
    payload = await request.body()
    sig = request.headers.get("Stripe-Signature", "")
    secret = os.environ.get("ES_STRIPE_WEBHOOK_SECRET", "")
    if secret and sig:
        parts = dict(p.split("=", 1) for p in sig.split(",") if "=" in p)
        calc = _hm.new(secret.encode(), f"{parts.get('t','')}.".encode() + payload, hashlib.sha256).hexdigest()
        if not _hm.compare_digest(calc, parts.get("v1", "")):
            return JSONResponse(status_code=400, content={"ok": False, "error": "bad_signature"})
    try: ev = json.loads(payload)
    except Exception: return JSONResponse(status_code=400, content={"ok": False, "error": "bad_json"})
    et = ev.get("type", ""); ob = (ev.get("data") or {}).get("object") or {}
    if et == "checkout.session.completed" and ob.get("payment_status") == "paid":
        ext = ob.get("id", "")
        if invoice_seen(ext): return {"ok": True, "data": {"duplicate": True}}
        email = (ob.get("customer_details") or {}).get("email", "")
        tier = ob.get("client_reference_id", "watchdog")
        key = issue_key(tier=tier, label=f"stripe:{ext}", email=email)
        record_inv(source="stripe", ext=ext, tier=tier, email=email, payload={**ob, "_issued_key": key})
        print(f"[billing] EdgeScope PAID {tier} by {email}", flush=True)
    return {"ok": True, "data": {"ignored": et}}

@app.get("/admin/stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    if creds is None or not (creds.username == ADMIN_USER and creds.password == ADMIN_PASS):
        raise HTTPException(401, detail={"error": "admin_auth_required"}, headers={"WWW-Authenticate": "Basic realm=es-admin"})
    with conn() as c:
        return ok({"watches_active": c.execute("SELECT COUNT(*) c FROM watches WHERE active=1").fetchone()["c"],
                   "domains_audited": c.execute("SELECT COUNT(*) c FROM audits").fetchone()["c"],
                   "subdomains_logged": c.execute("SELECT COUNT(*) c FROM cert_log").fetchone()["c"],
                   "paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "active_keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"]})



@app.get("/bundle", response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return (STATIC / "bundle.html").read_text()


@app.post("/checkout/bundle", include_in_schema=True)
async def checkout_bundle():
    """Bundle = all four products at discounted rate. Stripe one-session sub with line items per product."""
    import httpx as _hx
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    line_items = [
        ("MIG Professional", "500k financial data calls/mo", 7900),
        ("DropRadar Desk", "5k domain intel calls/mo", 9900),
        ("BreachWatch Shield", "2.5k exposure audit calls/mo", 7900),
        ("EdgeScope SOC", "250 domains CT radar", 9900),
    ]
    subtotal = sum(p[2] for p in line_items)  # 35600 = 356 eur
    bundle_price = 13500  # €135
    # We charge bundle_price as single line item; product_data describes bundle.
    form = {
        "mode": "subscription",
        "success_url": "https://market-insight-global.com/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://market-insight-global.com/bundle",
        "client_reference_id": "infrastructure_bundle",
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(bundle_price),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": "Open Agents Infrastructure Bundle",
        "line_items[0][price_data][product_data][description]": "MIG Pro + DropRadar Desk + BreachWatch Shield + EdgeScope SOC — all four APIs",
    }
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400:
        raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"],
                                  "bundle_price_eur": bundle_price/100,
                                  "individual_total_eur": subtotal/100,
                                  "savings_eur": (subtotal-bundle_price)/100}}

# --------------------------- landing --------------------------------------
STATIC = BASE_DIR / "static"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home():
    return HTMLResponse((STATIC / "es_home.html").read_text(), headers={"X-Content-Type-Options": "nosniff"})

@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "es_docs.html").read_text()



# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, "/home/hermes/apps/_shared")
from mcp_transport import build_mcp_router, _proxy, format_tool_path
from _shared_mirror import domain_lookalike, release_proof, serving_asset, wordpress_presence

domain_lookalike.prepare()


_MCP_PORT = 8804
_MCP_NAME, _MCP_VER, _MCP_DESC = ('edgescope-ct-radar', '1.12.0', 'Certificate Transparency inventory, TLS and release proof, WordPress presence, header monitoring, reachability, domain lookalikes, and homepage script inventory, comparison and drift replay.')

from _shared_mirror import script_compare, script_inventory

from _shared_mirror import rollout_replay

_MCP_TOOL_TABLE = [
    {"name": 'esc_subdomains', "description": 'Subdomain inventory from CT logs', "method": 'GET', "path": '/v1/certs/{domain}/subdomains',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": 'esc_tls', "description": 'Live TLS posture of a hostname', "method": 'GET', "path": '/v1/certs/{domain}/tls-posture',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": "esc_release_proof", "description": release_proof.DESCRIPTION, "method": "POST",
     "path": "/v1/releases/proof", "schema": release_proof.SCHEMA, "body": True},
    {"name": "esc_serving_asset", "description": serving_asset.DESCRIPTION, "method": "POST",
     "path": "/v1/releases/serving-asset", "schema": serving_asset.SCHEMA, "body": True},
    {"name": "esc_rollout_replay", "description": rollout_replay.DESCRIPTION, "method": "POST",
     "path": "/v1/releases/rollout-replay", "schema": rollout_replay.SCHEMA, "body": True},
    {"name": "esc_wordpress_presence", "description": wordpress_presence.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/wordpress-presence", "schema": wordpress_presence.SCHEMA, "body": True},
    {"name": "esc_header_monitor", "description": header_monitor.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/https-header-monitor", "schema": header_monitor.SCHEMA, "body": True},
    {"name": "esc_reachability", "description": reachability.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/reachability", "schema": reachability.SCHEMA, "body": True},
    {"name": "esc_domain_lookalike", "description": domain_lookalike.DESCRIPTION, "method": "POST",
     "path": "/v1/domains/lookalike", "schema": domain_lookalike.SCHEMA, "body": True},
    {"name": "esc_script_inventory", "description": script_inventory.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/script-inventory", "schema": script_inventory.SCHEMA, "body": True},
    {"name": "esc_script_inventory_compare", "description": script_compare.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/script-inventory/compare", "schema": script_compare.SCHEMA, "body": True},
    {"name": "esc_script_drift", "description": script_drift.DESCRIPTION, "method": "POST",
     "path": "/v1/sites/script-drift", "schema": script_drift.SCHEMA, "body": True},
]

def _mcp_handler(tool, args, caller_key):
    props = (tool.get("schema") or {}).get("properties", {})
    filled = {k: v for k, v in args.items()}
    for k, spec_ in props.items():
        if k not in filled and isinstance(spec_, dict) and "default" in spec_:
            filled[k] = spec_["default"]
    path = format_tool_path(tool["path"], filled)
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key,
                 payload=filled if tool["body"] else None)
    return out.get("data", out) if isinstance(out, dict) else out

_build_tools = [{"name": t["name"], "description": t["description"], "inputSchema": t["schema"],
                 "caller_bound": True, "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key))} for t in _MCP_TOOL_TABLE]
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text()),
))


# ---- ownership proof files (Grok/Glama, static per Atlas) ----
_GLAMA_JSON = '{"$schema":"https://glama.ai/mcp/schemas/connector.json","claim":"glama_claim_Q6AAcY25nPulVnvCOiu3KagUTXl2RU4E"}'
_REGISTRY_AUTH = 'v=MCPv1; k=ed25519; p=MCIRz/Mq12eYjgIkTOG+fjgp+5hYMtV++Ari9ChTRPw='

@app.get("/.well-known/glama.json", include_in_schema=False)
def _glama_json():
    return Response(content=_GLAMA_JSON, media_type="application/json")

@app.get("/.well-known/mcp-registry-auth", include_in_schema=False)
def _registry_auth():
    return Response(content=_REGISTRY_AUTH + "\n", media_type="text/plain")
# ---- SEO: sitemap.xml + robots.txt (shared module) ----
import sys as _sse
_sse.path.insert(0, "/home/hermes/apps/_shared")
from _shared_mirror.ct_spotter import CertSpotterSource, read_key
from _shared_mirror.edge_tools import CTProviderError, EDGE_PAGE, fetch_crt_live, fetch_crt_sh, limit_inventory, observe_inventory
from _shared_mirror.public_utility import Observations, PublicBudget, domain_name, json_object, mount_public_utilities

_certspotter = CertSpotterSource(read_key())
_ct_observations = Observations(capacity=64, parallel=3)
_public_ct_observations = Observations(capacity=64, parallel=2)

_site_observations = Observations(parallel=3)
_site_budget = PublicBudget()
_asset_pilot = BASE_DIR / "deploy" / "oaf01"


@app.get(serving_asset.ASSET_PATH, include_in_schema=False)
def oaf01_demo_asset():
    try:
        with (_asset_pilot / "served.js").open("rb") as source:
            asset = source.read(serving_asset.MAX_ASSET_BYTES + 1)
    except FileNotFoundError:
        raise HTTPException(404, detail="No pilot asset is deployed.") from None
    if not 1 <= len(asset) <= serving_asset.MAX_ASSET_BYTES:
        raise HTTPException(503, detail="The pilot asset is unavailable.")
    return Response(asset, media_type="application/javascript",
                    headers={"Cache-Control": "public, max-age=45, no-transform",
                             "X-Content-Type-Options": "nosniff"})


async def _observe_site(domain, key_hash, observer):
    _site_budget.spend(key_hash)
    return await _site_observations.get(
        (observer, key_hash, domain), lambda: asyncio.to_thread(observer, domain, key_hash),
        cache_if=lambda _: False,
    )


@app.post("/v1/releases/proof", description=release_proof.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": release_proof.SCHEMA}}}})
async def release_proof_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=8192)
    try:
        domain, ref, status, days, headers = release_proof.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    snapshot = await _observe_site(domain, row["key_hash"], release_proof.observe)
    request.state.es_key = row
    return ok(release_proof.receipt(domain, ref, status, days, headers, snapshot))


@app.post("/v1/releases/serving-asset", description=serving_asset.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": serving_asset.SCHEMA}}}})
async def serving_asset_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        artifact, bundle = serving_asset.request_values(
            await json_object(request, max_bytes=serving_asset.MAX_BODY_BYTES),
        )
    except RecursionError:
        raise HTTPException(400, detail="Invalid provenance request.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    key_hash = row["key_hash"]
    _site_budget.spend(key_hash)
    claim = (hashlib.sha256(artifact).digest(), hashlib.sha256(bundle.encode("utf-8")).digest())
    result = await _site_observations.get(
        (serving_asset.observe, key_hash, claim),
        lambda: asyncio.to_thread(serving_asset.observe, _asset_pilot, key_hash, artifact, bundle),
        cache_if=lambda _: False,
    )
    request.state.es_key = row
    return ok(result)


@app.post("/v1/releases/rollout-replay", description=rollout_replay.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": rollout_replay.SCHEMA}}}})
async def supplied_rollout_replay(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        raw = await json_object(request, max_bytes=rollout_replay.MAX_BODY_BYTES)
        result = rollout_replay.replay(rollout_replay.Request.model_validate(raw))
    except (ValueError, RecursionError):
        raise HTTPException(400, detail="Invalid rollout observations. Check phases, timestamps, digests and pilot scope.") from None
    request.state.es_key = row
    return ok(result)


@app.post("/v1/sites/wordpress-presence", description=wordpress_presence.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": wordpress_presence.SCHEMA}}}})
async def wordpress_presence_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request)
    try:
        if set(body) != {"domain"}:
            raise ValueError("Send one domain.")
        domain = release_proof.owner_hostname(body["domain"])
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    result = await _observe_site(domain, row["key_hash"], wordpress_presence.observe)
    request.state.es_key = row
    return ok(result)


@app.post("/v1/sites/https-header-monitor", description=header_monitor.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": header_monitor.SCHEMA}}}})
async def https_header_monitor(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=4096)
    try:
        domain, header, expected = header_monitor.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    key_hash = row["key_hash"]
    snapshot = await _observe_site(domain, key_hash, header_monitor.observe)
    try:
        result = await asyncio.to_thread(
            header_monitor.record, conn, key_hash, TIERS[row["tier"]]["domains"],
            domain, header, expected, snapshot,
        )
    except header_monitor.InactiveKey:
        raise HTTPException(403, detail={"error": "key_disabled"}) from None
    request.state.es_key = row
    return ok(result)


@app.post("/v1/sites/reachability", description=reachability.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": reachability.SCHEMA}}}})
async def site_reachability(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=8192)
    domain_value = body.get("domain")
    forget = body.get("forget", False)
    try:
        if set(body) - {"domain", "forget", "previous_network"} or type(forget) is not bool:
            raise ValueError("Send one domain and optionally a previous network receipt or forget.")
        if forget and "previous_network" in body:
            raise ValueError("Send forget separately from a network receipt.")
        if isinstance(domain_value, str) and len(domain_value) > reachability.SCHEMA["properties"]["domain"]["maxLength"]:
            raise ValueError("The domain name is too long for the DNS ownership record.")
        domain = release_proof.owner_hostname(domain_value)
        prior_network = network_context.previous(domain, body["previous_network"]) if "previous_network" in body else None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    key_hash = row["key_hash"]
    try:
        if forget:
            result = await asyncio.to_thread(reachability.forget, conn, key_hash, domain)
        else:
            sample = await _observe_site(domain, key_hash, reachability.observe)
            result = await asyncio.to_thread(
                reachability.record, conn, key_hash, TIERS[row["tier"]]["domains"], domain, sample,
            )
            result["network_change"] = network_context.change(prior_network, sample["network"])
    except reachability.InactiveKey:
        raise HTTPException(403, detail={"error": "key_disabled"}) from None
    request.state.es_key = row
    return ok(result)


@app.post("/v1/domains/lookalike", description=domain_lookalike.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": domain_lookalike.SCHEMA}}}})
async def domain_lookalike_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=4096)
    try:
        reference, candidate, candidate_domain = await asyncio.to_thread(domain_lookalike.request_values, body)
        authorization = await _observe_site(reference, row["key_hash"], domain_lookalike.authorize)
        result = await asyncio.to_thread(domain_lookalike.compare, reference, candidate, candidate_domain, authorization)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    except domain_lookalike.ComparisonUnavailable as error:
        raise HTTPException(503, detail=str(error)) from None
    request.state.es_key = row
    return ok(result)


async def _public_subdomains(domain, body):
    result = await observe_inventory(domain, summarize_public_inventory, record_local_discovery, _public_ct_observations)
    return limit_inventory(result, 30)


_public_paths = mount_public_utilities(
    app, origin="https://edge-compliance-node.org", brand="EdgeScope",
    contact="support@edge-compliance-node.org", static=STATIC,
    pages={"/subdomain-finder": {**EDGE_PAGE, "read": _public_subdomains}},
)

from _shared_mirror.seo import mount_seo_routes as _msr, audit_pages as _audp
_SEO_INFO = _msr(app, 'edgescope', extra_paths=_public_paths)



@app.post("/v1/sites/script-inventory", description=script_inventory.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": script_inventory.SCHEMA}}}})
async def supplied_script_inventory(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=script_inventory.MAX_BODY_BYTES)
    try:
        result = await asyncio.to_thread(script_inventory.receipt, body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.es_key = row
    return ok(result)


_script_compare_budget = PublicBudget()


@app.post("/v1/sites/script-inventory/compare", description=script_compare.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": script_compare.SCHEMA}}}})
async def supplied_script_inventory_compare(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    _script_compare_budget.spend(row["key_hash"])
    try:
        body = await json_object(request, max_bytes=script_compare.MAX_BODY_BYTES)
        result = await asyncio.to_thread(script_compare.compare, body)
    except RecursionError:
        raise HTTPException(400, detail="Send two script inventory receipt objects.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.es_key = row
    return ok(result)


@app.post("/v1/sites/script-drift", description=script_drift.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": script_drift.SCHEMA}}}})
async def supplied_script_drift(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        body = await json_object(request, max_bytes=script_inventory.MAX_BODY_BYTES)
        domain, action, captured = script_drift.request_values(body)
    except (ValueError, RecursionError) as error:
        raise HTTPException(400, detail=str(error)) from None
    owner = row["key_hash"]
    authorization = await _observe_site(domain, owner, script_drift.authorize)
    prefix = {"domain": domain, "authorization": authorization, "evidence": "supplied_static_html"}
    if authorization["status"] != "verified" or action == "authorize":
        state = "authorized" if authorization["status"] == "verified" else (
            "authorization_required" if authorization["status"] == "required" else "unknown")
        result = {"status": state}
    else:
        try:
            now = int(time.time())
            if action == "replay":
                result = await asyncio.to_thread(script_drift.replay, conn, owner, domain,
                                                 body.get("cursor"), body.get("limit", 25), now)
            else:
                refs, reasons = await asyncio.to_thread(script_drift.capture, domain, body["html"])
                result = ({"status": "inconclusive", "reasons": reasons, "event": None} if reasons else
                          await asyncio.to_thread(script_drift.record, conn, owner, domain, action,
                                                  body["baseline_version"], captured, refs, TIERS[row["tier"]]["domains"], now))
        except header_monitor.InactiveKey:
            raise HTTPException(403, detail={"error": "key_disabled"}) from None
        except ValueError as error:
            raise HTTPException(400, detail=str(error)) from None
    request.state.es_key = row
    return ok({**prefix, **result})
