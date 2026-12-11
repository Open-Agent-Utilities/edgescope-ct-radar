"""EdgeScope's read-only verification of the current paid subscription period."""

from collections import OrderedDict
from contextlib import closing
import json
from threading import BoundedSemaphore, Lock
import re
import time

import httpx

from stripe_checkout import SESSION_ID, paid_session, subscription_matches


STRIPE_VERSION = "2025-03-31.basil"
CACHE_SECONDS = 30
MAX_CACHE_ENTRIES = 256
MAX_REPLY_BYTES = 512 * 1024


class InactiveSubscription(Exception):
    """Stripe could not establish a current paid period for the bound key."""


class BillingUnavailable(Exception):
    """The provider was unavailable or returned an unreadable response."""


def _object(value):
    return value if isinstance(value, dict) else {}


def _entries(value):
    value = _object(value)
    rows = value.get("data")
    return rows if value.get("has_more") is False and isinstance(rows, list) else []


def paid_period(session, session_id, prices, live, now):
    if not isinstance(session, dict) or session.get("id") != session_id or session.get("livemode") is not live:
        return None
    payment = paid_session(session, "edgescope", prices, allow_inline=True)
    if payment is None or session.get("status") != "complete":
        return None

    subscription = _object(session.get("subscription"))
    items = _entries(subscription.get("items"))
    if (subscription.get("livemode") is not live or subscription.get("pause_collection") is not None
            or not isinstance(subscription.get("id"), str) or not re.fullmatch(r"sub_[A-Za-z0-9_]+", subscription["id"])
            or len(items) != 1 or not isinstance(items[0], dict)
            or not subscription_matches(session, session["amount_total"], product="edgescope")):
        return None
    item = items[0]
    price_id = item["price"].get("id")
    checkout_items = _entries(session.get("line_items"))
    if (not isinstance(price_id, str) or not price_id.startswith("price_") or len(checkout_items) != 1
            or _object(_object(checkout_items[0]).get("price")).get("id") != price_id
            or _object(checkout_items[0]).get("quantity") != 1):
        return None

    start, end = item.get("current_period_start"), item.get("current_period_end")
    if type(start) is not int or type(end) is not int or not start <= now < end:
        return None
    cancel_at = subscription.get("cancel_at")
    if cancel_at is not None:
        if type(cancel_at) is not int or cancel_at <= now:
            return None
        end = min(end, cancel_at)

    invoice = _object(subscription.get("latest_invoice"))
    parent = _object(invoice.get("parent"))
    if (invoice.get("status") != "paid" or invoice.get("customer") != subscription.get("customer")
            or invoice.get("livemode") is not live or parent.get("type") != "subscription_details"
            or _object(parent.get("subscription_details")).get("subscription") != subscription["id"]):
        return None
    for value in _entries(invoice.get("lines")):
        line = _object(value)
        line_parent = _object(line.get("parent"))
        details = _object(line_parent.get("subscription_item_details"))
        period = _object(line.get("period"))
        line_start, line_end = period.get("start"), period.get("end")
        invoiced_price = _object(_object(line.get("pricing")).get("price_details")).get("price")
        if (line_parent.get("type") == "subscription_item_details" and details.get("proration") is False
                and details.get("subscription_item") == item.get("id") and isinstance(item.get("id"), str)
                and invoiced_price == price_id and line.get("quantity") == 1
                and type(line_start) is int and type(line_end) is int and line_start == start and now < line_end):
            return payment, min(end, line_end)
    return None


def stripe_session(session_id, secret):
    try:
        with httpx.Client(timeout=5, trust_env=False) as client, client.stream(
            "GET", "https://api.stripe.com/v1/checkout/sessions/" + session_id,
            params=[("expand[]", "line_items"), ("expand[]", "subscription.latest_invoice")],
            headers={"Authorization": "Bearer " + secret, "Stripe-Version": STRIPE_VERSION},
        ) as response:
            if response.status_code == 404:
                return None
            response.raise_for_status()
            raw = bytearray()
            for chunk in response.iter_bytes(chunk_size=8192):
                raw.extend(chunk)
                if len(raw) > MAX_REPLY_BYTES:
                    raise BillingUnavailable
            session = json.loads(raw)
    except (httpx.HTTPError, ValueError, RecursionError):
        raise BillingUnavailable from None
    if not isinstance(session, dict):
        raise BillingUnavailable
    return session


class PaidAccess:
    def __init__(self, secret, prices, *, clock=time.time, elapsed=time.monotonic):
        self.secret = secret
        self.prices = prices
        self.clock = clock
        self.elapsed = elapsed
        self.cache = OrderedDict()
        self.cache_lock = Lock()
        self.locks = [Lock() for _ in range(16)]
        self.paid_slots = BoundedSemaphore(8)
        self.checkout_slots = BoundedSemaphore(2)

    def _read(self, session_id, slots):
        if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
            raise InactiveSubscription
        mode = re.fullmatch(r"(?:sk|rk)_(live|test)_[A-Za-z0-9_]+", self.secret)
        if mode is None:
            raise BillingUnavailable
        live = mode[1] == "live"
        if session_id.split("_", 2)[1] != mode[1]:
            raise InactiveSubscription
        if not slots.acquire(blocking=False):
            raise BillingUnavailable
        try:
            session = stripe_session(session_id, self.secret)
        finally:
            slots.release()
        if session and session.get("status") == "complete" and session.get("payment_status") == "paid":
            subscription = session.get("subscription")
            if not isinstance(subscription, dict):
                raise BillingUnavailable
            if subscription.get("status") == "active":
                invoice = subscription.get("latest_invoice")
                if not isinstance(invoice, dict) or not isinstance(invoice.get("lines"), dict):
                    raise BillingUnavailable
        result = paid_period(session, session_id, self.prices, live, self.clock())
        if result is None:
            raise InactiveSubscription
        return result

    def checkout_payment(self, session_id):
        return self._read(session_id, self.checkout_slots)

    def _cached(self, session_id):
        with self.cache_lock:
            saved = self.cache.pop(session_id, None)
            if saved and self.elapsed() < saved[0] and self.clock() < saved[1]:
                self.cache[session_id] = saved
                return saved[2], saved[1]
        return None

    def _confirmed(self, session_id):
        cached = self._cached(session_id)
        if cached:
            return cached
        lock = self.locks[hash(session_id) % len(self.locks)]
        if not lock.acquire(blocking=False):
            raise BillingUnavailable
        try:
            cached = self._cached(session_id)
            if cached:
                return cached
            checked = self.elapsed()
            payment, until = self._read(session_id, self.paid_slots)
            with self.cache_lock:
                self.cache[session_id] = checked + CACHE_SECONDS, until, payment
                if len(self.cache) > MAX_CACHE_ENTRIES:
                    self.cache.popitem(last=False)
            return payment, until
        finally:
            lock.release()

    def require(self, connect, key):
        if key["tier"] == "free":
            return None
        with closing(connect()) as db, db:
            db.execute("BEGIN")
            row = db.execute(
                """SELECT k.label,c.session_id FROM api_keys k
                   LEFT JOIN oa_paid_claims c ON c.principal_hash=k.key_hash
                   WHERE k.key_hash=? AND k.active=1 AND k.tier=?""",
                (key["key_hash"], key["tier"]),
            ).fetchone()
            if row is None:
                raise InactiveSubscription
            label, claimed = row
            tagged = label[7:] if label and label.startswith("stripe:") else None
            if tagged is None and claimed is None:
                return None
            if tagged is not None and claimed is not None and tagged != claimed:
                raise InactiveSubscription
            session_id = claimed if claimed is not None else tagged
            binding = db.execute("SELECT principal_hash FROM oa_paid_claims WHERE session_id=?",
                                 (session_id,)).fetchone()
            if binding is not None:
                if binding[0] != key["key_hash"]:
                    raise InactiveSubscription
            elif db.execute(
                """SELECT 1 FROM api_keys WHERE label=? AND key_hash<>? AND active=1
                   AND tier IN ('watchdog','soc') LIMIT 1""", ("stripe:" + session_id, key["key_hash"]),
            ).fetchone():
                raise InactiveSubscription
        payment, until = self._confirmed(session_id)
        if payment[1] != key["tier"] or self.clock() >= until:
            raise InactiveSubscription
        return until
