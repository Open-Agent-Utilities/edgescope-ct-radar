"""WordPress presence from a single authorized HTTPS homepage."""
from __future__ import annotations

from html.parser import HTMLParser
from http.client import IncompleteRead
import re
from urllib.parse import urljoin, urlsplit

from . import reachability, release_proof
from .public_utility import domain_name


LIMIT = 128 * 1024
WP_REL = "https://api.w.org/"
WP_GENERATOR = re.compile(r"WordPress(?:\.com|\s+[0-9][a-z0-9.+-]*)?", re.I)
OTHER_GENERATORS = re.compile(r"(Drupal|Ghost|Hugo|Joomla!?|Shopify|Squarespace|Webflow|Wix)(?:\.com)?(?:$|[ /;])", re.I)
ASSET_PATH = re.compile(r"/wp-(content|includes)/")
LINK_SEPARATORS = re.compile(r'<[^<>]*>|"(?:\\.|[^"\\])*"|[,;]')
INERT = {"iframe", "noscript", "plaintext", "script", "style", "template", "textarea", "title", "xmp"}
HEAD = INERT | {"base", "head", "html", "link", "meta"}

DESCRIPTION = "Check an authorized HTTPS homepage for WordPress and return the public signals behind the result."
SCHEMA = {
    "type": "object", "required": ["domain"], "additionalProperties": False,
    "properties": {"domain": {"type": "string", "maxLength": 253 - len(release_proof.PROOF_PREFIX)}},
}


def _reference(value, base):
    if not value or len(value) > 2048:
        return None
    try:
        url = urlsplit(urljoin(base, value))
        if url.scheme not in {"https", "http"} or not url.hostname or url.username is not None:
            return None
        return url
    except ValueError:
        return None


def _same_origin(url, domain):
    try:
        name = domain_name(url.hostname)
        return url.scheme == "https" and name == domain and url.port in (None, 443)
    except ValueError:
        return False


def _split_link(value, delimiter):
    start = 0
    for part in LINK_SEPARATORS.finditer(value):
        if part[0] == delimiter:
            yield value[start:part.start()].strip()
            start = part.end()
    yield value[start:].strip()


def _header_links(values):
    for line in values:
        for value in _split_link(line, ","):
            target, *parameters = _split_link(value, ";")
            if not (target.startswith("<") and target.endswith(">")):
                continue
            params = [tuple(part.strip() for part in parameter.split("=", 1))
                      for parameter in parameters if "=" in parameter]
            if any(name.lower() == "anchor" for name, _ in params):
                continue
            relations = [item.strip('"').lower() for name, item in params if name.lower() == "rel"]
            if len(relations) == 1 and WP_REL in relations[0].split():
                yield target[1:-1]


class Homepage(HTMLParser):
    def __init__(self, *, html_mode):
        super().__init__(convert_charrefs=True)
        self.html_mode = html_mode
        self.in_head = True
        self.inert = []
        self.base = None
        self.generators = set()
        self.discovery = []
        self.assets = []

    def handle_starttag(self, tag, attrs):
        if self.inert:
            if self.inert[-1] == "template" and tag in INERT:
                self.inert.append(tag)
            return
        if tag not in HEAD:
            self.in_head = False
        # The first attribute of each name is the one the browser uses.
        fields = {}
        for name, value in attrs:
            fields.setdefault(name, value or "")
        if tag == "base" and self.base is None and "href" in fields:
            self.base = fields["href"]
        if self.in_head:
            if tag == "meta" and fields.get("name", "").lower() == "generator":
                generator = fields.get("content", "").strip()
                if WP_GENERATOR.fullmatch(generator):
                    self.generators.add("WordPress")
                elif match := OTHER_GENERATORS.match(generator):
                    self.generators.add(match[1].lower().rstrip("!"))
            elif tag == "link" and WP_REL in fields.get("rel", "").lower().split():
                self.discovery.append(fields.get("href"))
        if tag in {"img", "script"} and "src" in fields:
            self.assets.append(fields["src"])
        elif tag == "link" and {"stylesheet", "preload", "modulepreload"} & set(fields.get("rel", "").lower().split()):
            self.assets.append(fields.get("href"))
        if tag in INERT:
            self.inert.append(tag)

    def handle_startendtag(self, tag, attrs):
        if self.html_mode and tag in INERT:
            self.handle_starttag(tag, attrs)
        else:
            super().handle_startendtag(tag, attrs)

    def handle_endtag(self, tag):
        if self.inert:
            if self.inert[-1] == tag and tag != "plaintext":
                self.inert.pop()
        elif tag == "head":
            self.in_head = False


def _signals(domain, html, headers, *, html_mode):
    parser = Homepage(html_mode=html_mode)
    # The markers are ASCII. Also recognize BOM-marked UTF-16 HTML.
    encoding = "utf-16" if html.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    parser.feed(html.decode(encoding, errors="replace"))
    parser.close()
    origin = f"https://{domain}/"
    base = _reference(parser.base, origin)
    base_url = base.geturl() if base else origin
    evidence = []
    families = set()
    if "WordPress" in parser.generators:
        evidence.append({"signal": "wordpress_generator", "source": "html_meta_generator"})
        families.add("generator")
    for name in sorted(parser.generators - {"WordPress"}):
        evidence.append({"signal": "other_generator", "source": "html_meta_generator", "platform": name})

    external_discovery = False
    for source, links, location in (
        ("http_link_header", _header_links(headers), origin),
        ("html_link", parser.discovery, base_url),
    ):
        targets = [url for href in links if (url := _reference(href, location))]
        if any(_same_origin(url, domain) for url in targets):
            evidence.append({"signal": "wordpress_rest_discovery", "source": source})
            families.add("discovery")
        if any(not _same_origin(url, domain) for url in targets):
            evidence.append({"signal": "wordpress_discovery_other_origin", "source": source})
            external_discovery = True

    asset_types = set()
    for href in parser.assets:
        url = _reference(href, base_url)
        if url and _same_origin(url, domain):
            asset_types.update(ASSET_PATH.findall(url.path))
    for directory in sorted(asset_types):
        evidence.append({"signal": "wordpress_asset_directory", "source": "html_asset_reference", "directory": "wp-" + directory})
        families.add("assets")
    return evidence, families, external_discovery


def read_homepage(response, domain):
    result = {"status": response.status, "evidence": [], "sample": None, "verdict": "inconclusive"}
    if reachability.is_http_challenge(response):
        return {**result, "reason": "http_challenge"}
    if response.status != 200:
        return {**result, "reason": "redirected" if 300 <= response.status < 400 else "unexpected_http_status"}
    media_type = response.headers.get_content_type()
    if len(response.headers.get_all("Content-Type", [])) != 1 or media_type not in {"text/html", "application/xhtml+xml"}:
        return {**result, "reason": "non_html_response"}
    if any(value.strip().lower() not in ("", "identity") for value in response.headers.get_all("Content-Encoding", [])):
        return {**result, "reason": "unsupported_content_encoding"}

    try:
        html = response.read(LIMIT + 1)
    except IncompleteRead:
        return {**result, "reason": "incomplete_html"}
    truncated = len(html) > LIMIT
    transfer = response.headers.get_all("Transfer-Encoding", [])
    chunked = response.chunked and len(transfer) == 1
    content_length = not transfer and response.length == 0 and len(response.headers.get_all("Content-Length", [])) == 1
    complete = not truncated and (chunked or content_length)
    sample = {"bytes": min(len(html), LIMIT), "limit_bytes": LIMIT, "complete": complete}
    if not html.strip():
        return {**result, "sample": sample, "reason": "empty_html"}
    evidence, families, external = _signals(
        domain, html[:LIMIT], response.headers.get_all("Link", []), html_mode=media_type == "text/html",
    )
    result.update(evidence=evidence, sample=sample)
    if families and (external or any(item["signal"] == "other_generator" for item in evidence)):
        return {**result, "reason": "conflicting_signals"}
    if not complete:
        return {**result, "reason": "sample_limit" if truncated else "incomplete_html"}
    if external:
        return {**result, "reason": "discovery_other_origin"}
    if len(families) >= 2:
        return {**result, "verdict": "detected", "reason": "corroborating_signals"}
    if families:
        return {**result, "reason": "single_signal_type"}
    return {**result, "verdict": "not_detected", "reason": "no_wordpress_signals"}


def observe(domain, key_hash):
    snapshot = release_proof.observe(domain, key_hash, read_response=read_homepage)
    authorization = snapshot["authorization"]
    http = snapshot["http"]
    status = "authorization_required" if authorization["status"] == "required" else "inconclusive"
    return {
        "domain": domain, "url": f"https://{domain}/", "observed_utc": snapshot["observed_utc"],
        "authorization": authorization, "http_status": http["status"] if http else None,
        "status": http["verdict"] if http else status,
        "reason": http["reason"] if http else (snapshot.get("reason") or authorization.get("reason")),
        "html_sample": http["sample"] if http else None,
        "evidence": http["evidence"] if http else [],
    }
