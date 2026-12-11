"""Inventory static script references in caller-supplied HTML."""
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

from .public_utility import domain_name, utc_now


MAX_HTML_BYTES = 256 * 1024
MAX_BODY_BYTES = 6 * MAX_HTML_BYTES + 16 * 1024
MAX_REFERENCES = 100
MAX_INPUT_URL_LENGTH = 2048
MAX_RECEIPT_URL_LENGTH = MAX_INPUT_URL_LENGTH + 254
VERSION = 1
EVIDENCE = "supplied_static_html"
DESCRIPTION = "Inventory cross-origin script references from one supplied homepage HTML capture. No network requests."
SCHEMA = {
    "type": "object", "required": ["page_url", "html"], "additionalProperties": False,
    "properties": {
        "page_url": {"type": "string", "maxLength": MAX_INPUT_URL_LENGTH},
        "html": {"type": "string", "minLength": 1,
                 "description": f"Complete HTML capture, up to {MAX_HTML_BYTES} UTF-8 bytes."},
    },
}
AMBIGUOUS_URL = re.compile(r"[\\\x00-\x20\x7f]")


def _url(value, *, max_length=MAX_INPUT_URL_LENGTH):
    if not value or len(value) > max_length or AMBIGUOUS_URL.search(value):
        raise ValueError
    parsed = urlsplit(value)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username is not None:
        raise ValueError
    host = domain_name(parsed.hostname)
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    if port == 0:
        raise ValueError
    authority = host if port == default_port else f"{host}:{port}"
    return (parsed.scheme, host, port), urlunsplit((parsed.scheme, authority, parsed.path or "/", "", ""))


class _Inventory(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sources = []
        self.base = None
        self.inert = []
        self.inline = 0
        self.non_executable = 0
        self.inert_malformed = False

    def handle_starttag(self, tag, attributes):
        if tag in {"template", "noscript"}:
            self.inert.append(tag)
        if self.inert:
            return
        attrs = {}
        for name, value in attributes:
            attrs.setdefault(name, value or "")
        if tag == "base" and self.base is None and "href" in attrs:
            self.base = attrs["href"]
        if tag == "script":
            kind = attrs.get("type", "").strip().lower()
            if kind not in {"", "module", "text/javascript", "application/javascript",
                            "text/ecmascript", "application/ecmascript", "application/x-javascript",
                            "text/jscript", "text/livescript", "text/x-javascript", "text/x-ecmascript"}:
                self.non_executable += 1
            elif "src" in attrs:
                self.sources.append((attrs["src"], self.base))
            else:
                self.inline += 1

    def handle_endtag(self, tag):
        if tag in self.inert:
            match = len(self.inert) - 1 - self.inert[::-1].index(tag)
            self.inert_malformed |= match != len(self.inert) - 1
            del self.inert[match:]


class _DocumentInventory(_Inventory):
    CDATA_CONTENT_ELEMENTS = _Inventory.CDATA_CONTENT_ELEMENTS + (
        "textarea", "title", "xmp", "iframe", "noembed", "noframes", "plaintext",
    )

    def __init__(self):
        super().__init__()
        self.root_open = False
        self.root_close = None
        self.ambiguous_markup = False

    def handle_starttag(self, tag, attributes):
        if tag == "html" and not self.inert:
            self.root_open = True
            self.root_close = None
        if tag == "plaintext" and not self.inert:
            self.ambiguous_markup = True
        super().handle_starttag(tag, attributes)

    def handle_startendtag(self, tag, attributes):
        if not self.inert and (tag == "html" or tag in self.CDATA_CONTENT_ELEMENTS):
            self.ambiguous_markup = True
        super().handle_startendtag(tag, attributes)

    def handle_endtag(self, tag):
        if tag == "html" and self.root_open and not self.inert:
            self.root_open = False
            self.root_close = self.getpos()
        super().handle_endtag(tag)

    def has_document_end(self, html):
        terminal = re.search(r"</html\s*>\s*\Z", html, re.IGNORECASE)
        if self.ambiguous_markup or not terminal:
            return False
        start = terminal.start()
        location = (html.count("\n", 0, start) + 1, start - html.rfind("\n", 0, start) - 1)
        return self.root_close == location


class CaptureTooLarge(ValueError):
    def __init__(self, size):
        self.detail = {"error": "capture_too_large", "received_bytes": size, "limit_bytes": MAX_HTML_BYTES,
                       "retry": "Retry with a complete HTML capture within the byte limit."}
        super().__init__("The HTML capture exceeds the byte limit.")


def capture_size(html):
    try:
        size = len(html.encode("utf-8"))
    except UnicodeError:
        raise ValueError("Send valid UTF-8 HTML.") from None
    if size > MAX_HTML_BYTES:
        raise CaptureTooLarge(size)
    if not size:
        raise ValueError("Send a nonempty HTML capture.")
    return size


def receipt(body, *, require_document_end=False):
    if set(body) != {"page_url", "html"} or not all(isinstance(value, str) for value in body.values()):
        raise ValueError("Send one page_url and one HTML capture as text.")
    try:
        origin, page = _url(body["page_url"])
    except (ValueError, UnicodeError):
        raise ValueError("Send a public HTTP(S) page URL.") from None
    size = capture_size(body["html"])

    parser = _DocumentInventory() if require_document_end else _Inventory()
    try:
        parser.feed(body["html"])
        parser.close()
    except (ValueError, AssertionError):
        raise ValueError("The supplied HTML could not be parsed.") from None
    document_base = page
    if parser.base:
        try:
            if AMBIGUOUS_URL.search(parser.base):
                raise ValueError
            _, document_base = _url(urljoin(page, parser.base))
        except (ValueError, UnicodeError):
            document_base = None

    references = {}
    unresolved = 0
    same_origin = 0
    truncated = False
    for value, base_at_tag in parser.sources:
        base = page if base_at_tag is None else document_base
        try:
            value = value.strip(" \t\r\n\f")
            if not value or AMBIGUOUS_URL.search(value):
                raise ValueError
            source_origin, source = _url(urljoin(base, value) if base else value)
        except (ValueError, UnicodeError):
            unresolved += 1
            continue
        if source_origin == origin:
            same_origin += 1
            continue
        if source not in references and len(references) == MAX_REFERENCES:
            truncated = True
            continue
        references[source] = references.get(source, 0) + 1
    result = {
        "page_url": page, "observed_utc": utc_now(), "evidence": EVIDENCE,
        "inventory_version": VERSION,
        "references": [{"url": url, "occurrences": count} for url, count in sorted(references.items())],
        "coverage": {"truncated": truncated, "unresolved": unresolved, "inline_scripts": parser.inline,
                     "non_script_types": parser.non_executable, "same_origin_scripts": same_origin,
                     "base_unresolvable": document_base is None,
                     "inert_markup_incomplete": bool(parser.inert) or parser.inert_malformed,
                     "reference_limit": MAX_REFERENCES, "capture_bytes": size,
                     "limits": ["static_script_src_only", "cross_origin_is_origin_based",
                                "query_and_fragment_omitted", "network_and_execution_unobserved"]},
    }
    if require_document_end:
        result["coverage"]["incomplete_document"] = not parser.has_document_end(body["html"])
    return result
