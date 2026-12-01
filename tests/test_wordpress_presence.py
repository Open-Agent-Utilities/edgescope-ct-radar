"""Regression cases for evidence attribution and partial HTTPS responses."""
from http.client import HTTPResponse
from io import BytesIO
from unittest import TestCase

from _shared_mirror.wordpress_presence import LIMIT, read_homepage


DOMAIN = "site.example.org"
GENERATOR = b'<meta name="generator" content="WordPress 6.9.4">'
REST_HTML = b'<link rel="https://api.w.org/" href="/wp-json/">'
ASSET = b'<script src="/blog/wp-includes/js/site.js"></script>'
REST_HEADER = "Link: </?rest_route=/>; rel=\"https://api.w.org/\"\r\n"


class SocketFixture:
    def __init__(self, value):
        self.value = value

    def makefile(self, _mode):
        return BytesIO(self.value)


def read(body, *, headers="", status=200, declared=None, domain=DOMAIN):
    if declared is None:
        declared = len(body)
    wire = (f"HTTP/1.1 {status} Fixture\r\nContent-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {declared}\r\n{headers}\r\n").encode() + body
    return read_wire(wire, domain)


def read_wire(wire, domain=DOMAIN):
    with HTTPResponse(SocketFixture(wire)) as response:
        response.begin()
        return read_homepage(response, domain)


class WordpressPresenceTests(TestCase):
    def test_corroborating_generator_and_discovery(self):
        value = read(b"<html><head>" + GENERATOR + b"</head></html>", headers=REST_HEADER)
        self.assertEqual(value["verdict"], "detected")
        self.assertEqual({row["source"] for row in value["evidence"]}, {"http_link_header", "html_meta_generator"})
        self.assertNotIn("6.9.4", str(value))

    def test_discovery_copies_are_one_family(self):
        value = read(REST_HTML, headers=REST_HEADER)
        self.assertEqual(value["verdict"], "inconclusive")
        self.assertEqual(value["reason"], "single_signal_type")
        self.assertEqual(len(value["evidence"]), 2)

    def test_declared_generator_conflicts_with_wordpress(self):
        value = read(b'<meta name=generator content="Wix.com Website Builder">' + GENERATOR + ASSET)
        self.assertEqual(value["reason"], "conflicting_signals")
        self.assertEqual(value["verdict"], "inconclusive")
        self.assertIn({"signal":"other_generator","source":"html_meta_generator","platform":"wix"}, value["evidence"])

    def test_other_origin_is_cited_but_not_followed(self):
        value = read(b'<base href="https://other.example.org/">' + REST_HTML + ASSET)
        self.assertEqual(value["reason"], "discovery_other_origin")
        self.assertEqual(value["evidence"], [{"signal":"wordpress_discovery_other_origin","source":"html_link"}])
        self.assertNotIn("other.example.org", str(value))

    def test_quoted_header_metadata_is_not_a_discovery_link(self):
        decoy = 'Link: </docs>; rel="help"; title="Look here, </wp-json>; rel=api.w.org"\r\n'
        scoped = 'Link: </wp-json>; rel="https://api.w.org/"; anchor="https://other.example.org/"\r\n'
        value = read(b"<head><title>Example</title></head>", headers=decoy+scoped)
        self.assertEqual(value["verdict"],"not_detected")

    def test_markup_examples_and_other_origin_assets_are_ignored(self):
        fixture = (b"<head><template>" + GENERATOR + REST_HTML + b"</template></head>"
                   b"<!-- <script src='/wp-includes/js/foo'></script> -->"
                   b"<body><textarea>" + GENERATOR + b"</textarea>"
                   b"<img src='https://other.example.org/wp-content/f.jpg'></body>")
        self.assertEqual(read(fixture)["verdict"],"not_detected")

    def test_redirect_encoding_empty_and_incomplete_are_inconclusive(self):
        self.assertEqual(read(GENERATOR, status=301)["reason"], "redirected")
        self.assertEqual(read(GENERATOR, headers="Content-Encoding: gzip\r\n")["reason"], "unsupported_content_encoding")
        self.assertEqual(read(b"")["reason"], "empty_html")
        self.assertEqual(read(GENERATOR, declared=len(GENERATOR)+1)["reason"], "incomplete_html")
        limited = read(GENERATOR + REST_HTML + b" " * LIMIT)
        self.assertEqual(limited["reason"], "sample_limit")
        self.assertFalse(limited["sample"]["complete"])

    def test_unframed_and_truncated_chunked_responses_are_inconclusive(self):
        prefix = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        close_delimited = read_wire(prefix+b"Connection: close\r\n\r\n<p>Sample starts")
        self.assertEqual(close_delimited["reason"], "incomplete_html")
        self.assertFalse(close_delimited["sample"]["complete"])
        header = prefix+b"Transfer-Encoding: chunked\r\n\r\n"
        self.assertEqual(read_wire(header+b"15\r\n<p>short")["reason"], "incomplete_html")
        body = GENERATOR + REST_HTML
        framed = header+f"{len(body):x}\r\n".encode()+body+b"\r\n0\r\n\r\n"
        self.assertEqual(read_wire(framed)["verdict"], "detected")

    def test_body_base_controls_relative_clues(self):
        result = read(GENERATOR+b'<body><base href="https://cdn.example.org/">'+ASSET)
        self.assertEqual(result["reason"], "single_signal_type")
        self.assertEqual([row["signal"] for row in result["evidence"]], ["wordpress_generator"])

    def test_html_script_self_closing_syntax_does_not_expose_text(self):
        decoy = b"<script src=/fixture />" + GENERATOR + REST_HTML + b"</script>"
        self.assertEqual(read(decoy)["verdict"], "not_detected")

    def test_internationalized_discovery_host_is_normalized(self):
        href = '<link rel="https://api.w.org/" href="https://bücher.example.org/wp-json/">'.encode()
        self.assertEqual(read(GENERATOR+href, domain="xn--bcher-kva.example.org")["verdict"], "detected")

    def test_assets_and_discovery_can_corroborate_without_generator(self):
        value = read(ASSET, headers=REST_HEADER)
        self.assertEqual(value["verdict"], "detected")
        self.assertIn({"signal":"wordpress_asset_directory","source":"html_asset_reference","directory":"wp-includes"},value["evidence"])
