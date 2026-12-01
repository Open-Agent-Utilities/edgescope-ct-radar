from unittest import TestCase

from _shared_mirror import script_inventory as inventory


class ScriptInventoryTests(TestCase):
    def test_static_origin_inventory_and_privacy(self):
        html = """<html><head><base href="https://cdn.example.net/assets/"></head>
        <script src="first.js?secret=one"></script>
        <script src="first.js?secret=two#hash"></script>
        <script src="//cdn.example.org/public.js"></script>
        <script src="https://site.example.com:443/a.js"></script>
        <script>const text = '<script src="https://fake.example.org/x.js">';</script>
        <!-- <script src="https://fake.example.org/comment.js"></script> -->
        <template><script src="https://fake.example.org/template.js"></script></template>
        <noscript><script src="https://fake.example.org/no.js"></script></noscript>
        <script src="javascript:example()"></script></html>"""
        result = inventory.receipt({"page_url": "https://site.example.com/?private=2", "html": html})
        self.assertEqual(result["references"], [
            {"url": "https://cdn.example.net/assets/first.js", "occurrences": 2},
            {"url": "https://cdn.example.org/public.js", "occurrences": 1},
        ])
        self.assertEqual(result["page_url"], "https://site.example.com/")
        self.assertEqual(result["coverage"]["unresolved"], 1)
        self.assertEqual(result["coverage"]["inline_scripts"], 1)
        self.assertNotIn("secret", str(result))

    def test_capture_validation_and_bounded_result(self):
        bad = ["https://name@site.example.com", "https://127.0.0.1/a", "file:///etc/test"]
        for page in bad:
            with self.assertRaises(ValueError):
                inventory.receipt({"page_url": page, "html": "<p>Example</p>"})
        with self.assertRaises(ValueError):
            inventory.receipt({"page_url": "https://site.example.com/", "html": "é" * inventory.MAX_HTML_BYTES})
        html = "".join(f'<script src="https://cdn.example.net/{i}.js"></script>' for i in range(125))
        result = inventory.receipt({"page_url": "https://site.example.com/", "html": html})
        self.assertTrue(result["coverage"]["truncated"])
        self.assertEqual(len(result["references"]), inventory.MAX_REFERENCES)

    def test_base_order_malformed_inert_and_data_blocks(self):
        html = """<script src="first.js"></script><base href="https://cdn.example.net/">
        <script src="second.js"></script><script type="application/json" src="data.json"></script>
        <template><noscript></template><script src="third.js"></script><noscript>"""
        result = inventory.receipt({"page_url": "https://site.example.com/", "html": html})
        self.assertEqual([x["url"] for x in result["references"]],
                         ["https://cdn.example.net/second.js", "https://cdn.example.net/third.js"])
        self.assertEqual(result["coverage"]["same_origin_scripts"], 1)
        self.assertEqual(result["coverage"]["non_script_types"], 1)
        self.assertTrue(result["coverage"]["inert_markup_incomplete"])

    def test_bad_base_reports_relative_references_as_unresolved(self):
        result = inventory.receipt({"page_url": "https://site.example.com/",
                                    "html": '<base href="file:///"><script src="rel.js"></script>'})
        self.assertTrue(result["coverage"]["base_unresolvable"])
        self.assertEqual(result["coverage"]["unresolved"], 1)
