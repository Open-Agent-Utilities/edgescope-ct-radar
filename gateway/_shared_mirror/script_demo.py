"""Runnable synthetic script drift, using the normal inventory and comparison parsers."""
from . import script_compare, script_inventory


def run():
    page = "https://demo.example.com/"
    scripts = {
        "baseline": ("https://cdn.example.net/base.js",),
        "change": ("https://cdn.example.net/base.js", "https://cdn.example.net/new.js"),
        "recovery": ("https://cdn.example.net/base.js",),
    }
    inputs = {step: {"page_url": page, "html": "<html><head>" + "".join(
        f'<script src="{url}"></script>' for url in urls) + "</head><body></body></html>"}
              for step, urls in scripts.items()}
    receipts = {step: script_inventory.receipt(body) for step, body in inputs.items()}
    first, changed, last = (receipts[step] for step in scripts)
    return {"evidence": "synthetic_supplied_html", "stored": False, "inputs": inputs, "receipts": receipts,
            "change": script_compare.compare({"baseline": first, "current": changed}),
            "recovery": script_compare.compare({"baseline": changed, "current": last})}
