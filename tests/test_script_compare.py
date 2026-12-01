from copy import deepcopy
from unittest import TestCase

from _shared_mirror import script_compare as comparison, script_inventory


PAGE = "https://owned.example.org/"
HOST = "https://cdn.example.net/"


def inventory(*paths, page=PAGE, extra=""):
    html = "".join(f'<script src="{HOST}{path}"></script>' for path in paths) + extra
    return script_inventory.receipt({"page_url": page, "html": html or "<p>Example</p>"})


class ScriptComparisonTests(TestCase):
    def test_complete_comparison_and_legacy_receipts(self):
        old = inventory("kept.js", "old.js")
        new = inventory("new.js?token=omit", "kept.js")
        del old["inventory_version"]
        result = comparison.compare({"baseline": old, "current": new})
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["added"], [HOST + "new.js"])
        self.assertEqual(result["removed"], [HOST + "old.js"])
        self.assertEqual(result["unconfirmed_additions"], [])
        self.assertEqual(result["unconfirmed_removals"], [])
        self.assertNotIn("token", str(result))

    def test_partial_current_cannot_establish_removal(self):
        old = inventory("old.js")
        new = inventory("new.js", extra='<script src="broken:i"></script>')
        result = comparison.compare({"baseline": old, "current": new})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["added"], [HOST + "new.js"])
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["unconfirmed_removals"], [HOST + "old.js"])
        self.assertEqual(result["coverage"]["current"]["reasons"], ["unresolved_references"])

    def test_partial_baseline_cannot_establish_addition(self):
        old = inventory("old.js", extra="<template>")
        new = inventory("new.js")
        result = comparison.compare({"baseline": old, "current": new})
        self.assertEqual(result["added"], [])
        self.assertEqual(result["unconfirmed_additions"], [HOST + "new.js"])
        self.assertEqual(result["removed"], [HOST + "old.js"])
        self.assertEqual(result["coverage"]["baseline"]["reasons"], ["inert_markup_incomplete"])

    def test_two_partial_captures_preserve_uncertainty(self):
        old = inventory("old.js", extra='<base href="file:///"><script src="bad.js"></script>')
        new = inventory(*(f"{i}.js" for i in range(101)))
        result = comparison.compare({"baseline": old, "current": new})
        self.assertEqual(result["added"], [])
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["unconfirmed_removals"], [HOST + "old.js"])
        self.assertEqual(len(result["unconfirmed_additions"]), 100)
        self.assertEqual(result["coverage"]["current"]["reasons"], ["truncated"])
        self.assertEqual(result["coverage"]["baseline"]["reasons"], ["base_unresolvable", "unresolved_references"])

    def test_empty_and_unchanged_inputs(self):
        for baseline, current in ((inventory(), inventory()),
                                  (inventory("same.js", "same.js"), inventory("same.js"))):
            result = comparison.compare({"baseline": baseline, "current": current})
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["added"], [])
            self.assertEqual(result["removed"], [])

    def test_reject_incompatible_or_invalid_receipts(self):
        good = inventory("one.js")
        with self.assertRaisesRegex(ValueError, "same normalized page"):
            comparison.compare({"baseline": good, "current": inventory(page=PAGE + "other")})
        for key, value in (("inventory_version", 2), ("inventory_version", True),
                           ("observed_utc", "not-a-date"), ("evidence", "runtime")):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, "baseline"):
                    comparison.compare({"baseline": {**good, key: value}, "current": good})
        for url in (HOST + "one.js?private=1", PAGE + "same-origin.js", "file:///a", HOST + "\ud800"):
            bad = deepcopy(good)
            bad["references"][0]["url"] = url
            with self.assertRaisesRegex(ValueError, "current"):
                comparison.compare({"baseline": good, "current": bad})

    def test_absence_without_coverage_is_rejected(self):
        good = inventory()
        for field in ("truncated", "unresolved", "base_unresolvable", "inert_markup_incomplete", "reference_limit"):
            bad = deepcopy(good)
            del bad["coverage"][field]
            with self.assertRaisesRegex(ValueError, "current"):
                comparison.compare({"baseline": good, "current": bad})

    def test_inventory_can_emit_a_longer_url_after_idna_normalization(self):
        prefix = "https://é.example.net/"
        supplied_url = prefix + "a" * (script_inventory.MAX_INPUT_URL_LENGTH - len(prefix))
        prior = inventory(extra=f'<script src="{supplied_url}"></script>')
        reference = prior["references"][0]["url"]
        self.assertGreater(len(reference), script_inventory.MAX_INPUT_URL_LENGTH)
        result = comparison.compare({"baseline": prior, "current": inventory()})
        self.assertEqual(result["removed"], [reference])

    def test_timezone_is_required_and_utc_z_is_normalized(self):
        old = inventory()
        new = inventory()
        old["observed_utc"] = "2026-01-03T00:00:00Z"
        result = comparison.compare({"baseline": old, "current": new})
        self.assertEqual(result["baseline_observed_utc"], "2026-01-03T00:00:00+00:00")
        for date in ("2026-01-03T00:00:00", "2026-01-03T00:00:00z"):
            with self.subTest(date=date):
                with self.assertRaisesRegex(ValueError, "baseline"):
                    comparison.compare({"baseline": {**old, "observed_utc": date}, "current": new})

    def test_reject_conflicting_reference_shapes_and_bounds(self):
        good = inventory("a.js")
        for count in (0, True, 2.0):
            bad = deepcopy(good)
            bad["references"][0]["occurrences"] = count
            with self.assertRaisesRegex(ValueError, "current"):
                comparison.compare({"baseline": good, "current": bad})
        duplicate = deepcopy(good)
        duplicate["references"].append(duplicate["references"][0])
        wrong_limit = deepcopy(good)
        wrong_limit["coverage"]["reference_limit"] = 50
        for bad in (duplicate, wrong_limit, {**good, "page_url": PAGE + "?private=1"}):
            with self.assertRaisesRegex(ValueError, "current"):
                comparison.compare({"baseline": good, "current": bad})
        with self.assertRaisesRegex(ValueError, "one baseline"):
            comparison.compare({"baseline": good, "current": good, "unexpected": True})
