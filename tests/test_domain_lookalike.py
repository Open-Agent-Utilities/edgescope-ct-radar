"""Lookalike signals, exact reference scope and public suffix boundaries."""
from unittest import TestCase
from unittest.mock import patch

from _shared_mirror import domain_lookalike as look


VERIFIED = {"status": "verified"}
REFERENCE = "edge-compliance-node.org"


def compare(candidate, reference=REFERENCE, authorization=VERIFIED):
    values = look.request_values({"reference": reference, "candidate": candidate})
    return look.compare(*values, authorization)


class DomainLookalikeTests(TestCase):
    def test_exact_host_and_its_subdomain_are_distinct(self):
        self.assertEqual(compare("EDGE-COMPLIANCE-NODE.org.")["status"],"same_domain")
        self.assertEqual(compare("docs.edge-compliance-node.org")["status"],"within_reference")
        with self.assertRaises(ValueError):
            compare(REFERENCE,"docs.edge-compliance-node.org")

    def test_icann_private_and_exception_suffixes(self):
        resp=compare("branch.second.github.io","first.github.io")
        self.assertEqual(resp["candidate_registrable"],"second.github.io")
        self.assertEqual(compare("one.brand.co.uk","brand.co.uk")["status"],"within_reference")
        self.assertEqual(compare("one.www.ck","www.ck")["candidate_registrable"],"www.ck")
        idn=compare("branch.食狮.公司.cn","食狮.公司.cn")
        self.assertEqual(idn["candidate_registrable"],"xn--85x722f.xn--55qx5d.cn")
        self.assertEqual(idn["status"],"within_reference")
        with self.assertRaises(ValueError):
            compare("co.uk")
        with self.assertRaises(ValueError):
            compare("github.io")

    def test_nontransitional_idna_keeps_distinct_labels(self):
        report=compare("fass.de","faß.de")
        self.assertEqual(report["reference"],"xn--fa-hia.de")
        self.assertEqual(report["candidate"],"fass.de")
        self.assertNotEqual(report["status"],"same_domain")

    def test_visual_confusable_signals_preserve_ascii_names(self):
        result=compare("edge-compli\u0430nce-node.org")
        self.assertEqual(result["status"],"similar")
        self.assertIn("unicode_confusable_label",result["signals"])
        self.assertTrue(result["candidate"].isascii())
        self.assertEqual(result["sources"]["unicode_confusables"],"16.0.0")

    def test_separate_signal_types(self):
        for candidate, signal in (
            ("edge-compliance-node.net","same_label_different_suffix"),
            ("edge-complaince-node.org","adjacent_transposition"),
            ("edge-compliance-nod.org","one_character_edit"),
            ("edgecompliancenode.org","hyphenation_variant"),
            ("edge-compliance-node.org.login.example.net","reference_in_subdomain"),
            ("edge-compliance-node.example.net","reference_label_in_subdomain"),
        ):
            with self.subTest(candidate=candidate):
                result=compare(candidate)
                self.assertEqual(result["status"],"similar")
                self.assertIn(signal,result["signals"])
        self.assertEqual(compare("example.com")["status"],"no_signal")
        self.assertEqual(compare("abd.com","abc.com")["status"],"no_signal")

    def test_unauthorized_comparison_never_computes_signals(self):
        with patch.object(look,"_skeleton") as skeleton:
            report=compare("edge-complaince-node.org",authorization={"status":"required"})
            self.assertEqual(report["status"],"authorization_required")
            self.assertEqual(report["signals"],[])
            skeleton.assert_not_called()

    def test_result_fields_are_stable_across_statuses(self):
        same=compare(REFERENCE)
        similar=compare("edge-complaince-node.org")
        denied=compare("example.net",authorization={"status":"required"})
        unknown=compare("example.net",authorization={"status":"unknown","reason":"ownership_dns_unavailable"})
        self.assertEqual(set(same),set(similar))
        self.assertEqual(set(similar),set(denied))
        self.assertEqual(set(denied),set(unknown))
        self.assertEqual(denied["reason"],"reference_verification_required")
        self.assertEqual(unknown["reason"],"ownership_dns_unavailable")

    def test_multiple_signals_for_a_single_hyphen_change(self):
        result=compare("edge-compliancenode.org")
        self.assertIn("one_character_edit",result["signals"])
        self.assertIn("hyphenation_variant",result["signals"])

    def test_reference_only_is_sent_to_the_authorizer(self):
        with patch.object(look.release_proof,"authorize_host",return_value=VERIFIED) as authorize:
            self.assertEqual(look.authorize(REFERENCE,"key"),VERIFIED)
            authorize.assert_called_once_with(REFERENCE,"key")

    def test_rejects_urls_addresses_and_extra_fields(self):
        for candidate in ("https://example.com","login@example.com","example.com:443","example.com/path",
                          "127.0.0.1","[::1]","-foo.com","xn--.com","foo..org","localhost"):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                compare(candidate)
        with self.assertRaises(ValueError):
            look.request_values({"reference":REFERENCE,"candidate":"example.com","discover":True})
