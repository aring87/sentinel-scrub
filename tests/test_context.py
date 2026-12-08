import json
import unittest

from scrubber.context import category, chatbot_package
from scrubber.core import Scrubber


class ContextTests(unittest.TestCase):
    def test_event_context_and_relationships_survive(self):
        event = {"TimeGenerated": "2026-12-07T14:00:00Z", "EventID": 4625,
                 "Activity": "Failed sign-in", "Severity": "Medium", "Count": 3,
                 "UserPrincipalName": "avery@example.test", "SourceIP": "192.0.2.10",
                 "Computer": "LAB01", "TenantId": "private-tenant", "IncidentNumber": 9001}
        result = Scrubber().scrub(json.dumps([event, event]), ".json")
        clean = json.loads(result.text)
        for field in ("TimeGenerated", "EventID", "Activity", "Severity", "Count"):
            self.assertEqual(clean[0][field], event[field])
        for field, kind in (("UserPrincipalName", "ACCOUNT"), ("SourceIP", "IP"),
                            ("Computer", "HOST"), ("TenantId", "TENANT"), ("IncidentNumber", "INCIDENT")):
            self.assertIn(f"_{kind}_", clean[0][field])
            self.assertEqual(clean[0][field], clean[1][field])

    def test_package_never_reads_mapping_or_private_metadata(self):
        class NoMapping(dict):
            def __getitem__(self, key):
                if key == "mapping":
                    raise AssertionError("Package accessed originals")
                return super().__getitem__(key)
        record = NoMapping(sanitized='{"EventID": 4625}', extension=".json",
                           mapping={"token": "PRIVATE-ACCOUNT"}, private_note="PRIVATE-NOTE")
        package = chatbot_package(record)
        self.assertIn('"EventID": 4625', package)
        self.assertNotIn("PRIVATE-ACCOUNT", package)
        self.assertNotIn("PRIVATE-NOTE", package)
        self.assertIn("untrusted evidence", package)

    def test_categories_include_legacy_sessions(self):
        for kind, value, expected in (("FIELD", "2001:db8::1", "IPs"),
                                      ("FIELD", "old@example.test", "Accounts"),
                                      ("ACCOUNT", "EXAMPLE\\avery", "Accounts"),
                                      ("HOST", "LAB01", "Hosts"),
                                      ("SECRET", "FAKE-SECRET", "Other")):
            with self.subTest(kind=kind):
                token = "{{SCRUB_A1B2C3D4_" + kind + "_0001}}"
                self.assertEqual(category(token, value), expected)
