import csv
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from scrubber.core import Scrubber, restore
from scrubber.vault import Vault, protect


class ScrubberTests(unittest.TestCase):
    def test_ip_addresses_next_to_labels_ports_and_sentence_punctuation(self):
        source = "SourceIP:192.0.2.10:443; reviewed connection to 198.51.100.5."
        result = Scrubber().scrub(source, ".txt")
        self.assertNotIn("192.0.2.10", result.text)
        self.assertNotIn("198.51.100.5", result.text)
        self.assertIn(":443;", result.text)
        self.assertEqual(restore(result.text, result.mapping), source)
        self.assertNotIn("1.2.3.4", Scrubber().scrub("1.2.3.4.5", ".txt").mapping.values())

    def test_quoted_multiline_unicode_next_to_empty_fields(self):
        stream = io.StringIO(newline="")
        writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
        writer.writerow(["TimeGenerated", "UserName", "UserPrincipalName", "Computer", "Message_s", "Empty_s", "PhoneNumber", "Count_d", "Type"])
        for i in range(24):
            writer.writerow(["2026-12-07T14:00:00.000Z", "Zoë Example", "avery@example.test", "LAB01",
                             'Synthetic note, quoted "test"\nReviewed event from 192.0.2.10.', "", "202-555-0102", i % 3, "CustomUnicode_CL"])
        result = Scrubber().scrub(stream.getvalue(), ".csv")
        rows = list(csv.reader(io.StringIO(result.text), doublequote=True))
        self.assertEqual(len(rows), 25)
        self.assertTrue(all(len(row) == 9 for row in rows))
        self.assertEqual(rows[1][0], "2026-12-07T14:00:00.000Z")
        self.assertEqual(rows[1][5], "")
        self.assertIn('quoted "test"\n', rows[1][4])
        self.assertNotIn("Zoë Example", result.text)
        self.assertNotIn("192.0.2.10", result.text)

    def test_repeated_email_and_query_restoration(self):
        result = Scrubber().scrub("alice@example.test alice@example.test", ".txt")
        self.assertEqual(len(result.mapping), 1)
        token = next(iter(result.mapping))
        self.assertEqual(result.text, f"{token} {token}")
        self.assertEqual(restore(f'SigninLogs | where UserPrincipalName == "{token}"', result.mapping),
                         'SigninLogs | where UserPrincipalName == "alice@example.test"')

    def test_csv_sensitive_columns_nested_json_and_multiline(self):
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(["Computer", "TenantId", "IncidentNumber", "Details", "Count"])
        writer.writerow(["HOST01", "tenant-private", 7291,
                         json.dumps({"UserName": "Alice Smith", "Message": "failed\n10.2.3.4"}), 5])
        result = Scrubber().scrub(stream.getvalue(), ".csv")
        for original in ("HOST01", "tenant-private", "7291", "Alice Smith", "10.2.3.4"):
            self.assertNotIn(original, result.text)
            self.assertIn(original, result.mapping.values())
        row = list(csv.reader(io.StringIO(result.text)))[1]
        self.assertEqual(row[-1], "5")
        self.assertIn("failed", json.loads(row[3])["Message"])

    def test_nested_fields_arrays_and_context(self):
        source = {"User": {"Name": "Alice", "Id": 42}, "DeviceNames": ["HOST01", "HOST02"],
                  "EventId": 4624, "Succeeded": True, "UserId": None}
        result = Scrubber().scrub(json.dumps(source), ".json")
        clean = json.loads(result.text)
        for original in ("Alice", "42", "HOST01", "HOST02"):
            self.assertIn(original, result.mapping.values())
        self.assertEqual(clean["EventId"], 4624)
        self.assertIs(clean["Succeeded"], True)
        self.assertIsNone(clean["UserId"])

    def test_azure_monitor_table_context(self):
        source = {"tables": [{"name": "PrimaryResult", "columns": [
            {"name": "Computer", "type": "string"}, {"name": "IncidentNumber", "type": "long"},
            {"name": "Count", "type": "long"}], "rows": [["HOST01", 123456, 7]]}]}
        result = Scrubber().scrub(json.dumps(source), ".json")
        row = json.loads(result.text)["tables"][0]["rows"][0]
        self.assertNotEqual(row[0], "HOST01")
        self.assertNotEqual(row[1], 123456)
        self.assertEqual(row[2], 7)

    def test_patterns(self):
        values = ["192.168.0.1", "8.8.8.8", "2001:db8::1", "::1", "::ffff:192.0.2.1",
                  "a@example.test", "server.corp.local", "https://corp.test/path?secret=abc",
                  "12345678-abcd-1234-abcd-1234567890ab", "S-1-5-21-1234-5678-9012-1001",
                  "212-555-0100", "123-45-6789"]
        for value in values:
            with self.subTest(value=value):
                result = Scrubber().scrub(value, ".txt")
                self.assertNotIn(value, result.text)
                self.assertEqual(restore(result.text, result.mapping), value)

    def test_secrets(self):
        source = "password=hunter2 Bearer abcDEF123 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcDEF"
        result = Scrubber().scrub(source, ".txt")
        self.assertNotIn("hunter2", result.text)
        self.assertNotIn("abcDEF123", result.text)
        self.assertNotIn("eyJ", result.text)
        self.assertEqual(restore(result.text, result.mapping), source)

    def test_custom_fields_values_and_overlapping_detectors(self):
        result = Scrubber(fields="Project_Code", custom_values=["Alice", "alice"]).scrub(
            '{"project-code": "Project Falcon", "message": "alice@example.test met Alice"}', ".json")
        self.assertNotIn("Project Falcon", result.text)
        self.assertNotIn("example.test", result.text)
        self.assertNotIn("Alice", result.text)
        self.assertIn("alice@example.test", result.mapping.values())

    def test_input_with_existing_tokens_rejected(self):
        with self.assertRaises(ValueError):
            Scrubber().scrub("{{SCRUB_A1B2C3D4_EMAIL_0001}}", ".txt")

    def test_wrong_session_damaged_and_missing_tokens(self):
        result = Scrubber().scrub("a@example.test", ".txt")
        other = Scrubber().scrub("a@example.test", ".txt")
        for text in (other.text, result.text.replace("{{", "{"), "no tokens"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                restore(text, result.mapping)

    def test_restore_is_single_pass(self):
        token = "{{SCRUB_A1B2C3D4_CUSTOM_0001}}"
        self.assertEqual(restore(token, {token: "literal {{SCRUB_OTHER}}"}), "literal {{SCRUB_OTHER}}")

    def test_bad_csv_and_bad_table_rejected(self):
        with self.assertRaises(ValueError):
            Scrubber().scrub("Computer,Count\nHOST01,1,unexpected\n", ".csv")
        with self.assertRaises(ValueError):
            Scrubber().scrub('{"tables":[{"columns":[{"name":"Computer"}],"rows":[["host", 2]]}]}', ".json")

    def test_semicolon_csv(self):
        result = Scrubber().scrub("Computer;Count\nHOST01;5\n", ".csv")
        self.assertNotIn("HOST01", result.text)
        self.assertIn(";5", result.text)

    def test_dense_export(self):
        source = "\n".join(f"10.1.{i // 256}.{i % 256}" for i in range(5000))
        result = Scrubber().scrub(source, ".txt")
        self.assertEqual(len(result.mapping), 5000)
        self.assertEqual(restore(result.text, result.mapping), source)


@unittest.skipUnless(os.name == "nt", "Windows DPAPI required")
class VaultTests(unittest.TestCase):
    def test_encryption_persistence_and_deletion(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            vault = Vault(Path(folder))
            result = Scrubber().scrub("private@example.test", ".txt")
            vault.save(result)
            raw = vault.path(result.session_id).read_bytes()
            self.assertNotIn(b"private@example.test", raw)
            self.assertEqual(vault.sessions(), [result.session_id])
            record = Vault(Path(folder)).load(result.session_id)
            self.assertEqual(restore(record["sanitized"], record["mapping"]), "private@example.test")
            with self.assertRaises(FileExistsError):
                vault.save(result)
            vault.delete(result.session_id)
            self.assertEqual(vault.sessions(), [])

    def test_tampered_vault_fails_closed(self):
        encrypted = bytearray(protect(b"sensitive mapping"))
        encrypted[-1] ^= 1
        with self.assertRaises(OSError):
            protect(bytes(encrypted), decrypt=True)

    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            with self.assertRaises(ValueError):
                Vault(Path(folder)).path("../../private")


if __name__ == "__main__":
    unittest.main()
