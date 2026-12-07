"""Exercise the desktop workflow with synthetic files and isolated storage."""
import json
import os
import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch

from app import App
from scrubber.vault import Vault


@unittest.skipUnless(os.name == "nt", "Windows desktop and DPAPI required")
class DesktopTests(unittest.TestCase):
    def test_import_review_export_reopen_restore_delete(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            folder = Path(folder)
            root = tk.Tk()
            root.withdraw()
            vault = Vault(folder / "vault")
            with patch("app.Vault", return_value=vault):
                app = App(root)
            try:
                source = folder / "input.csv"
                source.write_text("Computer,UserPrincipalName,Count\nHOST01,alice@example.test,3\n", encoding="utf-8")
                with patch("app.filedialog.askopenfilename", return_value=str(source)):
                    app.choose()
                deadline = time.monotonic() + 5
                while app.record is None and time.monotonic() < deadline:
                    root.update()
                    time.sleep(0.01)
                self.assertIsNotNone(app.record)
                token = next(k for k, v in app.record["mapping"].items() if v == "alice@example.test")
                session_id = app.record["session_id"]
                with patch("app.messagebox.showinfo") as info, patch.object(app, "copy") as copy:
                    app.copy_export()
                    info.assert_called_once()
                    copy.assert_not_called()
                    app.reviewed.set(True)
                    app.copy_export()
                    self.assertNotIn("alice@example.test", copy.call_args.args[0])
                output = folder / "scrubbed.csv"
                with patch("app.filedialog.asksaveasfilename", return_value=str(output)):
                    app.save_export()
                self.assertNotIn("HOST01", output.read_text())
                app.record = None
                app.session.set(session_id)
                app.load()
                self.assertFalse(app.reviewed.get())
                app.query_input.insert("1.0", f'SigninLogs | where UserPrincipalName == "{token}"')
                root.update()
                app.restore_query()
                root.update()
                self.assertEqual(app.query_output.get("1.0", "end-1c"),
                                 'SigninLogs | where UserPrincipalName == "alice@example.test"')
                app.query_input.insert("end", " | take 10")
                root.update()
                self.assertEqual(app.query_output.get("1.0", "end-1c"), "")
                with patch("app.messagebox.askyesno", return_value=True):
                    app.delete()
                self.assertIsNone(app.record)
                self.assertEqual(vault.sessions(), [])
                self.assertTrue(output.exists())
            finally:
                app.close()
