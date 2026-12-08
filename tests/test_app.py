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
    def test_context_menus_target_clicked_cell_and_guard_hidden_values(self):
        from types import SimpleNamespace
        from scrubber.core import Scrubber
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            root = tk.Tk()
            root.withdraw()
            vault = Vault(Path(folder))
            with patch("app.Vault", return_value=vault):
                app = App(root)
            try:
                record = vault.save(Scrubber().scrub('{"UserName":"avery.demo","SourceIP":"192.0.2.10"}', ".json"))
                app.display(record)
                root.deiconify()
                app.show_page(2)
                root.update()
                token = next(t for t, v in record["mapping"].items() if v == "192.0.2.10")
                tree = app.values_tree
                tree.selection_set(next(iter(record["mapping"])))

                def open_cell(column):
                    x, y, width, height = tree.bbox(token, column)
                    event = SimpleNamespace(num=3, x=x + 10, y=y + height // 2, x_root=100, y_root=100)
                    with patch("tkinter.Menu.tk_popup"):
                        app.open_values_menu(event)
                    return app.context_menu

                menu = open_cell("original")
                self.assertEqual(tree.selection(), (token,))
                self.assertEqual(str(menu.entrycget(0, "state")), "disabled")
                self.assertEqual(str(menu.entrycget(1, "state")), "disabled")
                with patch.object(app, "copy") as copied:
                    menu.invoke(2)
                    copied.assert_called_once_with(token)
                app.reveal_values.set(True)
                app.toggle_originals()
                root.update()
                menu = open_cell("original")
                with patch.object(app, "copy") as copied:
                    menu.invoke(0)
                    copied.assert_called_once_with("192.0.2.10")
                # Commands recheck state when invoked, even if a menu was opened earlier.
                app.reveal_values.set(False)
                with patch.object(app, "copy") as copied:
                    menu.invoke(1)
                    copied.assert_not_called()
            finally:
                app.close()

    def test_text_context_menus_copy_selection_and_respect_preview_review(self):
        from types import SimpleNamespace
        from scrubber.core import Scrubber
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            root = tk.Tk()
            root.withdraw()
            vault = Vault(Path(folder))
            with patch("app.Vault", return_value=vault):
                app = App(root)
            try:
                app.display(vault.save(Scrubber().scrub('Failed sign-in from 192.0.2.10', ".txt")))
                event = SimpleNamespace(num=3, x_root=100, y_root=100)
                app.preview.tag_add("sel", "1.0", "1.6")
                with patch("tkinter.Menu.tk_popup"):
                    app.open_text_menu(app.preview, event)
                self.assertEqual(str(app.context_menu.entrycget(0, "state")), "disabled")
                with patch("app.messagebox.showinfo"), patch.object(app, "copy") as copied:
                    app.copy_text(app.preview)
                    copied.assert_not_called()
                app.reviewed.set(True)
                with patch("tkinter.Menu.tk_popup"):
                    app.open_text_menu(app.preview, event)
                with patch.object(app, "copy") as copied:
                    app.context_menu.invoke(0)
                    copied.assert_called_once_with("Failed")
                app.query_input.insert("1.0", "SigninLogs | take 10")
                app.query_input.tag_add("sel", "1.0", "1.10")
                with patch("tkinter.Menu.tk_popup"):
                    app.open_text_menu(app.query_input, event)
                labels = [app.context_menu.entrycget(i, "label") for i in range(app.context_menu.index("end") + 1)
                          if app.context_menu.type(i) == "command"]
                self.assertIn("Paste", labels)
                with patch.object(app, "copy") as copied:
                    app.context_menu.invoke(0)
                    copied.assert_called_once_with("SigninLogs")
                with patch("tkinter.Menu.tk_popup"):
                    app.open_text_menu(app.query_output, event)
                labels = [app.context_menu.entrycget(i, "label") for i in range(app.context_menu.index("end") + 1)
                          if app.context_menu.type(i) == "command"]
                self.assertNotIn("Paste", labels)
            finally:
                app.close()

    def test_individual_cells_copy_and_clear_without_exposing_hidden_originals(self):
        from scrubber.core import Scrubber
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            root = tk.Tk()
            root.withdraw()
            vault = Vault(Path(folder))
            with patch("app.Vault", return_value=vault):
                app = App(root)
            try:
                record = vault.save(Scrubber().scrub('{"UserName":"avery.demo","SourceIP":"192.0.2.10"}', ".json"))
                app.display(record)
                root.deiconify()
                app.show_page(2)
                root.update()
                token = next(t for t, v in record["mapping"].items() if v == "avery.demo")

                def click_column(column):
                    x, y, width, height = app.values_tree.bbox(token, column)
                    app.values_tree.event_generate("<ButtonPress-1>", x=x + min(width // 2, 25), y=y + height // 2)
                    app.values_tree.event_generate("<ButtonRelease-1>", x=x + min(width // 2, 25), y=y + height // 2)
                    root.update()

                click_column("original")
                self.assertEqual(app.selected_field_value.get(), "")
                with patch.object(app, "copy") as copied:
                    app.copy_value_field()
                    copied.assert_not_called()
                click_column("token")
                self.assertEqual(app.selected_field_value.get(), token)
                with patch.object(app, "copy") as copied:
                    app.values_tree.focus_force()
                    root.update()
                    app.values_tree.event_generate("<Control-c>")
                    root.update()
                    copied.assert_called_once_with(token)
                app.reveal_values.set(True)
                app.toggle_originals()
                root.update()
                click_column("original")
                self.assertEqual(app.selected_field_value.get(), "avery.demo")
                app.selected_field_entry.selection_range(0, 5)
                entry = app.selected_field_entry
                self.assertEqual(entry.get()[entry.index("sel.first"):entry.index("sel.last")], "avery")
                with patch.object(app, "copy") as copied:
                    app.copy_value_field()
                    copied.assert_called_once_with("avery.demo")
                app.move_value_cell(-1)
                self.assertEqual(app.selected_field_value.get(), "Accounts")
                app.reveal_values.set(False)
                app.toggle_originals()
                self.assertEqual(app.selected_field_value.get(), "")
                self.assertIsNone(app.active_value_cell)
                app.reveal_values.set(True)
                app.toggle_originals()
                root.update()
                click_column("original")
                app.value_search.set("no matching records")
                self.assertEqual(app.selected_field_value.get(), "")
                with patch.object(app, "copy") as copied:
                    app.copy_value_field()
                    copied.assert_not_called()
            finally:
                app.close()

    def test_compact_layout_keeps_actions_and_editors_inside_window(self):
        from tkinter import ttk
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            root = tk.Tk()
            root.withdraw()
            with patch("app.Vault", return_value=Vault(Path(folder))):
                app = App(root)
            try:
                root.geometry("1060x740")
                root.deiconify()
                for index in range(4):
                    app.show_page(index)
                    root.update()
                    if index == 2:
                        self.assertGreaterEqual(app.values_tree.winfo_height(), 150)
                    right = root.winfo_rootx() + root.winfo_width()
                    bottom = root.winfo_rooty() + root.winfo_height()
                    pending = list(root.winfo_children())
                    while pending:
                        widget = pending.pop()
                        pending.extend(widget.winfo_children())
                        if isinstance(widget, (ttk.Button, ttk.Checkbutton, tk.Text)) and widget.winfo_viewable():
                            self.assertLessEqual(widget.winfo_rootx() + widget.winfo_width(), right)
                            self.assertLessEqual(widget.winfo_rooty() + widget.winfo_height(), bottom)
                            self.assertGreater(widget.winfo_height(), 10)
            finally:
                app.close()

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
                self.assertIn("EVENT 001", app.preview.get("1.0", "end-1c"))
                self.assertNotIn("alice@example.test", app.preview.get("1.0", "end-1c"))
                app.preview_mode.set("Raw export")
                app.show_preview()
                self.assertEqual(app.preview.get("1.0", "end-1c"), app.record["sanitized"])
                self.assertEqual(app.metric_values["accounts"].get(), "1")
                self.assertEqual(str(app.package_button.cget("state")), "disabled")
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
                self.assertTrue(all(app.values_tree.set(item, "original") == "Hidden"
                                    for item in app.values_tree.get_children()))
                with patch("app.messagebox.showinfo"), patch.object(app, "copy") as copied:
                    app.copy_originals(all_matching=True)
                    copied.assert_not_called()
                app.reveal_values.set(True)
                app.value_filter.set("Accounts")
                app.refresh_values()
                self.assertEqual(len(app.values_tree.get_children()), 1)
                with patch.object(app, "copy") as copied:
                    app.copy_originals(all_matching=True)
                    copied.assert_called_once_with("alice@example.test")
                with patch.object(app, "copy") as copied:
                    app.copy_package()
                    package = copied.call_args.args[0]
                    self.assertIn("Analyze the following", package)
                    self.assertNotIn("alice@example.test", package)
                    self.assertNotIn("HOST01", package)
                app.record = None
                app.session.set(session_id)
                app.load()
                self.assertFalse(app.reviewed.get())
                self.assertFalse(app.reveal_values.get())
                self.assertEqual(app.value_filter.get(), "All")
                app.query_input.insert("1.0", f'SigninLogs | where UserPrincipalName == "{token}"')
                root.update()
                self.assertEqual(str(app.restore_button.cget("state")), "normal")
                self.assertEqual(str(app.copy_query_button.cget("state")), "disabled")
                app.restore_query()
                root.update()
                self.assertEqual(str(app.copy_query_button.cget("state")), "normal")
                self.assertEqual(app.query_output.get("1.0", "end-1c"),
                                 'SigninLogs | where UserPrincipalName == "alice@example.test"')
                app.query_input.insert("end", " | take 10")
                root.update()
                self.assertEqual(str(app.copy_query_button.cget("state")), "disabled")
                self.assertEqual(app.query_output.get("1.0", "end-1c"), "")
                with patch("app.messagebox.askyesno", return_value=True):
                    app.delete()
                self.assertIsNone(app.record)
                self.assertEqual(app.values_tree.get_children(), ())
                self.assertEqual(vault.sessions(), [])
                self.assertTrue(output.exists())
            finally:
                app.close()

    def test_demo_navigation_review_and_failed_session_reset(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            root = tk.Tk()
            root.withdraw()
            with patch("app.Vault", return_value=Vault(Path(folder))):
                app = App(root)
            try:
                app.try_sample()
                deadline = time.monotonic() + 5
                while app.record is None and time.monotonic() < deadline:
                    root.update()
                    time.sleep(.01)
                self.assertIsNotNone(app.record)
                self.assertTrue(app.record["is_demo"])
                self.assertIn("SAMPLE", app.session_hint.get())
                self.assertEqual(app.metric_values["ips"].get(), "2")
                self.assertEqual(app.metric_values["accounts"].get(), "2")
                self.assertNotIn("avery.example@example.test", app.preview.get("1.0", "end-1c"))
                app.reviewed.set(True)
                self.assertEqual(str(app.package_button.cget("state")), "normal")
                self.assertIn("REVIEWED", app.preview_badge.get())
                for index in range(4):
                    app.show_page(index)
                    self.assertEqual(app.tabs.index(app.tabs.select()), index)
                app.reveal_values.set(True)
                app.value_search.set("avery")
                app.toggle_originals()
                self.assertEqual(len(app.values_tree.get_children()), 1)
                app.reveal_values.set(False)
                app.toggle_originals()
                self.assertEqual(app.value_search.get(), "")
                app.session.set("BADSESSION")
                with patch("app.messagebox.showerror"):
                    app.load()
                self.assertIsNone(app.record)
                self.assertEqual(app.metric_values["total"].get(), "—")
                self.assertEqual(app.preview.get("1.0", "end-1c"), "")
                self.assertEqual(app.values_tree.get_children(), ())
                self.assertFalse(app.reveal_values.get())
            finally:
                app.close()
