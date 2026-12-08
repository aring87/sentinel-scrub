"""Run with python app.py. Uses only the Python standard library."""
import os
import csv
import io
import json
import re
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from scrubber.core import DEFAULT_FIELDS, MAX_BYTES, Scrubber, restore
from scrubber.context import category, chatbot_package
from scrubber.vault import Vault
from scrubber.design import DesktopDesign
from scrubber.menus import ContextMenus


class App(DesktopDesign, ContextMenus):
    def __init__(self, root):
        self.root = root
        self.vault = Vault()
        self.record = None
        self.executor = ThreadPoolExecutor(max_workers=1)
        self.busy = False
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.build_ui()
        self.install_context_menus()
        self.update_query_controls()

    def set_text(self, widget, value):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        for match in re.finditer(r"\{\{SCRUB_[^{}\r\n]+\}\}", value[:200000]):
            widget.tag_add("token", f"1.0+{match.start()}c", f"1.0+{match.end()}c")
        widget.configure(state="disabled")

    def open_vault(self):
        try:
            os.startfile(self.vault.root)
        except OSError:
            messagebox.showerror("Cannot open folder", "Windows could not open the local vault folder.")

    def open_screenshots(self):
        current = getattr(self, "screenshot_window", None)
        if current and not current.closed:
            current.window.deiconify()
            current.window.lift()
            return
        try:
            from scrubber.screenshots import ScreenshotWindow
            self.screenshot_window = ScreenshotWindow(self)
        except ImportError:
            messagebox.showinfo("Screenshot dependency", "Screenshot tools require Pillow. Install the optional requirements-screenshots.txt with Python pip. Export scrubbing remains available.")

    def show_preview(self, _event=None):
        if not self.record:
            return
        text = self.record["sanitized"]
        if self.preview_mode.get() == "Readable view":
            try:
                if self.record["extension"] == ".csv":
                    try:
                        dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t")
                    except csv.Error:
                        dialect = csv.excel
                    rows = csv.reader(io.StringIO(text, newline=""), dialect, doublequote=True)
                    header = next(rows)
                    # Keep duplicate column names visible, rather than silently
                    # discarding values by constructing dictionaries.
                    blocks = []
                    for i, row in enumerate(rows, 1):
                        blocks.append(f"EVENT {i:03d}\n" + "\n".join(f"  {key}: {value}" for key, value in zip(header, row)))
                    text = "\n\n".join(blocks)
                elif self.record["extension"] == ".json":
                    text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
            except (ValueError, csv.Error, StopIteration):
                pass
        self.set_text(self.preview, text)
        self.empty_preview.place_forget()

    def refresh(self):
        self.sessions["values"] = self.vault.sessions()

    def display(self, record):
        self.record = record
        self.session.set(record["session_id"])
        self.reviewed.set(False)
        self.show_preview()
        self.clear_query()
        self.reset_values()
        self.update_metrics()
        self.update_query_controls()
        self.status.set(f"Session {record['session_id']} · {len(record['mapping'])} unique values replaced · saved in your encrypted local vault")
        self.show_page(0)

    def choose(self):
        if self.busy:
            return
        path = filedialog.askopenfilename(filetypes=[("Sentinel exports", "*.csv *.json *.txt *.log")])
        if not path:
            return
        self.import_file(path)

    def try_sample(self):
        if self.busy:
            return
        # No filesystem writes or real exports needed to demonstrate the UI.
        rows = [{"TimeGenerated": f"2026-12-07T14:{i * 5:02d}:00Z",
                 "EventID": 4625 if i < 4 else 4624,
                 "Activity": "Failed sign-in" if i < 4 else "Successful sign-in",
                 "Severity": "Medium" if i < 4 else "Informational",
                 "UserPrincipalName": "avery.example@example.test" if i % 2 == 0 else "morgan.sample@example.test",
                 "Computer": "LAB-LAPTOP-01" if i % 2 == 0 else "LAB-SERVER-02",
                 "SourceIP": "192.0.2.10" if i % 2 == 0 else "198.51.100.25",
                 "TenantId": "11111111-2222-4333-8444-555555555555",
                 "IncidentNumber": 9001, "Count": 1, "IsSynthetic": True} for i in range(6)]
        self.import_file(None, source=json.dumps(rows), extension=".json")

    def import_file(self, path, source=None, extension=None):
        if self.busy:
            return
        fields = self.fields.get("1.0", "end-1c")
        values = self.custom.get("1.0", "end-1c").splitlines()
        self.busy = True
        self.import_button.configure(state="disabled")
        self.progress.pack(fill="x", pady=(0, 8), before=self.preview_card)
        self.progress.start(12)
        self.status.set("Scrubbing locally and encrypting session…")

        def work():
            if source is None:
                file = Path(path)
                with file.open("rb") as stream:
                    raw = stream.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise ValueError("Export exceeds 25 MB. Split the export into smaller files.")
                encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
                content = raw.decode(encoding)
                suffix = file.suffix
            else:
                content, suffix = source, extension
            result = Scrubber(fields, values).scrub(content, suffix)
            return self.vault.save(result, is_demo=source is not None)

        future = self.executor.submit(work)

        def poll():
            if not future.done():
                self.root.after(100, poll)
                return
            self.import_button.configure(state="normal")
            self.busy = False
            self.progress.stop()
            self.progress.pack_forget()
            try:
                record = future.result()
                self.refresh()
                self.display(record)
            except Exception as error:
                self.status.set("Import failed. No new export is available.")
                # Parser errors may embed source content: never show their payload.
                if isinstance(error, (UnicodeError, ValueError)) and type(error).__module__ not in ("json.decoder",):
                    detail = str(error) if type(error) is ValueError else "Use a UTF-8 or UTF-16 export."
                else:
                    detail = "Could not process export or encrypted session. Check file format and local storage permissions."
                messagebox.showerror("Import failed", detail)
        self.root.after(100, poll)

    def load(self, _event=None):
        try:
            self.display(self.vault.load(self.session.get()))
        except Exception:
            self.record = None
            self.set_text(self.preview, "")
            self.clear_query()
            self.reset_values()
            self.update_metrics()
            self.empty_preview.place(relx=0, rely=0, relwidth=1, relheight=1)
            messagebox.showerror("Cannot open session", "This session could not be unlocked for the current Windows user, or the file is damaged.")

    def require(self, reviewed=False):
        if not self.record:
            messagebox.showinfo("Choose a session", "Import an export or select a saved session first.")
            return False
        if reviewed and not self.reviewed.get():
            messagebox.showinfo("Review first", "Review the scrubbed export and check the review box before copying or saving.")
            return False
        return True

    def copy(self, value):
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set(f"Copied {len(value):,} characters to the clipboard.")

    def copy_export(self):
        if self.require(reviewed=True):
            self.copy(self.record["sanitized"])

    def copy_package(self):
        if self.require(reviewed=True):
            self.copy(chatbot_package(self.record))

    def reset_values(self):
        self.reveal_values.set(False)
        self.value_filter.set("All")
        self.value_search.set("")
        self.refresh_values()

    def refresh_values(self, *_args):
        self.clear_value_field()
        self.values_tree.delete(*self.values_tree.get_children())
        if not self.record:
            self.value_count.set("No saved values · import an export to begin")
            self.values_empty.configure(text="No saved values yet\nOpen an export to create an encrypted session.")
            self.values_empty.place(relx=.5, rely=.5, anchor="center")
            return
        query = self.value_search.get().casefold()
        selected = self.value_filter.get()
        count = 0
        for token, value in self.record["mapping"].items():
            kind = category(token, value)
            if selected != "All" and kind != selected:
                continue
            # Search originals only when explicitly revealed.
            searchable = f"{kind} {token}" + (f" {value}" if self.reveal_values.get() else "")
            if query not in searchable.casefold():
                continue
            tags = ["alternate"] if count % 2 else []
            self.values_tree.insert("", "end", iid=token, values=(kind, value if self.reveal_values.get() else "Hidden", token), tags=tags)
            count += 1
        self.value_count.set(f"{count:,} of {len(self.record['mapping']):,} values · " + ("originals visible" if self.reveal_values.get() else "originals hidden"))
        if count:
            self.values_empty.place_forget()
        else:
            self.values_empty.configure(text="No matching values\nTry another filter or search term.")
            self.values_empty.place(relx=.5, rely=.5, anchor="center")

    def clear_value_field(self):
        self.active_value_cell = None
        self.selected_field_value.set("")
        self.selected_field_label.set("Selected field")
        self.selected_field_entry.selection_clear()
        self.copy_field_button.configure(state="disabled")

    def select_value_cell(self, event):
        tree = self.values_tree
        row = tree.identify_row(event.y)
        column = tree.identify_column(event.x)
        if tree.identify_region(event.x, event.y) != "cell" or not row or column not in ("#1", "#2", "#3"):
            return
        tree.focus(row)
        self.active_value_cell = (row, int(column[1:]) - 1)
        # Let native row selection run first, preserving Ctrl/Shift multi-select.
        self.root.after_idle(self.update_value_field)

    def update_value_field(self, _event=None):
        tree = self.values_tree
        selection = tree.selection()
        if not self.record or not selection:
            self.clear_value_field()
            return
        row, column = self.active_value_cell or (tree.focus(), 1)
        if row not in selection:
            row = tree.focus() if tree.focus() in selection else selection[-1]
        if row not in self.record["mapping"] or not tree.exists(row):
            self.clear_value_field()
            return
        self.active_value_cell = (row, column)
        names = ("Type", "Original value", "Replacement token")
        self.selected_field_label.set(names[column])
        if column == 1 and not self.reveal_values.get():
            self.selected_field_value.set("")
            self.selected_field_label.set("Original (hidden)")
            self.copy_field_button.configure(state="disabled")
            return
        value = self.record["mapping"][row]
        self.selected_field_value.set((category(row, value), value, row)[column])
        self.selected_field_entry.selection_range(0, "end")
        self.selected_field_entry.icursor(0)
        self.selected_field_entry.xview_moveto(0)
        self.copy_field_button.configure(state="normal")

    def move_value_cell(self, direction):
        if self.active_value_cell:
            row, column = self.active_value_cell
            self.active_value_cell = (row, min(2, max(0, column + direction)))
            self.update_value_field()
        return "break"

    def copy_value_field(self, _event=None):
        if self.record and self.active_value_cell:
            row, column = self.active_value_cell
            if row in self.values_tree.selection() and self.values_tree.exists(row) and row in self.record["mapping"]:
                if column != 1 or self.reveal_values.get():
                    value = self.record["mapping"][row]
                    self.copy((category(row, value), value, row)[column])
        return "break"

    def copy_originals(self, all_matching=False):
        if not self.require():
            return
        if not self.reveal_values.get():
            messagebox.showinfo("Show values first", "Enable Show original values before copying sensitive values.")
            return
        tokens = self.values_tree.get_children() if all_matching else self.values_tree.selection()
        values = list(dict.fromkeys(self.record["mapping"][token] for token in tokens))
        if values:
            self.copy("\n".join(values))

    def save_export(self):
        if not self.require(reviewed=True):
            return
        path = filedialog.asksaveasfilename(initialfile=f"scrubbed-{self.record['session_id']}{self.record['extension']}", defaultextension=self.record["extension"])
        if path:
            try:
                # A text artifact is safe to inspect; CSV spreadsheet formula evaluation is separate.
                Path(path).write_text(self.record["sanitized"], encoding="utf-8")
                self.status.set("Reviewed export saved to your selected location.")
            except OSError:
                messagebox.showerror("Save failed", "Could not write to the selected location.")

    def invalidate_query(self, _event=None):
        if self.query_input.edit_modified():
            self.set_text(self.query_output, "")
            self.query_input.edit_modified(False)
            self.update_query_controls()

    def update_query_controls(self):
        has_input = bool(self.query_input.get("1.0", "end-1c").strip())
        has_output = bool(self.query_output.get("1.0", "end-1c"))
        self.restore_button.configure(state="normal" if self.record and has_input else "disabled")
        self.copy_query_button.configure(state="normal" if has_output else "disabled")
        if has_input:
            self.query_hint.place_forget()
        else:
            self.query_hint.place(x=18, y=18)
        if has_output:
            self.restored_hint.place_forget()
        else:
            self.restored_hint.place(x=18, y=18)

    def restore_query(self):
        if self.require():
            self.set_text(self.query_output, "")
            try:
                value = restore(self.query_input.get("1.0", "end-1c"), self.record["mapping"])
                self.set_text(self.query_output, value)
                self.update_query_controls()
                self.status.set("Values restored locally. Review the query before running it in Sentinel.")
            except ValueError as error:
                messagebox.showerror("Cannot restore query", str(error))

    def copy_query(self):
        value = self.query_output.get("1.0", "end-1c")
        if value:
            self.copy(value)

    def clear_query(self):
        self.query_input.delete("1.0", "end")
        self.set_text(self.query_output, "")
        self.update_query_controls()

    def delete(self):
        if self.require() and messagebox.askyesno("Delete session?", "Delete this encrypted mapping? You will no longer be able to restore its tokens. Existing exported files and backups remain."):
            self.vault.delete(self.record["session_id"])
            self.record = None
            self.session.set("")
            self.set_text(self.preview, "")
            self.clear_query()
            self.reset_values()
            self.update_metrics()
            self.empty_preview.place(relx=0, rely=0, relwidth=1, relheight=1)
            self.refresh()
            self.status.set("Session deleted.")

    def close(self):
        screenshots = getattr(self, "screenshot_window", None)
        if screenshots and not screenshots.closed:
            screenshots.close()
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.root.update_idletasks()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
