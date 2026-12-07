"""Run with python app.py. Uses only the Python standard library."""
import os
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from scrubber.core import DEFAULT_FIELDS, MAX_BYTES, Scrubber, restore
from scrubber.vault import Vault


class App:
    def __init__(self, root):
        self.root = root
        self.vault = Vault()
        self.record = None
        self.executor = ThreadPoolExecutor(max_workers=1)
        root.title("Sentinel Scrub — local analyst workspace")
        root.geometry("1100x820")
        root.minsize(850, 650)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TButton", padding=7)
        style.configure("TLabel", padding=3)
        frame = ttk.Frame(root, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Sentinel Scrub", font=("Segoe UI", 22, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Replace sensitive values locally. Restore them when your query is ready.").pack(anchor="w")
        ttk.Label(frame, text="Review required: detection is incomplete and does not certify policy compliance. No data is sent by this app.",
                  wraplength=1000, foreground="#8a4300").pack(anchor="w", pady=(2, 10))
        bar = ttk.Frame(frame)
        bar.pack(fill="x")
        ttk.Label(bar, text="Saved session").pack(side="left")
        self.session = tk.StringVar()
        self.sessions = ttk.Combobox(bar, textvariable=self.session, state="readonly", width=22)
        self.sessions.pack(side="left", padx=6)
        self.sessions.bind("<<ComboboxSelected>>", self.load)
        ttk.Button(bar, text="Delete session", command=self.delete).pack(side="left")
        ttk.Button(bar, text="Open local vault folder", command=lambda: os.startfile(self.vault.root)).pack(side="right")
        self.tabs = ttk.Notebook(frame)
        self.tabs.pack(fill="both", expand=True, pady=12)
        scrub = ttk.Frame(self.tabs, padding=12)
        query = ttk.Frame(self.tabs, padding=12)
        rules = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(scrub, text="1. Scrub & review")
        self.tabs.add(query, text="2. Restore query")
        self.tabs.add(rules, text="Rules")
        actions = ttk.Frame(scrub)
        actions.pack(fill="x")
        self.import_button = ttk.Button(actions, text="Choose Sentinel export…", command=self.choose)
        self.import_button.pack(side="left")
        ttk.Button(actions, text="Save reviewed export…", command=self.save_export).pack(side="left", padx=6)
        ttk.Button(actions, text="Copy reviewed export", command=self.copy_export).pack(side="left")
        ttk.Label(scrub, text="CSV, JSON, TXT or LOG · maximum 25 MB · original file is read only").pack(anchor="w")
        self.reviewed = tk.BooleanVar(value=False)
        ttk.Checkbutton(scrub, variable=self.reviewed, text="I reviewed this export for remaining sensitive data and my organization's sharing rules.").pack(anchor="w", pady=6)
        self.preview = self.textbox(scrub)
        self.preview.configure(state="disabled")
        ttk.Label(query, text="Paste the chatbot's query below. Tell it to keep every {{SCRUB_…}} token exactly as written.", wraplength=1000).pack(anchor="w")
        ttk.Label(query, text="Restoration inserts exact values. Review quoting, escaping and query behavior before running in Sentinel.", foreground="#8a4300", wraplength=1000).pack(anchor="w")
        self.query_input = self.textbox(query, height=8)
        ttk.Button(query, text="Restore using selected session", command=self.restore_query).pack(anchor="w", pady=7)
        ttk.Label(query, text="Restored query — contains sensitive data; keep inside your approved environment").pack(anchor="w")
        self.query_output = self.textbox(query, height=8)
        self.query_output.configure(state="disabled")
        self.query_input.bind("<<Modified>>", self.invalidate_query)
        qbar = ttk.Frame(query)
        qbar.pack(fill="x", pady=5)
        ttk.Button(qbar, text="Copy restored query (sensitive)", command=self.copy_query).pack(side="left")
        ttk.Button(qbar, text="Clear query panes", command=self.clear_query).pack(side="left", padx=6)
        ttk.Label(query, text="Clipboard history, cloud clipboard and other apps may retain copied data. Clear query panes when finished.", wraplength=1000).pack(anchor="w")
        ttk.Label(rules, text="Sensitive field names (comma or newline separated; exact match ignoring case, underscores and punctuation)", wraplength=1000).pack(anchor="w")
        self.fields = self.textbox(rules, height=10)
        self.fields.insert("1.0", DEFAULT_FIELDS)
        ttk.Label(rules, text="Extra sensitive values (one exact value per line; for company names, unlabeled hosts, people, project names)", wraplength=1000).pack(anchor="w", pady=(8, 0))
        self.custom = self.textbox(rules, height=5)
        ttk.Label(rules, text="Rules apply to the next import. Extra values are kept only in memory. Reimport the original to apply changed rules.", wraplength=1000).pack(anchor="w")
        ttk.Label(rules, text="Common patterns: IPs, emails, URLs/domains, GUIDs, SIDs, US phone/SSN patterns, Windows paths and common secret formats. Free-form names, addresses and unfamiliar secrets can be missed.", wraplength=1000).pack(anchor="w")
        self.status = tk.StringVar(value="Choose an export to begin. Saved mappings are encrypted for this Windows user.")
        ttk.Label(frame, textvariable=self.status, wraplength=1000).pack(anchor="w")
        self.refresh()

    def textbox(self, parent, height=15):
        container = ttk.Frame(parent)
        container.pack(fill="both", expand=True, pady=4)
        text = tk.Text(container, wrap="none", height=height, font=("Consolas", 10), undo=False)
        yscroll = ttk.Scrollbar(container, command=text.yview)
        xscroll = ttk.Scrollbar(container, command=text.xview, orient="horizontal")
        text.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        container.rowconfigure(0, weight=1)
        container.columnconfigure(0, weight=1)
        text.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        return text

    def set_text(self, widget, value):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def refresh(self):
        self.sessions["values"] = self.vault.sessions()

    def display(self, record):
        self.record = record
        self.session.set(record["session_id"])
        self.reviewed.set(False)
        self.set_text(self.preview, record["sanitized"])
        self.clear_query()
        summary = ", ".join(f"{k}: {v}" for k, v in sorted(record["counts"].items())) or "No patterns detected — review carefully"
        self.status.set(f"Session {record['session_id']} · {record['created'][:19]} UTC · {len(record['mapping'])} unique values · {summary}")

    def choose(self):
        path = filedialog.askopenfilename(filetypes=[("Sentinel exports", "*.csv *.json *.txt *.log")])
        if not path:
            return
        fields = self.fields.get("1.0", "end-1c")
        values = self.custom.get("1.0", "end-1c").splitlines()
        self.import_button.configure(state="disabled")
        self.status.set("Scrubbing locally and encrypting session…")

        def work():
            file = Path(path)
            with file.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("Export exceeds 25 MB. Split the export into smaller files.")
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                source = raw.decode("utf-16")
            else:
                source = raw.decode("utf-8-sig")
            result = Scrubber(fields, values).scrub(source, file.suffix)
            return self.vault.save(result)

        future = self.executor.submit(work)

        def poll():
            if not future.done():
                self.root.after(100, poll)
                return
            self.import_button.configure(state="normal")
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

    def copy_export(self):
        if self.require(reviewed=True):
            self.copy(self.record["sanitized"])

    def save_export(self):
        if not self.require(reviewed=True):
            return
        path = filedialog.asksaveasfilename(initialfile=f"scrubbed-{self.record['session_id']}{self.record['extension']}", defaultextension=self.record["extension"])
        if path:
            try:
                # A text artifact is safe to inspect; CSV spreadsheet formula evaluation is separate.
                Path(path).write_text(self.record["sanitized"], encoding="utf-8")
            except OSError:
                messagebox.showerror("Save failed", "Could not write to the selected location.")

    def invalidate_query(self, _event=None):
        if self.query_input.edit_modified():
            self.set_text(self.query_output, "")
            self.query_input.edit_modified(False)

    def restore_query(self):
        if self.require():
            self.set_text(self.query_output, "")
            try:
                value = restore(self.query_input.get("1.0", "end-1c"), self.record["mapping"])
                self.set_text(self.query_output, value)
            except ValueError as error:
                messagebox.showerror("Cannot restore query", str(error))

    def copy_query(self):
        value = self.query_output.get("1.0", "end-1c")
        if value:
            self.copy(value)

    def clear_query(self):
        self.query_input.delete("1.0", "end")
        self.set_text(self.query_output, "")

    def delete(self):
        if self.require() and messagebox.askyesno("Delete session?", "Delete this encrypted mapping? You will no longer be able to restore its tokens. Existing exported files and backups remain."):
            self.vault.delete(self.record["session_id"])
            self.record = None
            self.session.set("")
            self.set_text(self.preview, "")
            self.clear_query()
            self.refresh()
            self.status.set("Session deleted.")

    def close(self):
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
