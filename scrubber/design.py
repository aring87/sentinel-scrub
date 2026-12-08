"""Native desktop presentation layer. No network, browser, or extra dependencies."""
import tkinter as tk
from tkinter import ttk

BG = "#F3F0EA"
INK = "#2C2B28"
MUTED = "#706C65"
LINE = "#DCD5CA"
ACCENT = "#A54C32"
BRAND = "#39342F"
EDITOR = "#FFFEFB"
PANEL = "#FFFFFF"


class DesktopDesign:
    def label(self, parent, text="", size=10, color=INK, bold=False, bg=None, **options):
        return tk.Label(parent, text=text, bg=bg or parent.cget("bg"), fg=color,
                        font=("Segoe UI", size, "bold" if bold else "normal"), anchor="w", **options)

    def card(self, parent, padding=18):
        border = tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        body = tk.Frame(border, bg=PANEL, padx=padding, pady=padding)
        body.pack(fill="both", expand=True)
        return border, body

    def button(self, parent, text, command, primary=False, **options):
        return ttk.Button(parent, text=text, command=command,
                          style="Primary.TButton" if primary else "TButton", **options)

    def build_ui(self):
        root = self.root
        root.title("Sentinel Scrub | Analyst workspace")
        width = min(1260, root.winfo_screenwidth() - 90)
        height = min(900, root.winfo_screenheight() - 100)
        root.geometry(f"{width}x{height}")
        root.minsize(1060, 740)
        root.configure(bg=BG)
        self.brand_icon = tk.PhotoImage(width=32, height=32)
        self.brand_icon.put("#A54C32", to=(0, 0, 32, 32))
        for y in (8, 15, 22):
            self.brand_icon.put("#FFFFFF", to=(7, y, 25, y + 3))
        self.brand_icon.put("#A54C32", to=(15, 14, 26, 19))
        root.iconphoto(True, self.brand_icon)
        root.option_add("*Font", ("Segoe UI", 10))
        root.option_add("*TCombobox*Listbox.background", PANEL)
        root.option_add("*TCombobox*Listbox.foreground", INK)
        root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TButton", font=("Segoe UI", 10), padding=(14, 9), background=PANEL, foreground=INK,
                        bordercolor=LINE, lightcolor=PANEL, darkcolor=LINE, focuscolor=ACCENT)
        style.map("TButton", background=[("active", "#F2E8DE"), ("disabled", "#EFEBE5")], foreground=[("disabled", "#958D83")])
        style.configure("Primary.TButton", background=ACCENT, foreground="white", bordercolor=ACCENT,
                        lightcolor=ACCENT, darkcolor=ACCENT, font=("Segoe UI", 10, "bold"))
        style.map("Primary.TButton", background=[("active", "#853C27"), ("disabled", "#E7D7CB")], foreground=[("disabled", "#8C7666"), ("!disabled", "white")])
        style.configure("TCombobox", foreground=INK, padding=(8, 7), fieldbackground=PANEL, background=PANEL, bordercolor=LINE, arrowcolor=MUTED)
        style.map("TCombobox", fieldbackground=[("readonly", PANEL)], selectbackground=[("readonly", PANEL)], selectforeground=[("readonly", INK)])
        style.configure("TEntry", padding=8, foreground=INK, fieldbackground=PANEL, bordercolor=LINE, lightcolor=PANEL)
        style.map("TEntry", fieldbackground=[("readonly", PANEL)], foreground=[("readonly", INK)], bordercolor=[("focus", ACCENT)])
        style.configure("TCheckbutton", background=PANEL, foreground=INK, font=("Segoe UI", 10), padding=3)
        style.map("TCheckbutton", background=[("active", PANEL)])
        style.layout("Filter.TRadiobutton", style.layout("Toolbutton"))
        style.configure("Filter.TRadiobutton", background=PANEL, foreground=MUTED, padding=(9, 8),
                        font=("Segoe UI", 9), borderwidth=0, relief="flat")
        style.map("Filter.TRadiobutton", background=[("selected", "#F3E4D8"), ("active", "#F8F3EC")],
                  foreground=[("selected", ACCENT)])
        style.layout("Workspace.TNotebook.Tab", style.layout("TNotebook.Tab"))
        style.configure("Workspace.TNotebook.Tab", font=("Segoe UI", 10), padding=(20, 11),
                        background="#E9E3D9", foreground=MUTED, bordercolor=LINE, lightcolor=LINE, darkcolor=LINE)
        style.map("Workspace.TNotebook.Tab", background=[("selected", PANEL), ("active", "#F8F4EE")],
                  foreground=[("selected", INK)], padding=[("selected", (20, 11))])
        style.configure("Workspace.TNotebook", background=BG, borderwidth=0, tabmargins=0,
                        bordercolor=BG, lightcolor=BG, darkcolor=BG)
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=INK,
                        rowheight=36, borderwidth=0, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background="#F1ECE4", foreground=MUTED,
                        font=("Segoe UI", 9, "bold"), padding=(10, 12), relief="flat")
        style.map("Treeview", background=[("selected", "#F2DFCE")], foreground=[("selected", "#7D361F")])
        style.configure("Vertical.TScrollbar", background="#C9C0B3", troughcolor=BG, borderwidth=0, arrowsize=12)
        style.configure("Horizontal.TScrollbar", background="#C9C0B3", troughcolor=BG, borderwidth=0, arrowsize=12)

        shell = tk.Frame(root, bg=BG)
        shell.pack(fill="both", expand=True)
        topbar = tk.Frame(shell, bg=BG, padx=28, pady=12)
        topbar.pack(fill="x")
        mark = tk.Canvas(topbar, width=30, height=32, bg=BG, highlightthickness=0)
        mark.pack(side="left", padx=(0, 11))
        mark.create_rectangle(3, 2, 26, 29, outline=ACCENT, width=2)
        for y in (9, 15, 21):
            mark.create_line(8, y, 21, y, fill=ACCENT, width=2)
        mark.create_rectangle(12, 12, 24, 17, outline=BG, fill=BG)
        self.label(topbar, "Sentinel Scrub", 18, INK, True).pack(side="left")
        self.label(topbar, "Analyst workspace", 10, MUTED).pack(side="left", padx=18)
        self.label(topbar, "Local processing · encrypted originals", 9, MUTED).pack(side="right")
        self.button(topbar, "Scrub screenshot", self.open_screenshots).pack(side="right", padx=(0, 18))
        tk.Frame(shell, height=1, bg=LINE).pack(fill="x", padx=28)
        self.status = tk.StringVar(value="Ready when you are. Import an export or reopen a saved session.")
        statusbar = tk.Frame(shell, bg=PANEL, padx=26, pady=9)
        statusbar.pack(side="bottom", fill="x")
        self.label(statusbar, "●", 9, ACCENT).pack(side="left", padx=(0, 8))
        self.status_label = self.label(statusbar, textvariable=self.status, size=9, color=MUTED, wraplength=900)
        self.status_label.pack(side="left", fill="x", expand=True)
        workspace = tk.Frame(shell, bg=BG, padx=28, pady=12)
        workspace.pack(fill="both", expand=True)
        sessions = tk.Frame(workspace, bg=BG)
        sessions.pack(fill="x", pady=(0, 14))
        self.label(sessions, "Saved export", 8, MUTED, True).pack(side="left", padx=(0, 12))
        self.session = tk.StringVar()
        self.sessions = ttk.Combobox(sessions, textvariable=self.session, state="readonly", width=20)
        self.sessions.pack(side="left")
        self.sessions.bind("<<ComboboxSelected>>", self.load)
        self.session_hint = tk.StringVar(value="No export selected")
        self.label(sessions, textvariable=self.session_hint, size=9, color=MUTED).pack(side="left", padx=14)
        self.button(sessions, "Delete session", self.delete).pack(side="right")
        self.button(sessions, "Open vault", self.open_vault).pack(side="right", padx=8)
        self.tabs = ttk.Notebook(workspace, style="Workspace.TNotebook", takefocus=True)
        self.tabs.pack(fill="both", expand=True)
        self.pages = [tk.Frame(self.tabs, bg=BG) for _ in range(4)]
        for page, title in zip(self.pages, ("Export review", "Restore query", "Saved originals", "Detection rules")):
            self.tabs.add(page, text=title, padding=(18, 12))
        self.build_scrub(self.pages[0])
        self.build_query(self.pages[1])
        self.build_values(self.pages[2])
        self.build_rules(self.pages[3])
        self.refresh_values()
        self.show_page(0)
        root.bind("<Control-o>", lambda _e: self.choose())
        root.bind("<Control-Shift-C>", lambda _e: self.copy_package())
        self.reviewed.trace_add("write", self.update_review)
        self.refresh()
        self.update_metrics()

    def heading(self, page, eyebrow, title, description):
        heading = self.label(page, title, 20, INK, True, justify="left")
        heading.pack(anchor="w")
        copy = self.label(page, description, 10, MUTED, wraplength=860, justify="left")
        copy.pack(anchor="w", pady=(4, 14))
        page.bind("<Configure>", lambda event: (heading.configure(wraplength=max(100, event.width - 4)),
                                                copy.configure(wraplength=max(100, event.width - 4))), add="+")

    def show_page(self, index):
        self.tabs.select(index)

    def build_scrub(self, page):
        self.heading(page, "01 / SANITIZE", "Prepare your export",
                     "Open a CSV, JSON, TXT or LOG file (up to 25 MB), review it, then copy the context for your approved chatbot.")
        actions = tk.Frame(page, bg=BG)
        actions.pack(fill="x", pady=(0, 10))
        metrics = tk.Frame(actions, bg=BG)
        metrics.pack(side="right")
        self.metric_values = {}
        for key, caption in (("total", "values replaced"), ("ips", "IP addresses"), ("accounts", "accounts"), ("storage", "vault")):
            group = tk.Frame(metrics, bg=BG)
            group.pack(side="left", padx=(18, 0))
            variable = tk.StringVar(value="—")
            self.metric_values[key] = variable
            self.label(group, textvariable=variable, size=10, color=INK, bold=True).pack(side="left")
            self.label(group, caption, 9, MUTED).pack(side="left", padx=(5, 0))
        self.import_button = self.button(actions, "Open export", self.choose, primary=True)
        self.import_button.pack(side="left")
        self.button(actions, "Try sample data", self.try_sample).pack(side="left", padx=8)
        self.progress = ttk.Progressbar(page, mode="indeterminate")

        outer, body = self.card(page, 0)
        self.preview_card = outer
        outer.pack(fill="both", expand=True)
        editorbar = tk.Frame(body, bg=PANEL, padx=16, pady=10)
        editorbar.pack(fill="x")
        self.label(editorbar, "Sanitized preview", 11, INK, True).pack(side="left")
        self.preview_badge = tk.StringVar(value="AWAITING EXPORT")
        self.preview_badge_label = self.label(editorbar, textvariable=self.preview_badge, size=8, color=MUTED, bold=True)
        self.preview_badge_label.pack(side="right")
        self.preview_mode = tk.StringVar(value="Readable view")
        mode = ttk.Combobox(editorbar, textvariable=self.preview_mode, values=("Readable view", "Raw export"), width=15, state="readonly")
        mode.pack(side="right", padx=12)
        mode.bind("<<ComboboxSelected>>", self.show_preview)
        self.preview_holder = tk.Frame(body, bg=EDITOR)
        self.preview_holder.pack(fill="both", expand=True)
        self.preview = self.textbox(self.preview_holder, height=6, dark=True)
        self.preview.configure(state="disabled")
        self.empty_preview = tk.Frame(self.preview_holder, bg=EDITOR)
        self.empty_preview.place(relx=0, rely=0, relwidth=1, relheight=1)
        center = tk.Frame(self.empty_preview, bg=EDITOR)
        center.place(relx=.5, rely=.5, anchor="center")
        glyph = tk.Canvas(center, width=64, height=58, bg=EDITOR, highlightthickness=0)
        glyph.pack()
        glyph.create_rectangle(15, 8, 48, 49, outline="#A89A87", width=2)
        glyph.create_line(24, 21, 39, 21, fill="#A54C32", width=2)
        glyph.create_line(24, 29, 39, 29, fill="#A89A87", width=2)
        glyph.create_line(24, 37, 34, 37, fill="#A89A87", width=2)
        empty_title = self.label(center, "No export loaded", 15, "#332C25", True)
        empty_title.pack(anchor="center", pady=(10, 5))
        empty_copy = self.label(center, "Import a Sentinel export to replace sensitive values\nwhile keeping the context that matters.", 10, "#746B60", justify="center")
        empty_copy.pack(anchor="center")
        empty_action = self.button(center, "Choose an export", self.choose, primary=True)
        empty_action.pack(pady=(18, 0))

        def fit_empty(event):
            glyph.pack(before=empty_title) if event.height >= 220 else glyph.pack_forget()
            empty_copy.pack(after=empty_title) if event.height >= 120 else empty_copy.pack_forget()
            empty_action.pack(pady=(18, 0)) if event.height >= 280 else empty_action.pack_forget()
        self.preview_holder.bind("<Configure>", fit_empty)
        foot = tk.Frame(body, bg=PANEL, padx=14, pady=10)
        foot.pack(side="bottom", fill="x", before=self.preview_holder)
        self.reviewed = tk.BooleanVar(value=False)
        ttk.Checkbutton(foot, variable=self.reviewed, text="I reviewed this export for sensitive data and sharing policy.").pack(anchor="w")
        self.label(foot, "Detection can miss sensitive details. Review before sharing with an approved chatbot.", 8, MUTED).pack(anchor="w", padx=4, pady=(2, 0))
        handoff = tk.Frame(page, bg=BG)
        handoff.pack(side="bottom", fill="x", pady=(13, 0), before=outer)
        self.review_state = tk.StringVar(value="01  Import    →    02  Review    →    03  Share")
        self.label(handoff, textvariable=self.review_state, size=9, color=MUTED).pack(side="left")
        self.package_button = self.button(handoff, "Copy chatbot package", self.copy_package, primary=True)
        self.package_button.pack(side="right")
        self.save_export_button = self.button(handoff, "Save export", self.save_export)
        self.save_export_button.pack(side="right", padx=8)
        self.copy_export_button = self.button(handoff, "Copy export", self.copy_export)
        self.copy_export_button.pack(side="right")

    def build_query(self, page):
        self.heading(page, "02 / RESTORE", "Restore a query",
                     "Paste a tokenized query. Restore its real values locally, then review it before running in Sentinel.")
        columns = tk.Frame(page, bg=BG)
        columns.pack(fill="both", expand=True)
        columns.columnconfigure(0, weight=1, uniform="query")
        columns.columnconfigure(1, weight=1, uniform="query")
        columns.rowconfigure(0, weight=1)
        for i, (title, subtitle) in enumerate((("01  Chatbot query", "Keep every {{SCRUB_…}} token exactly as written."),
                                             ("02  Restored query", "Sensitive values · use in your approved environment."))):
            outer, body = self.card(columns, 0)
            outer.grid(row=0, column=i, sticky="nsew", padx=(0, 7) if i == 0 else (7, 0))
            head = tk.Frame(body, bg=PANEL, padx=15, pady=14)
            head.pack(fill="x")
            self.label(head, title, 12, INK, True).pack(anchor="w")
            self.label(head, subtitle, 9, MUTED, wraplength=360, justify="left").pack(anchor="w", pady=(5, 0))
            editor = self.textbox(body, height=8, dark=True, wrap="word")
            if i == 0:
                self.query_input = editor
                self.query_input.bind("<<Modified>>", self.invalidate_query)
                self.query_hint = self.label(editor, "Paste the chatbot's query here.\nKeep replacement tokens unchanged.", 10, MUTED, bg=EDITOR, justify="left")
                self.query_hint.place(x=18, y=18)
                self.query_hint.bind("<Button-1>", lambda _e: self.query_input.focus_set())
                self.query_hint.bind("<Button-3>", lambda e: self.open_text_menu(self.query_input, e))
            else:
                self.query_output = editor
                self.query_output.configure(state="disabled")
                self.restored_hint = self.label(editor, "Restored values will appear here.\nReview the query before running it.", 10, MUTED, bg=EDITOR, justify="left")
                self.restored_hint.place(x=18, y=18)
                self.restored_hint.bind("<Button-3>", lambda e: self.open_text_menu(self.query_output, e))
        controls = tk.Frame(page, bg=BG)
        controls.pack(fill="x", pady=16)
        self.restore_button = self.button(controls, "Restore query", self.restore_query, primary=True, state="disabled")
        self.restore_button.pack(side="left")
        self.button(controls, "Clear panes", self.clear_query).pack(side="left", padx=8)
        self.copy_query_button = self.button(controls, "Copy restored query", self.copy_query, state="disabled")
        self.copy_query_button.pack(side="right")
        note = self.notice(page, "REVIEW BEFORE RUNNING", "Restoration inserts exact text. Check quotes, escaping and query behavior. Clipboard history can retain sensitive values.")
        note.pack_configure(side="bottom", before=columns)
        controls.pack_configure(side="bottom", before=columns)

    def build_values(self, page):
        self.heading(page, "03 / LOCAL VAULT", "Saved originals",
                     "Find an IP or account. Right-click a cell to copy it, or select part of its value in the field below.")
        outer, body = self.card(page, 0)
        outer.pack(fill="both", expand=True)
        self.reveal_values = tk.BooleanVar(value=False)
        filters = tk.Frame(body, bg=PANEL, padx=16, pady=12)
        filters.pack(fill="x")
        self.value_filter = tk.StringVar(value="All")
        for kind in ("All", "IPs", "Accounts", "Hosts", "Other"):
            ttk.Radiobutton(filters, text=kind, value=kind, variable=self.value_filter, style="Filter.TRadiobutton",
                            command=self.refresh_values).pack(side="left", padx=(0, 3))
        self.label(filters, "Search", 9, MUTED).pack(side="left", padx=(18, 8))
        self.value_search = tk.StringVar()
        ttk.Checkbutton(filters, text="Reveal originals", variable=self.reveal_values, command=self.toggle_originals).pack(side="right", padx=(12, 0))
        ttk.Entry(filters, textvariable=self.value_search).pack(side="left", fill="x", expand=True)
        self.value_search.trace_add("write", self.refresh_values)
        table = tk.Frame(body, bg=PANEL)
        table.pack(fill="both", expand=True)
        self.values_tree = ttk.Treeview(table, columns=("category", "original", "token"), show="headings", selectmode="extended")
        for key, name, width in (("category", "Type", 95), ("original", "Original value", 295), ("token", "Replacement token", 370)):
            self.values_tree.heading(key, text=name, anchor="w")
            self.values_tree.column(key, width=width, minwidth=80)
        self.values_tree.tag_configure("alternate", background="#FAF7F1")
        self.values_tree.tag_configure("hidden", foreground="#8C857B")
        self.active_value_cell = None
        self.values_tree.bind("<Button-1>", self.select_value_cell)
        self.values_tree.bind("<<TreeviewSelect>>", self.update_value_field)
        self.values_tree.bind("<Control-c>", self.copy_value_field)
        self.values_tree.bind("<Control-C>", self.copy_value_field)
        self.values_tree.bind("<Left>", lambda event: self.move_value_cell(-1))
        self.values_tree.bind("<Right>", lambda event: self.move_value_cell(1))
        y = ttk.Scrollbar(table, command=self.values_tree.yview)
        x = ttk.Scrollbar(table, command=self.values_tree.xview, orient="horizontal")
        self.values_tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        table.rowconfigure(0, weight=1)
        table.columnconfigure(0, weight=1)
        self.values_tree.grid(row=0, column=0, sticky="nsew")
        self.values_empty = self.label(table, "No saved values yet\nOpen an export to create an encrypted session.", 11, MUTED, bg=PANEL, justify="center")
        self.values_empty.place(relx=.5, rely=.5, anchor="center")
        y.grid(row=0, column=1, sticky="ns")
        x.grid(row=1, column=0, sticky="ew")
        footer = tk.Frame(body, bg=PANEL, padx=16, pady=8)
        footer.pack(side="bottom", fill="x", before=table)
        detail = tk.Frame(body, bg=PANEL, padx=16, pady=8)
        detail.pack(side="bottom", fill="x", before=table)
        self.selected_field_label = tk.StringVar(value="Selected field")
        self.label(detail, textvariable=self.selected_field_label, size=9, color=MUTED, width=18).pack(side="left")
        self.selected_field_value = tk.StringVar()
        self.copy_field_button = self.button(detail, "Copy field", self.copy_value_field, primary=True, state="disabled")
        self.copy_field_button.pack(side="right", padx=(10, 0))
        self.selected_field_entry = ttk.Entry(detail, textvariable=self.selected_field_value, state="readonly", exportselection=False)
        self.selected_field_entry.pack(side="left", fill="x", expand=True)
        self.value_count = tk.StringVar(value="No saved values")
        self.label(footer, textvariable=self.value_count, size=9, color=MUTED).pack(side="left")
        self.button(footer, "Copy matching originals", lambda: self.copy_originals(all_matching=True)).pack(side="right")
        self.button(footer, "Copy selected originals", self.copy_originals).pack(side="right", padx=8)
        note = self.label(page, "Original values stay in this app. Clipboard history may retain copied sensitive values.", 9, MUTED)
        note.pack(side="bottom", anchor="w", pady=(12, 0), before=outer)

    def build_rules(self, page):
        from scrubber.core import DEFAULT_FIELDS
        self.heading(page, "04 / DETECTION", "Detection rules",
                     "Combine built-in detection with company-specific fields and terms. Changes apply to your next import.")
        columns = tk.Frame(page, bg=BG)
        columns.pack(fill="both", expand=True)
        columns.columnconfigure(0, weight=3, uniform="rules")
        columns.columnconfigure(1, weight=2, uniform="rules")
        columns.rowconfigure(0, weight=1)
        for i, (title, description) in enumerate((("Sensitive field names", "Comma or newline separated. Matched without case or punctuation."),
                                                 ("Company-specific values", "One exact value per line. Add names, projects and unlabeled hosts."))):
            outer, body = self.card(columns, 0)
            outer.grid(row=0, column=i, sticky="nsew", padx=(0, 7) if i == 0 else (7, 0))
            header = tk.Frame(body, bg=PANEL, padx=16, pady=16)
            header.pack(fill="x")
            self.label(header, title, 12, INK, True).pack(anchor="w")
            self.label(header, description, 9, MUTED, wraplength=330, justify="left").pack(anchor="w", pady=(6, 0))
            editor = self.textbox(body, height=8, wrap="word")
            if i == 0:
                self.fields = editor
                self.fields.insert("1.0", DEFAULT_FIELDS)
            else:
                self.custom = editor
        patterns_title = self.label(page, "BUILT-IN PATTERNS", 8, MUTED, True)
        patterns_title.pack(anchor="w", pady=(17, 8))
        patterns = self.label(page, "IP addresses   /   Emails & domains   /   IDs & SIDs   /   Paths   /   Common secrets   /   US phone & SSN patterns", 9, ACCENT, wraplength=760)
        patterns.pack(anchor="w")
        note = self.notice(page, "REVIEW IS PART OF THE WORKFLOW", "Free-form names, addresses and unfamiliar secrets can be missed. Rules stay in memory for this run; reimport to apply changes.")
        note.pack_configure(side="bottom", before=columns)
        patterns.pack_configure(side="bottom", before=columns)
        patterns_title.pack_configure(side="bottom", before=columns)

    def notice(self, parent, title, message):
        box = tk.Frame(parent, bg="#EEE7DB", padx=14, pady=10)
        box.pack(fill="x", pady=(12, 0))
        self.label(box, title, 8, "#785641", True).pack(anchor="w")
        copy = self.label(box, message, 9, "#706152", wraplength=860, justify="left")
        copy.pack(anchor="w", pady=(3, 0))
        box.bind("<Configure>", lambda event: copy.configure(wraplength=max(100, event.width - 30)))
        return box

    def textbox(self, parent, height=15, dark=False, wrap="none"):
        bg = EDITOR if dark else PANEL
        container = tk.Frame(parent, bg=bg)
        container.pack(fill="both", expand=True)
        text = tk.Text(container, wrap=wrap, height=height, font=("Consolas", 10), undo=False, exportselection=False,
                       bg=bg, fg="#35312D" if dark else INK, insertbackground="#A54C32" if dark else ACCENT,
                       relief="flat", bd=0, padx=18, pady=16, selectbackground="#E7CBB5" if dark else "#E7CBB5",
                       selectforeground=INK, highlightthickness=1,
                       highlightbackground=bg, highlightcolor="#A54C32", spacing1=2, spacing3=2)
        text.tag_configure("token", foreground=ACCENT)
        text.tag_configure("token", background="#F8ECE3")
        text.grid(row=0, column=0, sticky="nsew")
        y = ttk.Scrollbar(container, command=text.yview)
        y.grid(row=0, column=1, sticky="ns")
        text.configure(yscrollcommand=y.set)
        if wrap == "none":
            x = ttk.Scrollbar(container, command=text.xview, orient="horizontal")
            x.grid(row=1, column=0, sticky="ew")
            text.configure(xscrollcommand=x.set)
        container.rowconfigure(0, weight=1)
        container.columnconfigure(0, weight=1)
        return text

    def update_metrics(self):
        from scrubber.context import category
        mapping = self.record["mapping"] if self.record else {}
        self.metric_values["total"].set(f"{len(mapping):,}" if self.record else "—")
        for key, kind in (("ips", "IPs"), ("accounts", "Accounts")):
            self.metric_values[key].set(str(sum(category(t, v) == kind for t, v in mapping.items())) if self.record else "—")
        self.metric_values["storage"].set("Encrypted" if self.record else "Local")
        self.session_hint.set((("SAMPLE · " if self.record.get("is_demo") else "") + self.record["extension"].lstrip(".").upper() + " export") if self.record else "No export selected")
        self.update_review()

    def update_review(self, *_args):
        ready = bool(self.record and self.reviewed.get())
        for button in (self.package_button, self.copy_export_button, self.save_export_button):
            button.configure(state="normal" if ready else "disabled")
        self.preview_badge.set("REVIEWED BY ANALYST" if ready else "REVIEW REQUIRED" if self.record else "AWAITING EXPORT")
        self.preview_badge_label.configure(fg="#397051" if ready else ACCENT if self.record else MUTED)
        self.review_state.set("Review complete · ready for your approved chatbot" if ready else
                              "02  Review the preview, then confirm below" if self.record else "01  Import    →    02  Review    →    03  Share")

    def toggle_originals(self):
        if not self.reveal_values.get():
            self.value_search.set("")
        self.refresh_values()
