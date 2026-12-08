"""Native context menus with the same copy boundaries as the toolbar actions."""
import tkinter as tk
from tkinter import ttk


class ContextMenus:
    def install_context_menus(self):
        pending = list(self.root.winfo_children())
        while pending:
            widget = pending.pop()
            pending.extend(widget.winfo_children())
            if isinstance(widget, tk.Text) or (isinstance(widget, ttk.Entry) and not isinstance(widget, ttk.Combobox)):
                widget.bind("<Button-3>", lambda event, w=widget: self.open_text_menu(w, event))
                widget.bind("<Shift-F10>", lambda event, w=widget: self.open_text_menu(w, event))
                widget.bind("<Menu>", lambda event, w=widget: self.open_text_menu(w, event))
                widget.bind("<<Copy>>", lambda event, w=widget: self.copy_text(w))
                widget.bind("<Control-c>", lambda event, w=widget: self.copy_text(w))
                widget.bind("<Control-C>", lambda event, w=widget: self.copy_text(w))
                widget.bind("<Control-a>", lambda event, w=widget: self.select_all_text(w))
                widget.bind("<Control-A>", lambda event, w=widget: self.select_all_text(w))
        self.values_tree.bind("<Button-3>", self.open_values_menu)
        self.values_tree.bind("<Shift-F10>", self.open_values_menu)
        self.values_tree.bind("<Menu>", self.open_values_menu)

    def text_value(self, widget, all_text=False):
        try:
            if isinstance(widget, tk.Text):
                return widget.get("1.0", "end-1c") if all_text else widget.get("sel.first", "sel.last")
            value = widget.get()
            return value if all_text else value[widget.index("sel.first"):widget.index("sel.last")]
        except tk.TclError:
            return ""

    def text_copy_allowed(self, widget):
        if widget is self.preview:
            return bool(self.record and self.reviewed.get())
        if widget is self.selected_field_entry:
            if not self.record or not self.active_value_cell:
                return False
            row, column = self.active_value_cell
            return row in self.record["mapping"] and self.values_tree.exists(row) and (column != 1 or self.reveal_values.get())
        return True

    def copy_text(self, widget, all_text=False):
        if widget is self.preview and not self.require(reviewed=True):
            return "break"
        if self.text_copy_allowed(widget):
            value = self.text_value(widget, all_text)
            if value:
                self.copy(value)
        return "break"

    def select_all_text(self, widget):
        widget.focus_set()
        if isinstance(widget, tk.Text):
            widget.tag_add("sel", "1.0", "end-1c")
        else:
            widget.selection_range(0, "end")
        return "break"

    def popup_context(self, menu, event, widget):
        previous = getattr(self, "context_menu", None)
        if previous:
            previous.destroy()
        self.context_menu = menu
        if getattr(event, "num", None) == 3:
            x, y = event.x_root, event.y_root
        else:
            x, y = widget.winfo_rootx() + 14, widget.winfo_rooty() + 30
        try:
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()
        return "break"

    def open_text_menu(self, widget, event):
        # Keep the selection intact when right-clicking a read-only text pane.
        allowed = self.text_copy_allowed(widget)
        has_selection = bool(self.text_value(widget))
        has_text = bool(self.text_value(widget, all_text=True))
        menu = tk.Menu(self.root, tearoff=False)
        menu.add_command(label="Copy", accelerator="Ctrl+C", command=lambda: self.copy_text(widget),
                         state="normal" if allowed and has_selection else "disabled")
        menu.add_command(label="Copy all", command=lambda: self.copy_text(widget, all_text=True),
                         state="normal" if allowed and has_text else "disabled")
        if str(widget.cget("state")) == "normal":
            menu.add_separator()
            menu.add_command(label="Paste", accelerator="Ctrl+V", command=lambda: widget.event_generate("<<Paste>>"))
        menu.add_separator()
        menu.add_command(label="Select all", accelerator="Ctrl+A", command=lambda: self.select_all_text(widget),
                         state="normal" if has_text else "disabled")
        if widget is self.preview and has_text and not allowed:
            menu.add_separator()
            menu.add_command(label="Confirm review to enable copying", state="disabled")
        return self.popup_context(menu, event, widget)

    def copy_table_column(self, column):
        if self.active_value_cell:
            row, _ = self.active_value_cell
            self.active_value_cell = (row, column)
            self.update_value_field()
            self.copy_value_field()

    def open_values_menu(self, event):
        tree = self.values_tree
        if getattr(event, "num", None) == 3:
            row = tree.identify_row(event.y)
            column = tree.identify_column(event.x)
            if tree.identify_region(event.x, event.y) != "cell" or not row or column not in ("#1", "#2", "#3"):
                return "break"
            if row not in tree.selection():
                tree.selection_set(row)
            tree.focus(row)
            self.active_value_cell = (row, int(column[1:]) - 1)
        elif not tree.selection():
            return "break"
        self.update_value_field()
        if not self.active_value_cell:
            return "break"
        _, column = self.active_value_cell
        visible = self.reveal_values.get()
        menu = tk.Menu(self.root, tearoff=False)
        menu.add_command(label="Copy field", accelerator="Ctrl+C", command=self.copy_value_field,
                         state="normal" if column != 1 or visible else "disabled")
        menu.add_command(label="Copy original value", command=lambda: self.copy_table_column(1),
                         state="normal" if visible else "disabled")
        menu.add_command(label="Copy replacement token", command=lambda: self.copy_table_column(2))
        menu.add_separator()
        menu.add_command(label="Copy selected originals", command=self.copy_originals,
                         state="normal" if visible else "disabled")
        if not visible:
            menu.add_separator()
            menu.add_command(label="Reveal originals to copy sensitive values", state="disabled")
        return self.popup_context(menu, event, tree)
