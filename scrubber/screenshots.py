"""Optional, offline image redaction with local Windows OCR and manual masks."""
from __future__ import annotations

import base64
import bisect
import difflib
import io
import json
import math
import os
import re
import subprocess
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from scrubber.core import DEFAULT_FIELDS, MAX_BYTES, Scrubber, normalized

MAX_PIXELS = 20_000_000

# Screenshots cannot safely parse JSON cell contents the way CSV exports can.
# Preserve only recognized context columns in a detected table. Unknown and
# structured-data columns are covered in full, rather than trusting cell OCR.
TABLE_CONTEXT_FIELDS = (
    "TimeGenerated", "Timestamp", "AppDisplayName", "ClientAppUsed", "ResultType",
    "ResultDescription", "ConditionalAccessStatus", "AuthenticationRequirement", "RiskLevelDuringSignIn",
    "RiskLevel", "Activity", "EventID", "Type", "Count", "Severity", "ActionType", "Protocol",
    "OperationName", "OperationNameValue", "Category", "CategoryValue", "Result", "ResultStatus",
    "LoggedByService", "OfficeWorkload", "Status", "Classification", "LogonType", "LogonTypeName",
    "SourcePort", "DestinationPort", "LocalPort", "RemotePort", "SentBytes", "ReceivedBytes",
)
TABLE_PRIVATE_CONTAINERS = (
    "InitiatedBy", "TargetResources", "Entities", "ExtendedProperties", "AdditionalFields",
    "AdditionalDetails", "DeviceDetail", "LocationDetails", "Claims_d", "Properties_d",
    "Parameters", "Actor", "Owner", "CorrelationId", "Identity", "Details", "Message", "Description",
)


def read_image(path):
    from PIL import Image, ImageOps
    if Path(path).stat().st_size > MAX_BYTES:
        raise ValueError("Choose an image smaller than 25 MB.")
    with Image.open(path) as source:
        if source.width * source.height > MAX_PIXELS:
            raise ValueError("Choose an image with fewer than 20 million pixels.")
        image = ImageOps.exif_transpose(source).convert("RGBA")
        # Composite transparency and discard metadata and additional frames.
        background = Image.new("RGBA", image.size, "white")
        background.alpha_composite(image)
        result = background.convert("RGB")
        result.info.clear()
        return result


def render_masks(image, boxes):
    from PIL import Image, ImageDraw
    # Fresh pixels only: no EXIF, original image payload, or hidden layers.
    output = Image.new("RGB", image.size, "white")
    output.paste(image.convert("RGB"))
    draw = ImageDraw.Draw(output)
    for x1, y1, x2, y2 in boxes:
        draw.rectangle((math.floor(x1), math.floor(y1), math.ceil(x2), math.ceil(y2)), fill="black")
    return output


def _recognize_once(image):
    if os.name != "nt":
        raise RuntimeError("Automatic screenshot detection requires Windows OCR.")
    if max(image.size) > 10000:
        raise ValueError("Image exceeds the 10,000-pixel OCR limit. Crop it first or mask it manually.")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    request = json.dumps({"png": base64.b64encode(buffer.getvalue()).decode("ascii")})
    executable = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = Path(__file__).with_name("windows_ocr.ps1").read_text(encoding="utf-8")
    result = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-Command", command],
                            input=request, encoding="utf-8", capture_output=True, timeout=90,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode:
        # Do not surface stderr: native/parser failures may contain recognized text.
        raise RuntimeError("Windows OCR could not read this image. Use manual masks or check that an OCR language is installed.")
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise RuntimeError("Windows OCR returned an unreadable response. Manual masking is still available.") from None


def recognize(image):
    """Combine original-color OCR with enlarged, cleaned text recognition."""
    from PIL import Image
    original = _recognize_once(image)
    scale = min(3.0, 10000 / max(image.size), math.sqrt(24_000_000 / (image.width * image.height)))
    width, height = max(1, round(image.width * scale)), max(1, round(image.height * scale))
    # Red-channel thresholding removes many red spellcheck underlines and light
    # grid lines. Original-color OCR is retained for colored text this removes.
    clean = image.convert("RGB").getchannel("R").point(lambda p: 0 if p < 155 else 255).convert("RGB")
    enhanced = _recognize_once(clean.resize((width, height), Image.Resampling.LANCZOS))
    sx, sy = width / image.width, height / image.height
    for line in enhanced.get("lines", []):
        for word in line.get("words", []):
            for key in ("x", "width"):
                word[key] /= sx
            for key in ("y", "height"):
                word[key] /= sy
    return {"lines": original.get("lines", []) + enhanced.get("lines", []), "language": original.get("language"), "passes": 2}


def label_key(value):
    return normalized(value).translate(str.maketrans({"l": "i", "1": "i", "0": "o"}))


def table_column_masks(image, recognized, fields, custom_values=None):
    """Infer ruled table columns, then mask bodies below sensitive headers.

    This uses original grid pixels, not OCR's often fragmented row grouping.
    Require multiple grid rows/columns and a convincing header row before using
    any column inference. Unruled tables still use ordinary word detection.
    """
    image = image.convert("RGB")
    width, height = image.size
    vertical, horizontal = [0] * width, [0] * height
    black_vertical = [0] * width
    vertical_run, longest_vertical = [0] * width, [0] * width
    longest_horizontal = [0] * height
    horizontal_run = 0
    pixels = image.get_flattened_data() if hasattr(image, "get_flattened_data") else image.getdata()
    for i, (r, g, b) in enumerate(pixels):
        x, y = i % width, i // width
        if x == 0:
            horizontal_run = 0
        if max(r, g, b) <= 12:
            black_vertical[x] += 1
        if 170 <= r <= 235 and max(r, g, b) - min(r, g, b) <= 8:
            vertical[x] += 1
            horizontal[y] += 1
            vertical_run[x] += 1
            horizontal_run += 1
            longest_vertical[x] = max(longest_vertical[x], vertical_run[x])
            longest_horizontal[y] = max(longest_horizontal[y], horizontal_run)
        else:
            vertical_run[x] = 0
            horizontal_run = 0

    def lines(counts, runs, threshold, minimum_run):
        groups = []
        for i, count in enumerate(counts):
            if count >= threshold and runs[i] >= minimum_run:
                if groups and i == groups[-1][-1] + 1:
                    groups[-1].append(i)
                else:
                    groups.append([i])
        return [round(sum(group) / len(group)) for group in groups]

    xs = lines(vertical, longest_vertical, height * .38, min(80, max(20, height * .1)))
    ys = lines(horizontal, longest_horizontal, width * .38, min(150, max(60, width * .1)))
    if len(xs) < 4 or len(ys) < 4:
        return []
    # Existing solid masks can erase grid borders. Their vertical edges still
    # separate neighboring columns, so rerunning detection must retain them.
    black_groups = []
    for x, count in enumerate(black_vertical):
        if count >= (ys[-1] - ys[0]) * .85:
            if black_groups and x == black_groups[-1][-1] + 1:
                black_groups[-1].append(x)
            else:
                black_groups.append([x])
    for group in black_groups:
        if len(group) >= 8:
            for edge in (group[0], min(width - 1, group[-1] + 1)):
                if not any(abs(edge - existing) <= 3 for existing in xs):
                    xs.append(edge)
    xs.sort()
    # Screen captures often cut through the final column, removing its right
    # border. Keep that visible column in the layout instead of dropping it.
    if xs[0] > 3:
        xs.insert(0, 0)
    if xs[-1] < width - 3:
        xs.append(width - 1)
    sensitive = {label_key(field) for field in fields} | {label_key(field) for field in TABLE_PRIVATE_CONTAINERS}
    contexts = {label_key(field) for field in TABLE_CONTEXT_FIELDS} - sensitive
    known = sorted(sensitive | contexts)

    def match_header(text):
        key = label_key(text)
        if key == "apdid":  # Common OCR rendering of AppId.
            key = "appid"
        if key in known:
            return key
        if len(key) < 7:
            return None
        best = difflib.get_close_matches(key, known, n=1, cutoff=.82)
        return best[0] if best else None

    rows = {}
    for line in recognized.get("lines", []):
        for word in line.get("words", []):
            key = match_header(word["text"])
            if not key:
                continue
            x = word["x"] + word["width"] / 2
            y = word["y"] + word["height"] / 2
            row = bisect.bisect_right(ys, y) - 1
            col = bisect.bisect_right(xs, x) - 1
            if 0 <= row < len(ys) - 1 and 0 <= col < len(xs) - 1 and 8 <= ys[row + 1] - ys[row] <= 65:
                rows.setdefault(row, {}).setdefault(col, set()).add(key)
    candidates = [(row, cols) for row, cols in rows.items() if len(cols) >= 4 and sum(bool(keys & sensitive) for keys in cols.values()) >= 1]
    if not candidates:
        return []
    row, columns = max(candidates, key=lambda item: len(item[1]))
    pitches = sorted(b - a for a, b in zip(ys, ys[1:]) if 8 <= b - a <= 65)
    pitch = pitches[len(pitches) // 2] if pitches else 16
    # The last visible row may be cut off before its closing grid line.
    top, bottom = ys[row + 1] + 1, min(height - 1, ys[-1] + pitch)
    if bottom <= top:
        return []
    # Even a normally useful context column is protected if OCR detects a
    # sensitive value in it. This avoids keeping emails embedded in Activity.
    promoted = set()
    detector = Scrubber(custom_values=custom_values)
    for line in recognized.get("lines", []):
        for word in line.get("words", []):
            y = word["y"] + word["height"] / 2
            if not top <= y <= bottom:
                continue
            col = bisect.bisect_right(xs, word["x"] + word["width"] / 2) - 1
            if 0 <= col < len(xs) - 1 and detector.text(word["text"]) != word["text"]:
                promoted.add(col)
    return [(max(0, xs[col]), top, min(width - 1, xs[col + 1]), bottom)
            for col in range(len(xs) - 1)
            if col in promoted or not columns.get(col) or not columns[col].issubset(contexts)]


def detect_boxes(image, recognized, fields=DEFAULT_FIELDS, custom_values=None):
    """Map sensitive text spans back to OCR word rectangles in source pixels."""
    scrubber = Scrubber(fields, custom_values)
    # OCR often confuses I/l/1 in labels such as TenantId and SourceIP. Compare
    # label spellings conservatively; never alter recognized values or pixels.
    sensitive_labels = {label_key(field) for field in scrubber.fields}
    boxes = table_column_masks(image, recognized, scrubber.fields, custom_values)
    for line in recognized.get("lines", []):
        words = line.get("words", [])
        cursor = 0
        spans = []
        for word in words:
            text = word["text"]
            spans.append((cursor, cursor + len(text), word))
            cursor += len(text) + 1
        text = " ".join(word["text"] for word in words)
        scrubber.text(text)
        # Include values seen on earlier lines as well as newly found values.
        sensitive = [value for value in scrubber.mapping.values() if value in text]
        label = re.match(r"^(.{1,60}?)\s*[:=]\s*(.+)$", text)
        if label and (scrubber.sensitive(label.group(1)) or label_key(label.group(1)) in sensitive_labels):
            sensitive.append(label.group(2))
        matches = []
        for value in sensitive:
            matches.extend((m.start(), m.end()) for m in re.finditer(re.escape(value), text))
        for start, end, word in spans:
            if any(a < end and b > start for a, b in matches):
                x, y, width, height = (float(word[k]) for k in ("x", "y", "width", "height"))
                box = (max(0, math.floor(x) - 4), max(0, math.floor(y) - 4),
                       min(image.width - 1, math.ceil(x + width) + 4), min(image.height - 1, math.ceil(y + height) + 4))
                if box not in boxes and not any(a <= box[0] and b <= box[1] and c >= box[2] and d >= box[3] for a, b, c, d in boxes):
                    boxes.append(box)
    return boxes


class ScreenshotWindow:
    def __init__(self, app):
        from PIL import ImageTk
        self.app, self.ImageTk = app, ImageTk
        self.image = None
        self.boxes = []
        self.source_path = None
        self.busy = False
        self.closed = False
        self.executor = ThreadPoolExecutor(max_workers=1)
        self.window = tk.Toplevel(app.root)
        self.window.title("Sentinel Scrub | Screenshot review — Conservative tables")
        self.window.geometry("1100x800")
        self.window.minsize(900, 650)
        self.window.configure(bg="#F3F0EA")
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        body = tk.Frame(self.window, bg="#F3F0EA", padx=20, pady=16)
        body.pack(fill="both", expand=True)
        app.label(body, "Scrub a screenshot", 21, bold=True).pack(anchor="w")
        app.label(body, "Unknown and nested table columns are covered in full. Review the image and drag over anything missed.", color="#706C65").pack(anchor="w", pady=(4, 12))
        toolbar = tk.Frame(body, bg="#F3F0EA")
        toolbar.pack(fill="x")
        self.open_button = app.button(toolbar, "Open image", self.open_image)
        self.open_button.pack(side="left")
        self.capture_button = app.button(toolbar, "Capture area", self.capture)
        self.capture_button.pack(side="left", padx=6)
        self.detect_button = app.button(toolbar, "Detect sensitive text", self.detect, primary=True, state="disabled")
        self.detect_button.pack(side="left")
        self.undo_button = app.button(toolbar, "Undo mask", self.undo, state="disabled")
        self.undo_button.pack(side="left", padx=6)
        self.clear_button = app.button(toolbar, "Clear masks", self.clear, state="disabled")
        self.clear_button.pack(side="left")
        self.zoom = tk.StringVar(value="Fit")
        zoom = ttk.Combobox(toolbar, textvariable=self.zoom, values=("Fit", "100%", "200%"), width=7, state="readonly")
        zoom.pack(side="right")
        zoom.bind("<<ComboboxSelected>>", self.repaint)
        self.use_saved = tk.BooleanVar(value=True)
        ttk.Checkbutton(body, text="Include current rules and the selected session's saved values in detection", variable=self.use_saved).pack(anchor="w", pady=(8, 8))
        footer = tk.Frame(body, bg="#F3F0EA")
        footer.pack(side="bottom", fill="x", pady=(10, 0))
        self.reviewed = tk.BooleanVar(value=False)
        self.review_check = ttk.Checkbutton(footer, text="I reviewed the entire image for remaining sensitive information.", variable=self.reviewed, command=self.update_controls)
        self.review_check.pack(anchor="w")
        app.label(footer, "OCR can miss text. Check names, avatars, diagrams and background windows before sharing.", size=9, color="#706C65").pack(anchor="w", pady=(4, 6))
        self.save_button = app.button(footer, "Save reviewed PNG", self.save, primary=True, state="disabled")
        self.save_button.pack(side="right")
        self.status = tk.StringVar(value="Open a screenshot or capture an area of your main screen. No images are uploaded.")
        self.status_label = app.label(footer, textvariable=self.status, size=9, color="#706C65", wraplength=680, justify="left")
        self.status_label.pack(side="left", fill="x", expand=True)
        holder = tk.Frame(body, bg="#DDD7CD", highlightthickness=1, highlightbackground="#D0C6B7")
        holder.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(holder, bg="#E8E2D8", highlightthickness=0, cursor="crosshair")
        self.canvas.grid(row=0, column=0, sticky="nsew")
        x = ttk.Scrollbar(holder, orient="horizontal", command=self.canvas.xview)
        y = ttk.Scrollbar(holder, command=self.canvas.yview)
        x.grid(row=1, column=0, sticky="ew")
        y.grid(row=0, column=1, sticky="ns")
        self.canvas.configure(xscrollcommand=x.set, yscrollcommand=y.set)
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)
        self.scale = 1.0
        self.offset = (0, 0)
        self.drag_start = None
        self.draft = None
        self.canvas.bind("<Configure>", self.repaint)
        self.canvas.bind("<ButtonPress-1>", self.start_mask)
        self.canvas.bind("<B1-Motion>", self.drag_mask)
        self.canvas.bind("<ButtonRelease-1>", self.finish_mask)
        self.update_controls()

    def load(self, image, source_path=None):
        self.image = image
        self.source_path = Path(source_path).resolve() if source_path else None
        self.boxes = []
        self.reviewed.set(False)
        self.zoom.set("Fit")
        self.canvas.xview_moveto(0)
        self.canvas.yview_moveto(0)
        self.status.set(f"{image.width:,} × {image.height:,} pixels · run detection, then review and add masks as needed.")
        self.repaint()
        self.update_controls()

    def open_image(self):
        if self.busy:
            return
        path = filedialog.askopenfilename(parent=self.window, filetypes=[("Screenshots", "*.png *.jpg *.jpeg *.bmp")])
        if path:
            try:
                self.load(read_image(path), path)
            except Exception as error:
                messagebox.showerror("Cannot open image", str(error) if type(error) is ValueError else "Choose a readable PNG, JPG or BMP image.", parent=self.window)

    def repaint(self, _event=None):
        if self.closed:
            return
        canvas = self.canvas
        if not self.image:
            canvas.delete("all")
            canvas.create_text(canvas.winfo_width() // 2, canvas.winfo_height() // 2,
                               text="Open a screenshot or capture an area\nSensitive text stays on this computer.",
                               font=("Segoe UI", 14), fill="#706C65", justify="center")
            return
        if self.zoom.get() == "Fit":
            self.scale = min(max(1, canvas.winfo_width() - 24) / self.image.width,
                             max(1, canvas.winfo_height() - 24) / self.image.height, 1)
        else:
            self.scale = 2 if self.zoom.get() == "200%" else 1
        width, height = max(1, round(self.image.width * self.scale)), max(1, round(self.image.height * self.scale))
        rendered = render_masks(self.image, self.boxes)
        self.photo = self.ImageTk.PhotoImage(rendered.resize((width, height)))
        self.offset = (max(12, (canvas.winfo_width() - width) // 2), max(12, (canvas.winfo_height() - height) // 2))
        canvas.delete("all")
        canvas.create_image(*self.offset, anchor="nw", image=self.photo)
        canvas.configure(scrollregion=(0, 0, max(canvas.winfo_width(), width + 24), max(canvas.winfo_height(), height + 24)))

    def source_point(self, event):
        return (min(self.image.width - 1, max(0, (self.canvas.canvasx(event.x) - self.offset[0]) / self.scale)),
                min(self.image.height - 1, max(0, (self.canvas.canvasy(event.y) - self.offset[1]) / self.scale)))

    def start_mask(self, event):
        if self.image and not self.busy:
            self.drag_start = self.source_point(event)
            x, y = self.canvas.canvasx(event.x), self.canvas.canvasy(event.y)
            self.draft = self.canvas.create_rectangle(x, y, x, y, outline="#A54C32", width=2, dash=(4, 3))

    def drag_mask(self, event):
        if self.drag_start and self.draft:
            x, y = self.drag_start
            self.canvas.coords(self.draft, x * self.scale + self.offset[0], y * self.scale + self.offset[1],
                               self.canvas.canvasx(event.x), self.canvas.canvasy(event.y))

    def finish_mask(self, event):
        if not self.drag_start:
            return
        x1, y1 = self.drag_start
        x2, y2 = self.source_point(event)
        self.drag_start = None
        self.draft = None
        if abs(x2 - x1) >= 2 and abs(y2 - y1) >= 2:
            self.boxes.append((math.floor(min(x1, x2)), math.floor(min(y1, y2)), math.ceil(max(x1, x2)), math.ceil(max(y1, y2))))
            self.reviewed.set(False)
            self.status.set(f"{len(self.boxes)} solid masks · check the full image before saving.")
        self.repaint()
        self.update_controls()

    def undo(self):
        if self.boxes and not self.busy:
            self.boxes.pop()
            self.changed()

    def clear(self):
        if not self.busy:
            self.boxes.clear()
            self.changed()

    def changed(self):
        self.reviewed.set(False)
        self.status.set(f"{len(self.boxes)} solid masks · review required after every change.")
        self.repaint()
        self.update_controls()

    def update_controls(self):
        available = self.image is not None and not self.busy
        self.review_check.configure(state="normal" if available else "disabled")
        self.detect_button.configure(state="normal" if available else "disabled")
        for button in (self.open_button, self.capture_button):
            button.configure(state="disabled" if self.busy else "normal")
        for button in (self.undo_button, self.clear_button):
            button.configure(state="normal" if available and self.boxes else "disabled")
        self.save_button.configure(state="normal" if available and self.reviewed.get() else "disabled")

    def detect(self):
        if not self.image or self.busy:
            return
        fields = self.app.fields.get("1.0", "end-1c") if self.use_saved.get() else DEFAULT_FIELDS
        custom = self.app.custom.get("1.0", "end-1c").splitlines() if self.use_saved.get() else []
        if self.use_saved.get() and self.app.record:
            custom.extend(self.app.record["mapping"].values())
        self.busy = True
        self.reviewed.set(False)
        self.status.set("Reading image text locally with Windows OCR…")
        self.update_controls()
        image = self.image.copy()
        future = self.executor.submit(lambda: detect_boxes(image, recognize(image), fields, custom))

        def poll():
            if self.closed:
                return
            if not future.done():
                self.window.after(100, poll)
                return
            self.busy = False
            try:
                boxes = future.result()
                for box in boxes:
                    if box not in self.boxes:
                        self.boxes.append(box)
                self.repaint()
                self.status.set(f"Detection added {len(boxes)} candidate masks. Review at 100% zoom and draw masks over anything missed.")
            except Exception as error:
                self.status.set("Automatic detection unavailable. You can still draw solid masks manually.")
                detail = str(error) if type(error) in (RuntimeError, ValueError) else "Local detection did not finish. Try a smaller image or use manual masks."
                messagebox.showerror("Detection unavailable", detail, parent=self.window)
            self.update_controls()
        self.window.after(100, poll)

    def save(self):
        if not self.image or self.busy or not self.reviewed.get():
            return
        path = filedialog.asksaveasfilename(parent=self.window, initialfile="scrubbed-screenshot.png", defaultextension=".png", filetypes=[("Flattened PNG", "*.png")])
        if path:
            if self.source_path and Path(path).resolve() == self.source_path:
                messagebox.showinfo("Choose a new file", "Save the scrubbed image under a different name to preserve your original.", parent=self.window)
                return
            try:
                render_masks(self.image, self.boxes).save(path, format="PNG")
                self.status.set(f"Saved a flattened PNG with {len(self.boxes)} solid masks. Original pixels under masks are not included.")
            except OSError:
                messagebox.showerror("Save failed", "Could not save the PNG to that location.", parent=self.window)

    def capture(self):
        if self.busy:
            return
        self.window.withdraw()
        self.app.root.withdraw()
        self.window.after(300, self.capture_overlay)

    def capture_overlay(self):
        from PIL import ImageGrab
        try:
            captured = ImageGrab.grab()
        except Exception:
            self.restore_windows()
            messagebox.showerror("Capture unavailable", "Could not capture the main screen. Open a saved screenshot instead.", parent=self.window)
            return
        overlay = tk.Toplevel(self.window)
        overlay.overrideredirect(True)
        overlay.attributes("-topmost", True)
        overlay.geometry(f"{captured.width}x{captured.height}+0+0")
        canvas = tk.Canvas(overlay, highlightthickness=0, cursor="crosshair")
        canvas.pack(fill="both", expand=True)
        photo = self.ImageTk.PhotoImage(captured)
        canvas.create_image(0, 0, image=photo, anchor="nw")
        canvas.photo = photo
        canvas.create_rectangle(0, 0, captured.width, 42, fill="#2C2B28", outline="")
        canvas.create_text(captured.width // 2, 21, text="Drag to select an area of your main screen · Esc to cancel", fill="white", font=("Segoe UI", 12))
        selection = {"start": None, "rectangle": None}

        def cancel(_event=None):
            overlay.destroy()
            self.restore_windows()

        def begin(event):
            selection["start"] = (event.x, event.y)
            if selection["rectangle"]:
                canvas.delete(selection["rectangle"])
            selection["rectangle"] = canvas.create_rectangle(event.x, event.y, event.x, event.y, outline="#A54C32", width=3)

        def drag(event):
            if selection["start"]:
                canvas.coords(selection["rectangle"], *selection["start"], event.x, event.y)

        def finish(event):
            if not selection["start"]:
                return
            x, y = selection["start"]
            box = (max(0, min(x, event.x)), max(0, min(y, event.y)), min(captured.width, max(x, event.x)), min(captured.height, max(y, event.y)))
            overlay.destroy()
            self.restore_windows()
            if box[2] - box[0] > 5 and box[3] - box[1] > 5:
                self.load(captured.crop(box).convert("RGB"))
        canvas.bind("<ButtonPress-1>", begin)
        canvas.bind("<B1-Motion>", drag)
        canvas.bind("<ButtonRelease-1>", finish)
        overlay.bind("<Escape>", cancel)
        overlay.protocol("WM_DELETE_WINDOW", cancel)
        overlay.focus_force()
        overlay.grab_set()

    def restore_windows(self):
        self.app.root.deiconify()
        self.window.deiconify()
        self.window.lift()

    def close(self):
        self.closed = True
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.window.update_idletasks()
        self.window.destroy()
