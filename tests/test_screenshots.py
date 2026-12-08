import io
import os
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch

from scrubber.screenshots import detect_boxes, read_image, recognize, render_masks, table_column_masks, ScreenshotWindow
from scrubber.core import Scrubber

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:
    Image = None


@unittest.skipUnless(Image is not None, "Optional Pillow dependency required")
class ScreenshotTests(unittest.TestCase):
    def test_nested_and_unknown_columns_are_masked_even_when_clipped_or_unread(self):
        headers = ["TimeGenerated", "TenantId", "OperationName", "Result", "CorrelationId", "InitiatedBy", "UnfamiliarEvidence"]
        xs = [20, 210, 430, 600, 680, 910, 1610, 2050]
        rows, header_y, row_height = 20, 55, 18
        image = Image.new("RGB", (1950, 470), "white")  # final column is clipped
        draw = ImageDraw.Draw(image)
        for x in xs:
            draw.line((x, header_y, x, header_y + (rows + 1) * row_height), fill="#D0D0D0")
        for i in range(rows + 2):
            y = header_y + i * row_height
            draw.line((xs[0], y, xs[-1], y), fill="#D0D0D0")
        # Simulate a previous detector pass that erased the tenant borders.
        draw.rectangle((210, header_y + row_height + 1, 430, header_y + (rows + 1) * row_height), fill="black")
        words = [{"text": text, "x": xs[col] + 4, "y": header_y + 2, "width": 100, "height": 12}
                 for col, text in enumerate(headers)]
        recognized = {"lines": [{"words": words}]}
        masked = render_masks(image, detect_boxes(image, recognized))
        top, bottom = header_y + row_height + 5, header_y + (rows + 1) * row_height - 3
        for left, right in ((214, 426), (684, 906), (914, 1606), (1614, image.width - 2)):
            self.assertEqual(masked.crop((left, top, right, bottom)).getextrema(), ((0, 0), (0, 0), (0, 0)))
        for left, right in ((24, 205), (435, 595), (605, 675)):
            region = (left, top, right, bottom)
            self.assertEqual(image.crop(region).tobytes(), masked.crop(region).tobytes())
        # A usually useful context column is also protected if it contains PII.
        recognized["lines"].append({"words": [{"text": "avery@example.test", "x": 440, "y": 100, "width": 145, "height": 12}]})
        promoted = render_masks(image, detect_boxes(image, recognized))
        self.assertEqual(promoted.crop((435, top, 595, bottom)).getextrema(), ((0, 0), (0, 0), (0, 0)))

    @unittest.skipUnless(os.name == "nt", "Windows OCR required")
    def test_dense_spreadsheet_columns_with_small_text_and_red_underlines(self):
        headers = ["TimeGenerated", "TenantId", "AADTenantId", "UserPrincipalName", "UserDisplayName", "UserId", "IPAddress", "ResultType"]
        widths = [190, 250, 250, 245, 150, 250, 130, 100]
        xs = [20]
        for width in widths:
            xs.append(xs[-1] + width)
        rows, row_height, header_y = 32, 18, 55
        image = Image.new("RGB", (xs[-1] + 20, 700), "white")
        draw = ImageDraw.Draw(image)
        font = ImageFont.truetype(str(Path(os.environ["SystemRoot"]) / "Fonts/segoeui.ttf"), 12)
        data = ["2026-12-07T14:00:00Z", "11111111-2222-4333-8444-555555555555",
                "66666666-7777-4888-8999-000000000000", "avery@example.test", "Avery Example",
                "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "192.0.2.10", "50126"]
        for x in xs:
            draw.line((x, header_y, x, header_y + (rows + 1) * row_height), fill="#D0D0D0")
        for i in range(rows + 2):
            y = header_y + i * row_height
            draw.line((xs[0], y, xs[-1], y), fill="#D0D0D0")
        for col, header in enumerate(headers):
            draw.text((xs[col] + 3, header_y + 1), header, font=font, fill="black")
            end = xs[col] + 3 + draw.textlength(header, font=font)
            draw.line((xs[col] + 3, header_y + 15, end, header_y + 15), fill="red")
        for row in range(rows):
            for col, value in enumerate(data):
                draw.text((xs[col] + 3, header_y + (row + 1) * row_height + 1), value, font=font, fill="black")
                if col in (3, 4):
                    draw.line((xs[col] + 3, header_y + (row + 2) * row_height - 3,
                               xs[col] + min(widths[col] - 3, 110), header_y + (row + 2) * row_height - 3), fill="red")
        recognized = recognize(image)
        columns = table_column_masks(image, recognized, Scrubber().fields)
        self.assertGreaterEqual(len(columns), 6)
        masked = render_masks(image, detect_boxes(image, recognized))
        for col in range(1, 7):
            # Protect even words OCR omitted: entire first-to-last-row regions
            # beneath each sensitive header must become solid black pixels.
            body = masked.crop((xs[col] + 4, header_y + row_height + 5, xs[col + 1] - 4,
                                header_y + (rows + 1) * row_height - 5))
            self.assertEqual(body.getextrema(), ((0, 0), (0, 0), (0, 0)), headers[col])
        context = (xs[0] + 3, header_y + row_height + 3, xs[1] - 3, header_y + (rows + 1) * row_height - 3)
        self.assertEqual(image.crop(context).tobytes(), masked.crop(context).tobytes())

    def test_saved_mask_replaces_source_pixels_and_strips_metadata(self):
        image = Image.new("RGB", (100, 60), "red")
        image.info["Description"] = "FAKE-SENSITIVE-METADATA"
        rendered = render_masks(image, [(10, 10, 40, 30)])
        self.assertEqual(rendered.getpixel((20, 20)), (0, 0, 0))
        self.assertEqual(rendered.getpixel((60, 20)), (255, 0, 0))
        self.assertEqual(image.getpixel((20, 20)), (255, 0, 0))
        buffer = io.BytesIO()
        rendered.save(buffer, format="PNG")
        self.assertNotIn(b"FAKE-SENSITIVE-METADATA", buffer.getvalue())
        loaded = Image.open(io.BytesIO(buffer.getvalue()))
        self.assertEqual(loaded.getpixel((20, 20)), (0, 0, 0))

    def test_detection_masks_sensitive_words_and_preserves_event_context(self):
        image = Image.new("RGB", (800, 200), "white")
        def word(text, x, y, width=150):
            return {"text": text, "x": x, "y": y, "width": width, "height": 20}
        recognized = {"lines": [
            {"words": [word("EventID:", 10, 10), word("4625", 200, 10)]},
            {"words": [word("SourceIP:", 10, 40), word("192.0.2.10", 200, 40)]},
            {"words": [word("UserName:", 10, 70), word("Avery", 200, 70), word("Example", 400, 70)]},
            {"words": [word("PROJECT-DEMO", 10, 100)]},
            {"words": [word("Tenantld:", 10, 140), word("FAKE-TENANT", 200, 140)]},
        ]}
        boxes = detect_boxes(image, recognized, custom_values=["PROJECT-DEMO"])
        self.assertEqual(len(boxes), 5)
        self.assertFalse(any(y < 30 for x, y, _, _ in boxes))
        self.assertTrue(any(x <= 200 and y <= 40 for x, y, _, _ in boxes))
        self.assertTrue(all(0 <= box[0] <= box[2] < image.width and 0 <= box[1] <= box[3] < image.height for box in boxes))

    def test_transparency_is_flattened_on_import(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            path = Path(folder) / "fake.png"
            Image.new("RGBA", (20, 20), (255, 0, 0, 0)).save(path)
            result = read_image(path)
            self.assertEqual(result.mode, "RGB")
            self.assertEqual(result.getpixel((5, 5)), (255, 255, 255))
            self.assertEqual(result.info, {})

    @unittest.skipUnless(os.name == "nt", "Windows OCR required")
    def test_native_ocr_round_trip_on_synthetic_image(self):
        image = Image.new("RGB", (1100, 450), "white")
        draw = ImageDraw.Draw(image)
        font = ImageFont.truetype(str(Path(os.environ["SystemRoot"]) / "Fonts/segoeui.ttf"), 30)
        for i, text in enumerate(("SYNTHETIC TEST ONLY", "Failed sign-in EventID: 4625", "SourceIP: 192.0.2.10", "UserName: avery@example.test",
                                 "TenantId: 11111111-2222-4333-8444-555555555555")):
            draw.text((30, 20 + 70 * i), text, font=font, fill="black")
        result = recognize(image)
        boxes = detect_boxes(image, result)
        self.assertGreaterEqual(len(boxes), 2)
        rendered = render_masks(image, boxes)
        second_pass = recognize(rendered)
        remaining = " ".join(w["text"] for line in second_pass["lines"] for w in line["words"])
        self.assertNotIn("192.0.2.10", remaining)
        self.assertNotIn("avery@example.test", remaining)
        self.assertNotIn("555555555555", remaining)
        self.assertIn("4625", remaining)

    @unittest.skipUnless(os.name == "nt", "Windows desktop required")
    def test_selected_area_capture_and_escape_use_only_mock_screen(self):
        from app import App
        from scrubber.vault import Vault
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            root = tk.Tk()
            root.withdraw()
            with patch("app.Vault", return_value=Vault(Path(folder) / "vault")):
                app = App(root)
            window = ScreenshotWindow(app)
            try:
                fake_screen = Image.new("RGB", (320, 200), "blue")
                with patch("PIL.ImageGrab.grab", return_value=fake_screen):
                    window.capture_overlay()
                root.update()
                overlay = next(child for child in window.window.winfo_children() if isinstance(child, tk.Toplevel))
                canvas = next(child for child in overlay.winfo_children() if isinstance(child, tk.Canvas))
                canvas.event_generate("<ButtonPress-1>", x=10, y=60)
                canvas.event_generate("<ButtonRelease-1>", x=110, y=160)
                root.update()
                self.assertEqual(window.image.size, (100, 100))
                self.assertEqual(window.image.getpixel((50, 50)), (0, 0, 255))
                self.assertEqual(root.state(), "normal")
                with patch("PIL.ImageGrab.grab", return_value=fake_screen):
                    window.capture_overlay()
                root.update()
                overlay = next(child for child in window.window.winfo_children() if isinstance(child, tk.Toplevel))
                overlay.focus_force()
                root.update()
                overlay.event_generate("<Escape>")
                root.update()
                self.assertEqual(window.image.size, (100, 100))
                self.assertEqual(window.window.state(), "normal")
            finally:
                window.close()
                app.close()

    @unittest.skipUnless(os.name == "nt", "Windows desktop required")
    def test_review_save_and_mask_changes(self):
        from app import App
        from scrubber.vault import Vault
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            root = tk.Tk()
            root.withdraw()
            with patch("app.Vault", return_value=Vault(Path(folder) / "vault")):
                app = App(root)
            window = ScreenshotWindow(app)
            try:
                window.load(Image.new("RGB", (300, 200), "red"))
                self.assertEqual(str(window.save_button.cget("state")), "disabled")
                window.boxes = [(10, 10, 40, 40)]
                window.changed()
                window.reviewed.set(True)
                window.update_controls()
                output = Path(folder) / "scrubbed.png"
                with patch("scrubber.screenshots.filedialog.asksaveasfilename", return_value=str(output)):
                    window.save()
                with Image.open(output) as saved:
                    self.assertEqual(saved.getpixel((20, 20)), (0, 0, 0))
                window.undo()
                self.assertFalse(window.reviewed.get())
                self.assertEqual(str(window.save_button.cget("state")), "disabled")
                window.source_path = output.resolve()
                window.reviewed.set(True)
                with patch("scrubber.screenshots.filedialog.asksaveasfilename", return_value=str(output)), patch("scrubber.screenshots.messagebox.showinfo") as info:
                    window.save()
                    info.assert_called_once()
            finally:
                window.close()
                app.close()
