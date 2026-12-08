# Sentinel Scrub

A local Windows desktop prototype for Microsoft Sentinel analysts. It replaces sensitive values with stable session-specific tokens, stores the replacement mapping encrypted with Windows DPAPI, and restores those values into chatbot-generated queries. Python 3.10+ with Tkinter is required. Export scrubbing uses the standard library; optional screenshot tools use Pillow and Windows' local OCR engine. No telemetry, network requests or chatbot integration.

## Run

Double-click `launch.bat`, or run `python app.py` from this folder.

The desktop workspace uses a warm paper-and-copper document workspace with tabs for export review, query restoration, saved originals and detection rules. It includes a readable event preview with highlighted tokens, a compact replacement summary, a built-in fictional sample, and side-by-side query restoration. Use **Try sample data** to explore without importing an export; this creates a clearly labeled encrypted sample session. Switch the preview to **Raw export** to inspect the exact exported text. The export copy/save buttons use the original sanitized export, regardless of preview mode; right-click copying uses the text shown in the pane. Keyboard shortcuts: **Ctrl+O** imports a file and **Ctrl+Shift+C** copies the chatbot package after review.

1. Open **Detection rules** to review the sensitive fields and add organization-specific fields or exact values. Defaults include hostnames, tenant/workspace/subscription IDs, incident IDs and numbers, all IP addresses, users, paths and common secrets.
2. Choose an export in **Export review**. CSV must include headers; JSON supports nested objects and Azure Monitor `tables/columns/rows` responses. TXT/LOG uses pattern detection only. Encoding: UTF-8 (with or without BOM) or BOM-marked UTF-16; limit 25 MB.
3. Review the preview. If anything was missed, add a field or exact value and reimport the original. Check the review box, then use **Copy chatbot package** for the scrubbed export plus analysis instructions, or copy/save the export alone.
4. Give the approved chatbot only that reviewed export. Ask it to preserve every token exactly, use tokens as complete string values, and return KQL. Never give it the mapping or restored query.
5. Select the matching saved session, paste the returned query into **Restore query**, and restore. Check the resulting KQL before executing it in your approved environment.

Example: `alice@example.test` becomes `{{SCRUB_A1B2C3D4_EMAIL_0001}}`. Repeated exact values reuse their token within one export; different sessions get different tokens. A query such as `SigninLogs | where UserPrincipalName == "{{SCRUB_A1B2C3D4_EMAIL_0001}}"` can then be restored locally.

## Useful context for the chatbot

New imports use descriptive token types such as ACCOUNT, IP, HOST, TENANT and INCIDENT. Event types, timestamps, outcomes, counts, column names and repeated-value relationships stay available unless a matching detection or custom rule removes them. Different identifiers for one person may still get different tokens. Commands, paths and other sensitive fields can be replaced entirely, limiting what the chatbot can conclude.

**Copy chatbot package** includes analysis instructions and the reviewed scrubbed export. It never includes the encrypted mapping or original values. It asks the chatbot to explain the evidence, state uncertainty, retain tokens in queries, and request additional sanitized context when necessary. It cannot prevent a chatbot from making mistakes or identify PII that the scrubber missed.

## Retrieve original IPs and accounts

Choose a saved session, open **Saved originals**, and enable **Reveal originals**. Use the **IPs**, **Accounts**, or **Hosts** filters and search. Copy selected rows or all matching originals as a newline-separated list. These controls are for the analyst's approved environment, not chatbot input. Originals remain in the existing encrypted session vault, without a separate plaintext index. Switching sessions hides originals again. Older sessions still open; plain account names stored under generic FIELD tokens may appear under Other until reimported.

In **Saved originals**, click a cell in Type, Original value or Replacement token. Its full contents appear in the read-only field below the table. Use **Copy field** (or Ctrl+C while the table has focus) for that one field. To copy part of it, highlight text in the field box and press Ctrl+C. Left/Right arrows move between columns while the table has focus. Enable **Reveal originals** before selecting or copying an original value; tokens remain available while originals are hidden. Filtering, hiding originals or switching sessions clears the field selection. Ctrl/Shift row selection and the bulk original-copy buttons remain available.

Right-click a saved-values cell for **Copy field**, **Copy original value**, **Copy replacement token**, or **Copy selected originals**. The menu selects the clicked row when necessary and preserves an existing multi-row selection when you right-click within it. Sensitive copy options remain disabled until originals are revealed. Right-click text panes or the selected-field box for **Copy**, **Copy all**, and **Select all**; editable text also offers **Paste**. Export-preview copying requires the review checkbox, including Ctrl+C. **Shift+F10** opens context menus from the keyboard.

## Screenshot capture and redaction

Select **Scrub screenshot** in the header. Screenshot tools require Pillow (already installed on this development computer); on another machine, install `requirements-screenshots.txt` with Python pip. Automatic detection also requires Windows PowerShell 5.1 and an installed Windows OCR language. No OCR service or API key is used.

1. Choose **Open image** for a PNG, JPG or BMP, or **Capture area** to select a region of the main screen. The app hides itself during capture. Press Escape to cancel and return to the app. Other monitors are not included.
2. Run **Detect sensitive text**. It combines original-color OCR with an enlarged, cleaned pass to improve small text and reduce spellcheck/grid interference. For ruled tables with recognizable headers, it preserves recognized event-context columns and masks other column bodies in full, including nested JSON and unknown columns. Columns clipped at the screen edge are included. If a normally preserved column contains detected sensitive text, that column is masked too. It also applies word patterns, labeled sensitive fields, and optionally the current organization rules and selected session's saved values. Detection runs locally, with image bytes passed in memory to Windows OCR; it creates no unredacted temporary image file.
3. Review the full image at **100%** or **200%** zoom. Drag over any remaining sensitive details to draw solid masks. Use **Undo mask** or **Clear masks** if needed. Every mask change resets review.
4. Confirm review and select **Save reviewed PNG**. The app creates a new flattened image with black pixels replacing masked areas and no source metadata or hidden layers. It prevents saving over the imported source path.

Images and OCR text are not added to the session vault. Unsaved images and masks last only for that screenshot window. Screenshot masking is separate from reversible export tokens: masked screenshot pixels cannot be restored through the query tool. Original screenshot files remain wherever you opened them; output PNGs are stored wherever you choose.

OCR can misread or miss small, blurred, rotated, multilingual or unusual text. Free-form personal names, avatars, charts, badges, browser chrome and other visual details can remain sensitive even when detected strings are masked. Solid masks remove covered pixels, but the rest of the image still needs review under your organization's sharing policy. Automatic detection is not a compliance guarantee. Imported images are limited to 25 MB / 20 million pixels; Windows OCR also limits dimensions to 10,000 pixels. Screenshots can reveal the underlying event through context even after direct identifiers are removed.

## Storage and boundaries

- Encrypted sessions are stored in `%LOCALAPPDATA%\SentinelScrub\vault`, outside this project's OneDrive folder by default. Session records include the scrubbed text, original replacement values, counts and creation time. Source file names and full original files are not saved.
- Windows DPAPI binds encryption to the current Windows user. This is protection at rest, not protection from other processes or administrators running with access to that user. Losing access to that Windows profile may mean losing mappings. No portable or plaintext fallback exists.
- Sessions remain until deleted in the app. Deletion removes the vault file, not existing backups, clipboard history, original input or exported copies. No secure-erasure promise.
- Treat the vault, extra rules and restored queries as sensitive. Clipboard history or cloud clipboard can retain copied original values. Sanitize sensitive data only on an approved workstation.
- This is reversible pseudonymization, not certified anonymization or policy clearance. Relationships, timestamps, event text, file names, hashes, geographic context and patterns can still reveal identities. Arbitrary personal names, addresses, international phone formats, unlabeled single-name hosts and unfamiliar secret formats may be missed. Add explicit rules and get organizational policy review before real use.
- Whole-field replacement is conservative: command lines and paths may lose useful analysis context. Numeric sensitive fields become string tokens. Original JSON formatting and numeric types in tokenized fields are not reconstructed; query restoration inserts exact stored text values.
- Restoration is literal text substitution, not KQL parsing or execution. Quotes, backslashes, regex syntax, substring operations and modified tokens may require analyst corrections. Unknown or detectably damaged tokens are rejected. Tokens removed or transformed beyond recognition by the chatbot cannot be inferred.
- CSV output is intended for text review/chatbot input. Opening untrusted export cells in a spreadsheet can evaluate spreadsheet formulas; this prototype does not neutralize formulas.
- Rules edited in the UI are kept in memory for that app run. Saved sessions retain their mappings, not a reusable organization policy. A reviewed and versioned organization policy, retention controls, broader secret detection and a packaged/signed executable are sensible next steps before deployment.

## Validation

Run `python -m unittest discover -s tests -v`. Uses synthetic data only, including an actual Windows DPAPI encryption round trip. No real Sentinel export is included.

For import testing, open `sample-data/csv-test-pack/START_HERE.md`. The pack includes 22 fictional CSV exports with 6,262 rows in total, realistic table-column subsets, a larger 5,000-row file, nested JSON, Unicode and multiline text, an empty-results file, and a custom-policy gap drill. Recommended extra fields/values and the validation report are included. The same pack is bundled in `sample-data/sentinel-csv-test-pack.zip`.
