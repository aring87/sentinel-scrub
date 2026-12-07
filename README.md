# Sentinel Scrub

A local Windows desktop prototype for Microsoft Sentinel analysts. It replaces sensitive values with stable session-specific tokens, stores the replacement mapping encrypted with Windows DPAPI, and restores those values into chatbot-generated queries. Python 3.10+ with Tkinter is required. No third-party packages, telemetry, network requests or chatbot integration.

## Run

Double-click `launch.bat`, or run `python app.py` from this folder.

1. Open **Rules** to review the sensitive fields and add organization-specific fields or exact values. Defaults include hostnames, tenant/workspace/subscription IDs, incident IDs and numbers, all IP addresses, users, paths and common secrets.
2. Choose an export in **Scrub & review**. CSV must include headers; JSON supports nested objects and Azure Monitor `tables/columns/rows` responses. TXT/LOG uses pattern detection only. Encoding: UTF-8 (with or without BOM) or BOM-marked UTF-16; limit 25 MB.
3. Review the preview. If anything was missed, add a field or exact value and reimport the original. Check the review box, then copy or save the scrubbed export.
4. Give the approved chatbot only that reviewed export. Ask it to preserve every token exactly, use tokens as complete string values, and return KQL. Never give it the mapping or restored query.
5. Select the matching saved session, paste the returned query into **Restore query**, and restore. Check the resulting KQL before executing it in your approved environment.

Example: `alice@example.test` becomes `{{SCRUB_A1B2C3D4_EMAIL_0001}}`. Repeated exact values reuse their token within one export; different sessions get different tokens. A query such as `SigninLogs | where UserPrincipalName == "{{SCRUB_A1B2C3D4_EMAIL_0001}}"` can then be restored locally.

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
