# Fictional Sentinel CSV test pack

All people, accounts, devices, credentials, incidents and events are fictional. Files use example.test domains, documentation public IP ranges, private demo networks and 2001:db8 IPv6. Generated hashes and GUIDs are synthetic. Nothing was exported from a live tenant.

These are representative subsets of table columns, not full-schema ingestion fixtures or guaranteed byte-for-byte portal exports. Connector versions, selected KQL projections and actual export settings vary. Custom-table and format-variant files are explicitly labeled.

## Start here

1. Import 01_SigninLogs_password_spray.csv. The source IP repeats across users and the last sign-in succeeds. Confirm that repeated exact values reuse tokens, while timestamps, result codes and useful event context remain.
2. Try 08_CommonSecurityLog_firewall.csv for IPs, URLs and account-domain strings, then 11_SecurityAlert_entities.csv for nested JSON entities.
3. Use 21_Custom_policy_gap_drill_CL.csv to expose missed plain names, aliases and project names. Add relevant names from RECOMMENDED_EXTRA_FIELDS.txt to sensitive fields and exact terms from RECOMMENDED_EXTRA_VALUES.txt to extra values, then reimport the original. The field list does not remove matching terms from unrelated free text; extra literal values help cover those occurrences.
4. Test query restoration using tokens from that same saved session. Avoid mixing tokens from different imports.
5. Test 19_SigninLogs_5000_rows.csv for responsiveness. File 20 is deliberately header-only. File 22 uses semicolons as a parser edge case.

## What to check

- Stable tokens within one import, separate tokens across sessions, and successful restoration to the selected fictional value.
- Emails, all IP types, host/tenant/incident identifiers and configured sensitive fields disappear from the scrubbed output.
- Event types, timestamps, ports, result codes and counts remain useful unless your rules deliberately remove them.
- Nested JSON remains parseable and CSV quoting survives commas, quotes, newlines, Unicode and blanks.
- Look for remaining SourceUserName, SubjectUserName, initiating-process account names, plain hosts, generic entity Name fields and free-text names. Default detection is incomplete: this pack should help identify gaps, not certify policy compliance.
- Some identifiers for one person (SID, email, display name) can receive different tokens. The scrubber does not perform identity resolution.
- Whole-field command/path removal can limit analysis. File hashes remain unless explicitly covered by policy.

## Files

| File | Rows | Scenario |
|---|---:|---|
| 01_SigninLogs_password_spray.csv | 120 | One source IP targets four users; the final attempt succeeds. |
| 02_SigninLogs_mfa_challenges.csv | 48 | Alternating MFA requirements and successful authentication. |
| 03_SigninLogs_baseline.csv | 80 | Mostly successful sign-ins with repeated users and devices. |
| 04_SecurityEvent_network_logons.csv | 120 | Repeated 4625 failures followed by 4624 successes. |
| 05_SecurityEvent_process_creation.csv | 60 | 4688 process events with harmless test commands and paths. |
| 06_AuditLogs_role_changes.csv | 48 | Fictional directory role and group changes, with nested actors and targets. |
| 07_AzureActivity_resource_changes.csv | 60 | Resource and permission changes with caller IDs, IPs and resource paths. |
| 08_CommonSecurityLog_firewall.csv | 120 | Allow/deny events with identities, URLs, ports and byte counts. |
| 09_CommonSecurityLog_ipv6.csv | 48 | IPv6 traffic and the same fictional account relationships. |
| 10_Syslog_linux_auth.csv | 80 | Linux authentication text; unlabeled account names exercise custom rules. |
| 11_SecurityAlert_entities.csv | 40 | Alerts with realistic nested account, host and IP entity shapes. |
| 12_SecurityIncident_lifecycle.csv | 36 | Twelve incidents each have New, Active and Closed updates; test duplicate incident identities. |
| 13_OfficeActivity_mailbox.csv | 80 | Mailbox auditing and forwarding parameter JSON with fictional recipients. |
| 14_DeviceProcessEvents.csv | 90 | Endpoint process events; account-domain fields and executable paths need policy review. |
| 15_DeviceNetworkEvents.csv | 100 | Endpoint connections with public/private IPs, URLs and initiating accounts. |
| 16_Heartbeat_inventory.csv | 36 | Host inventory and agent-health context with no user accounts. |
| 17_Custom_nested_json_CL.csv | 24 | Custom table with dynamic JSON arrays, names, addresses, fake secrets and empty values. |
| 18_Custom_unicode_quotes_CL.csv | 24 | Custom table with Unicode display names, commas, quotes, newlines and blanks. |
| 19_SigninLogs_5000_rows.csv | 5,000 | Larger export to test import responsiveness, preview and saved-value lookup. |
| 20_SigninLogs_empty_results.csv | 0 | Header-only valid CSV representing a query with no returned rows. |
| 21_Custom_policy_gap_drill_CL.csv | 24 | Intentional gaps: plain people/project/client names and unusual field names need explicit policy rules. |
| 22_FORMAT_VARIANT_semicolon.csv | 24 | Nonstandard delimiter test, not a claim about normal Sentinel CSV encoding. |

## Schema references

Column choices were informed by Microsoft's table reference. Scenario content, row counts and custom columns are authored synthetic examples.

- [signinlogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [securityevent table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [auditlogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [azureactivity table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [commonsecuritylog table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)
- [syslog table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)
- [securityalert table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityalert)
- [securityincident table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityincident)
- [officeactivity table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
- [deviceprocessevents table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)
- [devicenetworkevents table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicenetworkevents)
- [heartbeat table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/heartbeat)
