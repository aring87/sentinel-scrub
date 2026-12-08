# Fake Sentinel test pack

Every record is fictional. Emails/domains use example.test, public IPs use documentation ranges, IPv6 uses 2001:db8, and credentials are nonfunctional strings. Nothing was obtained from Sentinel.

## Start here

1. Launch the scrubber and import fake-sentinel-events.csv (12 events, 3 users, 3 incidents).
2. In the preview, verify original emails, hosts, IPs, tenant/workspace/subscription IDs, incident IDs/numbers, names, paths and fake credentials are replaced. AdditionalFields is nested JSON inside CSV.
3. Repeated exact values should share a token within that import. TimeGenerated, EventID, Activity, Severity and Count should remain useful. EventID is 4624 or 4625.
4. ProjectCode is an intentional custom-rule exercise. Add ProjectCode to sensitive field names, then reimport. Its value PROJECT-CANARY-DEMO should now become a token.
5. After review, check the review box and copy/save the scrubbed export.
6. Test restore without a chatbot: copy an email token from the preview into this query, replacing COPY_EMAIL_TOKEN_HERE entirely:

```kusto
SigninLogs | where UserPrincipalName == "COPY_EMAIL_TOKEN_HERE" | take 10
```

Paste it into Restore query. The restored value should be the matching fictional email. This is a substitution example, not a query to run against the SecurityEvent-shaped fixture.

7. Close/reopen the app, choose that saved session, and repeat restoration.
8. Import another file to create a different session. Restoring a token from the first session with the second selected should be rejected.

## More formats and limits

- fake-sentinel-events.json: the same events with native nested objects.
- fake-log-analytics-response.json: column/row envelope with the same events.
- fake-sentinel-notes.txt: pattern detection and custom-value exercises. Free-text personal names, addresses, project codes and unlabeled hosts can be missed. Add exact values such as Avery Example, PROJECT-CANARY-DEMO, and 100 Fictional Example Lane, Demo City, one per line in Extra sensitive values, and reimport.

Counts and tokens vary by format and per import. Original test files remain unchanged. This pack exercises the prototype; it does not demonstrate complete PII detection or policy compliance.
