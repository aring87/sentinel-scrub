"""Offline detection, stable substitution, and exact token restoration."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import secrets
from collections import Counter
from dataclasses import dataclass

MAX_BYTES = 25 * 1024 * 1024
TOKEN = re.compile(r"\{\{SCRUB_[^{}\r\n]+\}\}")
DEFAULT_FIELDS = """Account, AccountName, AccountUPN, User, UserName, UserPrincipalName,
UserId, UserDisplayName, AccountObjectId, AccountSid, DisplayName, GivenName, Surname, Email,
Mail, Computer, ComputerName, Host, HostName, DeviceName, DeviceId,
TenantId, AADTenantId, WorkspaceId, SubscriptionId, AppId, ResourceId, _ResourceId,
IncidentId, IncidentNumber, IncidentName, SystemAlertId, AlertId,
IPAddress, IP, SourceIP, DestinationIP, ClientIP, RemoteIP, PrivateIP,
Phone, PhoneNumber, MobilePhone, Address, StreetAddress,
Password, Secret, Token, AccessToken, RefreshToken, ApiKey, Authorization,
CommandLine, ProcessCommandLine, FolderPath, FilePath"""


def normalized(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def field_kind(field: str) -> str:
    """Describe removed values without disclosing them in the chatbot export."""
    key = normalized(field)
    groups = {
        "IP": "IPAddress IP SourceIP DestinationIP ClientIP RemoteIP PrivateIP",
        "ACCOUNT": "Account AccountName AccountUPN User UserName UserPrincipalName UserId UserDisplayName AccountObjectId AccountSid DisplayName GivenName Surname Email Mail",
        "HOST": "Computer ComputerName Host HostName DeviceName DeviceId",
        "TENANT": "TenantId AADTenantId",
        "WORKSPACE": "WorkspaceId",
        "SUBSCRIPTION": "SubscriptionId",
        "APP": "AppId",
        "INCIDENT": "IncidentId IncidentNumber IncidentName",
        "ALERT": "SystemAlertId AlertId",
        "RESOURCE": "ResourceId _ResourceId",
        "SECRET": "Password Secret Token AccessToken RefreshToken ApiKey Authorization",
        "COMMAND": "CommandLine ProcessCommandLine",
        "PATH": "FolderPath FilePath",
        "PHONE": "Phone PhoneNumber MobilePhone",
        "ADDRESS": "Address StreetAddress",
    }
    for kind, names in groups.items():
        members = {normalized(name) for name in names.split()}
        if key in members or (key.endswith("s") and key[:-1] in members):
            return kind
    return "FIELD"


@dataclass
class Result:
    text: str
    mapping: dict[str, str]
    counts: dict[str, int]
    session_id: str
    extension: str


class Scrubber:
    def __init__(self, fields: str = DEFAULT_FIELDS, custom_values: list[str] | None = None):
        self.fields = {normalized(x.strip()) for x in re.split(r"[,\n]", fields) if x.strip()}
        self.custom_values = sorted(set(x for x in (custom_values or []) if x), key=len, reverse=True)
        self.session_id = secrets.token_hex(4).upper()
        self.mapping: dict[str, str] = {}
        self.reverse: dict[str, str] = {}
        self.counts: Counter[str] = Counter()

    def replace(self, value: str, kind: str) -> str:
        if value not in self.reverse:
            token = "{{SCRUB_" + self.session_id + "_" + kind + "_" + f"{len(self.mapping) + 1:04d}" + "}}"
            self.reverse[value] = token
            self.mapping[token] = value
        self.counts[kind] += 1
        return self.reverse[value]

    def sensitive(self, key: str) -> bool:
        key = normalized(key)
        return key in self.fields or (key.endswith("s") and key[:-1] in self.fields)

    def text(self, value: str) -> str:
        # Match against the original text in a single pass: replacements never
        # become input to another detector. Priority protects whole secrets/URLs.
        spans: list[tuple[int, int, str]] = []

        def add(pattern: str, kind: str, group: int = 0, flags: int = re.I):
            for match in re.finditer(pattern, value, flags):
                spans.append((*match.span(group), kind))

        for literal in self.custom_values:
            add(re.escape(literal), "CUSTOM", flags=0)
        add(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "SECRET")
        add(r"\b(?:Bearer\s+)([A-Za-z0-9._~+/=-]+)", "SECRET", 1)
        add(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "SECRET")
        add(r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\s*[=:]\s*[\"']?([^\s\"',;}]+)", "SECRET", 1)
        add(r"\b(?:https?|ftp)://[^\s<>\"']+", "URL")
        add(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", "EMAIL")
        add(r"\bS-1-\d+(?:-\d+){1,15}\b", "SID")
        add(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "ID")
        add(r"(?<!\w)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\w)", "PHONE")
        add(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)", "SSN")
        add(r"\b(?:[a-z]:\\|\\\\)[^\r\n\"'<>|]+", "PATH")
        # Validate candidate IPs to avoid matching timestamps and invalid addresses.
        for match in re.finditer(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)|(?<![\w:])(?:[0-9a-f]*:){2,}[0-9a-f:.]*(?:%[\w]+)?", value, re.I):
            try:
                ipaddress.ip_address(match.group())
            except ValueError:
                continue
            spans.append((*match.span(), "IP"))
        add(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b", "HOST")
        # Unqualified accounts and hosts need a label; plain names are ambiguous.
        add(r"\b(?:username|accountname|hostname|computer|devicename|tenantid|incidentid)\s*[=:]\s*[\"']?([^\s\"',;}]+)", "FIELD", 1)
        chosen: list[tuple[int, int, str]] = []
        # Merge overlaps instead of discarding detections: a custom substring must
        # never prevent a larger email/URL/secret from being removed in full.
        # Sorting keeps dense exports O(n log n), rather than pairwise comparisons.
        for start, end, kind in sorted(spans, key=lambda s: (s[0], -s[1])):
            if start == end:
                continue
            if chosen and start < chosen[-1][1]:
                a, b, previous_kind = chosen[-1]
                chosen[-1] = (a, max(b, end), previous_kind)
            else:
                chosen.append((start, end, kind))
        chunks = []
        cursor = 0
        for start, end, kind in sorted(chosen):
            chunks.extend((value[cursor:start], self.replace(value[start:end], kind)))
            cursor = end
        chunks.append(value[cursor:])
        return "".join(chunks)

    def walk(self, value, field: str = ""):
        if isinstance(value, dict):
            return {self.text(k): self.walk(v, field if self.sensitive(field) else k) for k, v in value.items()}
        if isinstance(value, list):
            return [self.walk(v, field) for v in value]
        if value is None or value == "":
            return value
        if self.sensitive(field):
            return self.replace(str(value), field_kind(field))
        if isinstance(value, str):
            # Sentinel CSV cells and JSON properties commonly contain nested JSON.
            if value.lstrip().startswith(("{", "[")):
                try:
                    nested = json.loads(value)
                except (ValueError, RecursionError):
                    pass
                else:
                    return json.dumps(self.walk(nested), ensure_ascii=False)
            return self.text(value)
        return value

    def scrub(self, source: str, extension: str) -> Result:
        if TOKEN.search(source):
            raise ValueError("Input already contains scrubber tokens. Use the original export to avoid mixing mappings.")
        extension = extension.lower()
        if extension == ".json":
            parsed = json.loads(source)
            # Azure Monitor API's column/row envelope needs column context.
            if isinstance(parsed, dict) and isinstance(parsed.get("tables"), list):
                tables = parsed["tables"]
                for table in tables:
                    if not isinstance(table, dict) or not isinstance(table.get("columns"), list) or not isinstance(table.get("rows"), list):
                        raise ValueError("Malformed column/row table in JSON export.")
                    names = [c["name"] for c in table["columns"]]
                    rows = []
                    for row in table["rows"]:
                        if not isinstance(row, list) or len(row) != len(names):
                            raise ValueError("JSON row length does not match its columns.")
                        rows.append([self.walk(v, names[i]) for i, v in enumerate(row)])
                    table["rows"] = rows
                # Scrub envelope metadata without passing row values twice.
                clean = {}
                for key, value in parsed.items():
                    if key != "tables":
                        clean[self.text(key)] = self.walk(value, key)
                clean["tables"] = [{**{k: self.walk(v, k) for k, v in t.items() if k != "rows"}, "rows": t["rows"]} for t in tables]
            else:
                clean = self.walk(parsed)
            output = json.dumps(clean, indent=2, ensure_ascii=False)
        elif extension == ".csv":
            csv.field_size_limit(MAX_BYTES)
            try:
                dialect = csv.Sniffer().sniff(source[:8192], delimiters=",;\t")
            except csv.Error:
                dialect = csv.excel
            # Sniffer can incorrectly disable escaped double quotes when a
            # quoted field also contains newlines or an adjacent empty field.
            # Sentinel exports use standard CSV quote escaping.
            rows = list(csv.reader(io.StringIO(source, newline=""), dialect, strict=True, doublequote=True))
            if not rows or not rows[0]:
                raise ValueError("CSV export has no header row.")
            header = rows[0]
            out = io.StringIO(newline="")
            writer = csv.writer(out, dialect, doublequote=True)
            writer.writerow([self.text(k) for k in header])
            for row in rows[1:]:
                if len(row) != len(header):
                    raise ValueError("CSV row length does not match the header. Export with column names included.")
                writer.writerow([self.walk(v, header[i]) for i, v in enumerate(row)])
            output = out.getvalue()
        elif extension in (".txt", ".log"):
            output = self.text(source)
        else:
            raise ValueError("Choose a CSV, JSON, TXT, or LOG file.")
        return Result(output, dict(self.mapping), dict(self.counts), self.session_id, extension)


def restore(text: str, mapping: dict[str, str]) -> str:
    unknown = set(TOKEN.findall(text)) - mapping.keys()
    if unknown:
        raise ValueError("Unknown tokens found. Select the matching session; keep chatbot tokens unchanged.")
    if "{{SCRUB" in TOKEN.sub("", text) or re.search(r"\bSCRUB_[A-Z0-9_]+", TOKEN.sub("", text)):
        raise ValueError("A scrubber token appears damaged. Ask the chatbot to preserve tokens exactly.")
    if not TOKEN.search(text):
        raise ValueError("No scrubber tokens found. Paste the chatbot query with its original tokens.")
    return TOKEN.sub(lambda m: mapping[m.group()], text)
