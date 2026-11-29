#!/usr/bin/env python3
"""dnsmail-audit - batch SPF/DKIM/DMARC auditing with local report parsing.

Zero runtime dependencies. DNS is queried over UDP/TCP wire protocol with
strict per-query timeouts and fallback resolvers; tests inject a fake resolver.
Exit codes: 0 no red findings, 1 at least one red domain, 2 runtime error.
"""

from __future__ import annotations

import argparse
import gzip
import html
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

__version__ = "0.1.1"
EXIT_OK = 0
EXIT_RED = 1
EXIT_ERROR = 2

DEFAULT_RESOLVERS = ("1.1.1.1", "8.8.8.8")
SPF_LIMIT = 10
COMMON_SELECTORS = (
    "google", "selector1", "selector2", "k1", "s1", "s2",
    "default", "resend", "postmark",
)
MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_ZIP_MEMBERS = 20
MAX_SPF_DEPTH = 10


class AuditError(Exception):
    """Runtime error mapping to exit code 2."""


class DnsUnavailable(Exception):
    """All resolvers failed or timed out for a query."""


# --------------------------------------------------------------------------
# Minimal DNS wire client (no external packages)
# --------------------------------------------------------------------------


def _encode_name(name: str) -> bytes:
    result = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        try:
            encoded = label.encode("idna")
        except UnicodeError:
            encoded = label.encode("ascii", "ignore")
        if len(encoded) > 63:
            encoded = encoded[:63]
        result.append(len(encoded))
        result.extend(encoded)
    result.append(0)
    return bytes(result)


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    end = offset
    seen: Set[int] = set()
    while offset < len(data):
        if offset in seen:
            break
        seen.add(offset)
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = pointer
            continue
        offset += 1
        if length == 0:
            if not jumped:
                end = offset
            break
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), end


@dataclass
class _Answer:
    rtype: int
    rdata: bytes
    offset: int


def _build_query(name: str, qtype: int, transaction_id: int) -> bytes:
    header = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack("!HH", qtype, 1)
    return header + question


def _parse_response(data: bytes, transaction_id: int) -> List[_Answer]:
    if len(data) < 12:
        raise DnsUnavailable("short DNS response")
    ident, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if ident != transaction_id or not flags & 0x8000:
        raise DnsUnavailable("unexpected DNS response")
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(data, offset)
        offset += 4
    answers: List[_Answer] = []
    for _ in range(min(ancount, 100)):
        _, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        answers.append(_Answer(rtype, rdata, offset))
        offset += rdlength
    return answers


def _exchange(server: str, packet: bytes, timeout: float, tcp: bool = False) -> bytes:
    if tcp:
        with socket.create_connection((server, 53), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            header = _recv_exact(sock, 2)
            length = struct.unpack("!H", header)[0]
            return _recv_exact(sock, min(length, 65535))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        return sock.recv(4096)
    finally:
        sock.close()


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            break
        chunks.extend(chunk)
    return bytes(chunks)


class DNSResolver:
    """Real resolver with bounded timeouts, fallback servers and a small cache."""

    def __init__(self, resolvers: Sequence[str] = DEFAULT_RESOLVERS, timeout: float = 1.5):
        self.resolvers = list(resolvers) or list(DEFAULT_RESOLVERS)
        self.timeout = timeout
        self.cache: Dict[Tuple[int, str], List[Any]] = {}

    def query(self, name: str, qtype: int) -> List[_Answer]:
        key = (qtype, name.lower())
        if key in self.cache:
            return self.cache[key]
        transaction_id = secrets.randbelow(65535) + 1
        packet = _build_query(name, qtype, transaction_id)
        last_error: Optional[Exception] = None
        for server in self.resolvers:
            try:
                raw = _exchange(server, packet, self.timeout)
                answers = _parse_response(raw, transaction_id)
                self.cache[key] = answers
                return answers
            except (OSError, struct.error, DnsUnavailable) as exc:
                last_error = exc
        raise DnsUnavailable("resolvers unavailable: %s" % type(last_error).__name__)

    def txt(self, name: str) -> List[str]:
        values: List[str] = []
        for answer in self.query(name, 16):
            if answer.rtype != 16:
                continue
            chunks, offset, end = [], 0, len(answer.rdata)
            while offset < end:
                length = answer.rdata[offset]
                offset += 1
                chunks.append(answer.rdata[offset:offset + length].decode("utf-8", "replace"))
                offset += length
            values.append("".join(chunks))
        return values

    def a(self, name: str) -> List[str]:
        values = []
        for answer in self.query(name, 1):
            if answer.rtype == 1 and len(answer.rdata) == 4:
                values.append(socket.inet_ntoa(answer.rdata))
        return values

    def mx(self, name: str) -> List[Tuple[int, str]]:
        values: List[Tuple[int, str]] = []
        for answer in self.query(name, 15):
            if answer.rtype == 15 and len(answer.rdata) >= 3:
                preference = struct.unpack("!H", answer.rdata[:2])[0]
                host, _ = _read_name(answer.rdata, 2)
                values.append((preference, host))
        return sorted(values)


class FakeResolver:
    """Injected resolver for tests: txt/a/mx backed by plain dictionaries."""

    def __init__(self, txt=None, a=None, mx=None, fail=()):
        self.txt_records: Dict[str, List[str]] = txt or {}
        self.a_records: Dict[str, List[str]] = a or {}
        self.mx_records: Dict[str, List[Tuple[int, str]]] = mx or {}
        self.fail = set(fail)

    def _get(self, mapping, name):
        name = name.lower().rstrip(".")
        if name in self.fail:
            raise DnsUnavailable("unavailable: %s" % name)
        return mapping.get(name, [])

    def txt(self, name):
        return list(self._get(self.txt_records, name))

    def a(self, name):
        return list(self._get(self.a_records, name))

    def mx(self, name):
        return list(self._get(self.mx_records, name))


# --------------------------------------------------------------------------
# SPF evaluation (RFC 7208 lookup budget)
# --------------------------------------------------------------------------


@dataclass
class SpfState:
    count: int = 0
    visited: Set[str] = field(default_factory=set)
    detail: List[str] = field(default_factory=list)
    permerror: bool = False
    limit_error: bool = False

    def spend(self, amount: int, label: str) -> bool:
        self.count += amount
        self.detail.append("%s (+%d => %d/%d)" % (label, amount, self.count, SPF_LIMIT))
        if self.count > SPF_LIMIT:
            self.limit_error = True
            self.permerror = True
            return False
        return True


def _expand(value: str, domain: str, ip: str) -> str:
    return (value.replace("%{d}", domain).replace("%{D}", domain)
            .replace("%{i}", ip).replace("%{l}", ip))


def _matches_cidr(ip_text: str, candidate: str) -> bool:
    try:
        address = ipaddress.ip_address(ip_text)
        network = ipaddress.ip_network(candidate, strict=False)
        return address in network
    except ValueError:
        return False


QUALIFIER_RESULT = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


def evaluate_spf(domain: str, resolver, state: Optional[SpfState] = None,
                 ip: str = "192.0.2.1", depth: int = 0,
                 path: Optional[Set[str]] = None) -> str:
    state = state or SpfState()
    name = domain.lower().rstrip(".")
    current_path = set() if path is None else set(path)
    if name in current_path or depth > MAX_SPF_DEPTH:
        state.permerror = True
        state.detail.append("SPF recursion loop/depth limit at %s" % name)
        return "permerror"
    state.visited.add(name)
    current_path.add(name)

    try:
        records = [record for record in resolver.txt(name)
                   if record.lower().startswith("v=spf1")]
    except DnsUnavailable:
        state.detail.append("SPF TXT lookup unavailable for %s" % name)
        return "unverified"
    if not records:
        state.detail.append("no SPF TXT record at %s" % name)
        return "none"
    if len(records) > 1:
        state.permerror = True
        state.detail.append("multiple SPF records at %s" % name)
        return "permerror"

    tokens = records[0].split()[1:]
    redirect: Optional[str] = None
    for token in tokens:
        if not token:
            continue
        lowered = token.lower()
        if lowered.startswith("redirect=") or lowered.startswith("exp="):
            if lowered.startswith("redirect="):
                redirect = _expand(token.split("=", 1)[1], name, ip)
            continue
        qualifier = "+"
        if token[0] in QUALIFIER_RESULT:
            qualifier, token = token[0], token[1:]
        mechanism = token.lower()
        if mechanism == "all":
            return QUALIFIER_RESULT[qualifier]
        if mechanism.startswith("ip4:") or mechanism.startswith("ip6:"):
            if _matches_cidr(ip, token.split(":", 1)[1]):
                return QUALIFIER_RESULT[qualifier]
            continue
        if mechanism.startswith("include:"):
            target = _expand(token.split(":", 1)[1], name, ip)
            if not state.spend(1, "include:%s" % target):
                return "permerror"
            nested = evaluate_spf(target, resolver, state, ip, depth + 1, current_path)
            if nested == "permerror":
                state.permerror = True
                return "permerror"
            if nested == "pass":
                return QUALIFIER_RESULT[qualifier]
            continue
        if mechanism == "a" or mechanism.startswith("a:") or mechanism.startswith("a/") or mechanism.startswith("a//"):
            if not state.spend(1, "a:%s" % name):
                return "permerror"
            try:
                hosts = resolver.a(name)
            except DnsUnavailable:
                state.detail.append("A lookup unavailable for %s" % name)
                continue
            if ip in hosts:
                return QUALIFIER_RESULT[qualifier]
            continue
        if mechanism == "mx" or mechanism.startswith("mx:") or mechanism.startswith("mx/"):
            try:
                exchanges = resolver.mx(name)
            except DnsUnavailable:
                state.detail.append("MX lookup unavailable for %s" % name)
                continue
            if not state.spend(1 + len(exchanges), "mx:%s (%d records)" % (name, len(exchanges))):
                return "permerror"
            for _preference, host in exchanges:
                try:
                    if ip in resolver.a(host):
                        return QUALIFIER_RESULT[qualifier]
                except DnsUnavailable:
                    state.detail.append("MX host A lookup unavailable: %s" % host)
            continue
        if mechanism.startswith("exists:"):
            target = _expand(token.split(":", 1)[1], name, ip)
            if not state.spend(1, "exists:%s" % target):
                return "permerror"
            try:
                if resolver.a(target):
                    return QUALIFIER_RESULT[qualifier]
            except DnsUnavailable:
                state.detail.append("exists lookup unavailable: %s" % target)
            continue
        if mechanism.startswith("ptr"):
            if not state.spend(1, "ptr:%s" % name):
                return "permerror"
            state.detail.append("ptr mechanism not evaluated (deprecated)")
            continue
        state.permerror = True
        state.detail.append("unknown or invalid mechanism: %s" % token)
        return "permerror"

    if redirect:
        if not state.spend(1, "redirect=%s" % redirect):
            return "permerror"
        return evaluate_spf(redirect, resolver, state, ip, depth + 1, current_path)
    return "neutral"


def spf_result(domain: str, resolver, ip: str = "192.0.2.1") -> dict:
    state = SpfState()
    outcome = evaluate_spf(domain, resolver, state, ip)
    broken = state.permerror or outcome == "permerror"
    return {
        "outcome": outcome,
        "status": "permerror" if broken else ("unverified" if outcome == "unverified" else "ok"),
        "lookup_count": state.count,
        "lookup_limit": SPF_LIMIT,
        "limit_exceeded": state.limit_error,
        "detail": state.detail,
        "fix": ("Reduce nested include:/a/mx mechanisms (currently %d/%d lookups)"
                % (state.count, SPF_LIMIT)) if state.limit_error else "",
    }


# --------------------------------------------------------------------------
# DKIM / DMARC discovery and grading
# --------------------------------------------------------------------------


def dkim_result(domain: str, resolver, selectors: Sequence[str] = COMMON_SELECTORS) -> dict:
    checked: List[str] = []
    found: List[str] = []
    unavailable = False
    try:
        dmarc = resolver.txt("_dmarc." + domain)
    except DnsUnavailable:
        dmarc = []
        unavailable = True
    if any("dkim=none" in record.lower() for record in dmarc):
        return {"status": "not_expected", "checked": [], "found": [], "unverified": unavailable,
                "fix": ""}
    for selector in selectors:
        checked.append(selector)
        try:
            records = resolver.txt("%s._domainkey.%s" % (selector, domain))
        except DnsUnavailable:
            unavailable = True
            continue
        if any("v=dkim1" in record.lower() or
               ("k=rsa" in record.lower() and "p=" in record.lower())
               for record in records):
            found.append(selector)
    if found:
        return {"status": "present", "checked": checked, "found": found,
                "unverified": unavailable, "fix": ""}
    return {"status": "unverified" if unavailable else "missing",
            "checked": checked, "found": found, "unverified": unavailable,
            "fix": "Publish a DKIM record or confirm no DKIM signing is intended (dkim=none in DMARC)."}


def dmarc_result(domain: str, resolver) -> dict:
    try:
        records = [record for record in resolver.txt("_dmarc." + domain)
                   if record.lower().startswith("v=dmarc1")]
    except DnsUnavailable:
        return {"present": False, "policy": None, "pct": None, "rua": None,
                "unverified": True, "fix": "DNS lookup unavailable; verify DMARC manually."}
    if not records:
        return {"present": False, "policy": None, "pct": None, "rua": None,
                "unverified": False, "fix": "Publish a DMARC TXT record at _dmarc.%s" % domain}
    tags: Dict[str, str] = {}
    for part in records[0].split(";"):
        if "=" in part:
            key, value = part.strip().split("=", 1)
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p", "none")
    rua = tags.get("rua")
    pct = tags.get("pct", "100")
    try:
        percentage = int(pct)
    except ValueError:
        percentage = 100
    fixes: List[str] = []
    if policy == "none":
        fixes.append("Move DMARC policy from p=none to p=quarantine, then p=reject.")
    elif policy == "quarantine":
        fixes.append("Move DMARC policy from p=quarantine to p=reject once alignment is verified.")
    if not rua:
        fixes.append("Add rua=mailto:... to receive aggregate reports.")
    if percentage < 100:
        fixes.append("Set pct=100 after a successful rollout.")
    return {"present": True, "policy": policy, "pct": percentage, "rua": rua,
            "unverified": False, "fixes": fixes,
            "fix": " ".join(fixes)}


def grade_domain(spf: dict, dkim: dict, dmarc: dict) -> Tuple[str, List[str], List[str]]:
    hard: List[str] = []
    soft: List[str] = []
    fixes: List[str] = []
    unverified = spf["status"] == "unverified" or dkim["status"] == "unverified" or dmarc.get("unverified")
    if spf["status"] == "permerror":
        hard.append("SPF permerror: %d/%d DNS lookups" % (spf["lookup_count"], SPF_LIMIT))
        fixes.append(spf["fix"])
    elif spf["outcome"] == "none":
        hard.append("No SPF record")
        fixes.append("Publish a v=spf1 TXT record listing your mail senders.")
    if dkim["status"] == "missing":
        hard.append("No DKIM selector found")
        fixes.append(dkim["fix"])
    if not dmarc["present"] and not dmarc.get("unverified"):
        hard.append("No DMARC record")
        fixes.append(dmarc["fix"])
    elif dmarc["present"]:
        if dmarc["policy"] == "none":
            hard.append("DMARC policy is p=none (monitor-only)")
        elif dmarc["policy"] == "quarantine":
            soft.append("DMARC policy is p=quarantine (not enforced)")
        if dmarc.get("pct", 100) and dmarc["pct"] < 100:
            soft.append("DMARC pct is %s%%" % dmarc["pct"])
        if not dmarc.get("rua"):
            soft.append("DMARC has no rua= aggregate-report address")
        fixes.extend(dmarc.get("fixes", []))
    if unverified:
        soft.append("Some DNS lookups were unavailable; result is inconclusive")
        fixes.append("Retry the audit; unverified checks are never reported as broken.")
    issues = hard + soft
    if hard:
        return "RED", issues, list(dict.fromkeys(fixes))
    if issues:
        return "YELLOW", issues, list(dict.fromkeys(fixes))
    return "GREEN", [], []


def check_domain(domain: str, resolver, selectors: Sequence[str]) -> dict:
    spf = spf_result(domain, resolver)
    dkim = dkim_result(domain, resolver, selectors)
    dmarc = dmarc_result(domain, resolver)
    grade, issues, fixes = grade_domain(spf, dkim, dmarc)
    return {"domain": domain, "grade": grade, "spf": spf, "dkim": dkim,
            "dmarc": dmarc, "issues": issues, "fixes": fixes,
            "checked_at": datetime.now(timezone.utc).isoformat()}


def read_domains(path: str) -> List[str]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise AuditError("cannot read domains file %s: %s" % (path, exc.strerror or "error"))
    domains: List[str] = []
    seen: Set[str] = set()
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip().lower().rstrip(".")
        if entry and entry not in seen:
            seen.add(entry)
            domains.append(entry)
    if not domains:
        raise AuditError("no domains found in %s" % path)
    return domains


def check_domains(path: str, resolver, selectors: Sequence[str], workers: int = 8) -> dict:
    domains = read_domains(path)
    results: Dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(check_domain, domain, resolver, selectors): domain for domain in domains}
        for future in as_completed(futures):
            domain = futures[future]
            try:
                results[domain] = future.result()
            except Exception as exc:
                results[domain] = {"domain": domain, "grade": "YELLOW",
                                   "issues": ["Audit could not complete: %s" % type(exc).__name__],
                                   "fixes": ["Retry the audit; the result is inconclusive."],
                                   "spf": {}, "dkim": {}, "dmarc": {},
                                   "checked_at": datetime.now(timezone.utc).isoformat()}
    ordered = [results[domain] for domain in domains]
    counts = {grade: sum(1 for item in ordered if item["grade"] == grade)
              for grade in ("GREEN", "YELLOW", "RED")}
    return {"tool": "dnsmail-audit", "version": __version__,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "domains_checked": len(domains), "counts": counts, "results": ordered}


# --------------------------------------------------------------------------
# DMARC aggregate report ingestion (.xml / .xml.gz / .zip)
# --------------------------------------------------------------------------


def _local_tag(tag: str) -> str:
    return tag.split("}")[-1].split(":")[-1].lower() if isinstance(tag, str) else ""


def _first_text(element: ET.Element, tag: str) -> str:
    for candidate in element.iter():
        if _local_tag(candidate.tag) == tag and candidate.text:
            return candidate.text.strip()
    return ""


def _find_all(element: ET.Element, tag: str) -> List[ET.Element]:
    return [candidate for candidate in element.iter() if _local_tag(candidate.tag) == tag]


def _safe_xml(text: str, source: str) -> ET.Element:
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        raise AuditError("report exceeds %d bytes: %s" % (MAX_REPORT_BYTES, source))
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
        raise AuditError("DOCTYPE/ENTITY declarations are not allowed: %s" % source)
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise AuditError("invalid XML in %s: %s" % (source, exc))


def report_documents(path: str) -> List[Tuple[str, bytes]]:
    source = Path(path)
    if not source.exists():
        raise AuditError("report path not found: %s" % path)
    files = [source] if source.is_file() else sorted(
        item for item in source.rglob("*") if item.is_file()
        and item.name.lower().endswith((".xml", ".gz", ".zip")))
    if not files:
        raise AuditError("no .xml/.xml.gz/.zip reports found in %s" % path)
    documents: List[Tuple[str, bytes]] = []
    for item in files:
        name = item.name.lower()
        try:
            if name.endswith(".gz"):
                with gzip.open(item, "rb") as handle:
                    documents.append((str(item), handle.read(MAX_REPORT_BYTES + 1)))
            elif name.endswith(".zip"):
                with zipfile.ZipFile(item) as archive:
                    members = [info for info in archive.infolist()
                               if not info.is_dir() and info.filename.lower().endswith(".xml")]
                    if len(members) > MAX_ZIP_MEMBERS:
                        raise AuditError("too many ZIP members in %s" % item)
                    for info in members:
                        if info.file_size > MAX_REPORT_BYTES:
                            raise AuditError("ZIP member too large in %s" % item)
                        with archive.open(info) as member:
                            payload = member.read(MAX_REPORT_BYTES + 1)
                        if len(payload) > MAX_REPORT_BYTES:
                            raise AuditError("ZIP member expands beyond %d bytes in %s" % (
                                MAX_REPORT_BYTES, item))
                        documents.append(("%s!%s" % (item, info.filename), payload))
            else:
                documents.append((str(item), item.read_bytes()[:MAX_REPORT_BYTES + 1]))
        except (OSError, zipfile.BadZipFile, EOFError) as exc:
            raise AuditError("cannot read %s: %s" % (item, type(exc).__name__))
    return documents


def _auth_pass(auth: ET.Element, name: str) -> bool:
    for element in auth.iter():
        if _local_tag(element.tag) == name and _first_text(element, "result").lower() == "pass":
            return True
    return False


def parse_aggregate(data: bytes, source: str) -> dict:
    text = data.decode("utf-8", "replace")
    root = _safe_xml(text, source)
    policy = _find_all(root, "policy_published")
    records = _find_all(root, "record")
    summary = {
        "report_id": _first_text(root, "report_id"),
        "domain": _first_text(policy[0], "domain") if policy else _first_text(root, "domain"),
        "policy": _first_text(policy[0], "p") if policy else "",
        "sp": _first_text(policy[0], "sp") if policy else "",
        "pct": _first_text(policy[0], "pct") if policy else "",
        "begin": _first_text(root, "begin"),
        "end": _first_text(root, "end"),
        "source": os.path.basename(source.split("!")[0]),
        "messages": 0, "dmarc_pass": 0, "spf_pass": 0, "dkim_pass": 0,
        "failing_ips": [],
    }
    ip_counts: Dict[str, int] = {}
    for record in records:
        count_text = _first_text(record, "count") or "0"
        try:
            count = int(count_text)
        except ValueError:
            count = 0
        summary["messages"] += count
        evaluation = _find_all(record, "policy_evaluated")
        auth = _find_all(record, "auth_results")
        if evaluation:
            # DMARC alignment is reported through the dkim/spf results in
            # policy_evaluated; a separate dmarc element is not always present.
            explicit = _first_text(evaluation[0], "dmarc").lower()
            # DMARC passes when at least one of SPF/DKIM is aligned and pass.
            # An explicit <dmarc> result, when present, is authoritative.
            aligned = (explicit == "pass") if explicit else (
                _first_text(evaluation[0], "dkim").lower() == "pass"
                or _first_text(evaluation[0], "spf").lower() == "pass")
            if aligned:
                summary["dmarc_pass"] += count
            else:
                source_ip = _first_text(record, "source_ip")
                ip_counts[source_ip] = ip_counts.get(source_ip, 0) + count
        if auth:
            if _auth_pass(auth[0], "spf"):
                summary["spf_pass"] += count
            if _auth_pass(auth[0], "dkim"):
                summary["dkim_pass"] += count
    summary["failing_ips"] = [ip for ip, _ in sorted(ip_counts.items(), key=lambda pair: -pair[1])[:5]]
    return summary


def parse_reports(path: str) -> dict:
    documents = report_documents(path)
    reports: List[dict] = []
    unreadable: List[dict] = []
    for source, data in documents:
        try:
            reports.append(parse_aggregate(data, source))
        except AuditError as exc:
            unreadable.append({"source": os.path.basename(source.split("!")[0]), "reason": str(exc)})
    by_domain: Dict[str, dict] = {}
    for report in reports:
        domain = report["domain"] or "(unknown)"
        entry = by_domain.setdefault(domain, {"domain": domain, "messages": 0, "dmarc_pass": 0,
                                              "spf_pass": 0, "dkim_pass": 0, "reports": 0,
                                              "failing_ips": [], "policies": set()})
        for key in ("messages", "dmarc_pass", "spf_pass", "dkim_pass"):
            entry[key] += report[key]
        entry["reports"] += 1
        entry["failing_ips"].extend(report["failing_ips"])
        if report["policy"]:
            entry["policies"].add(report["policy"])
        entry["failing_ips"] = list(dict.fromkeys(entry["failing_ips"]))[:5]
    domains = []
    for domain, entry in sorted(by_domain.items()):
        entry["policies"] = sorted(entry.pop("policies"))
        rate = (100.0 * entry["dmarc_pass"] / entry["messages"]) if entry["messages"] else 0.0
        entry["dmarc_pass_rate"] = round(rate, 1)
        entry["grade"] = "GREEN" if rate >= 95 else ("YELLOW" if rate >= 80 else "RED")
        domains.append(entry)
    return {"tool": "dnsmail-audit", "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": path, "reports_parsed": len(reports), "unreadable": unreadable,
            "domains": domains}


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------


def render_check(report: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, sort_keys=True)
    counts = report["counts"]
    heading = "dnsmail-audit: %d domain(s) — RED=%d YELLOW=%d GREEN=%d" % (
        report["domains_checked"], counts["RED"], counts["YELLOW"], counts["GREEN"])
    if fmt == "html":
        rows = []
        for item in report["results"]:
            issues = html.escape("; ".join(item["issues"]) or "No issues")
            fixes = html.escape("; ".join(item["fixes"]) or "None")
            spf = item.get("spf", {})
            dkim = item.get("dkim", {})
            dmarc = item.get("dmarc", {})
            rows.append(
                "<tr><td>%s</td><td class='%s'>%s</td><td>%d/%d %s</td><td>%s</td>"
                "<td>%s</td><td>%s</td><td>%s</td></tr>" % (
                    html.escape(item["domain"]), item["grade"].lower(), item["grade"],
                    spf.get("lookup_count", 0), spf.get("lookup_limit", SPF_LIMIT),
                    html.escape(spf.get("status", "unknown")),
                    html.escape(dkim.get("status", "unknown")),
                    html.escape(str(dmarc.get("policy") or "absent")),
                    issues, fixes))
        return ("<!doctype html><html><head><meta charset='utf-8'><title>dnsmail-audit</title>"
                "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#222}"
                "table{border-collapse:collapse;width:100%%}th,td{border:1px solid #ddd;padding:.5rem;"
                "text-align:left;font-size:.9rem}.red{color:#b00020;font-weight:bold}"
                ".yellow{color:#9a6700;font-weight:bold}.green{color:#137333;font-weight:bold}"
                "</style></head><body><h1>Email authentication audit</h1><p>%s</p>"
                "<table><thead><tr><th>Domain</th><th>Grade</th><th>SPF lookups</th><th>DKIM</th>"
                "<th>DMARC</th><th>Issues</th><th>Fix</th></tr></thead><tbody>%s</tbody></table>"
                "<p>Generated %s</p></body></html>" % (html.escape(heading), "".join(rows),
                                                       html.escape(report["checked_at"])))
    lines = [heading, "", "%-28s %-8s %-12s %-12s %-12s %s" % (
        "DOMAIN", "GRADE", "SPF", "DKIM", "DMARC", "FIRST FIX")]
    for item in report["results"]:
        spf = item.get("spf", {})
        dkim = item.get("dkim", {})
        dmarc = item.get("dmarc", {})
        lines.append("%-28s %-8s %-12s %-12s %-12s %s" % (
            item["domain"][:28], item["grade"],
            "%d/%d %s" % (spf.get("lookup_count", 0), spf.get("lookup_limit", SPF_LIMIT),
                          spf.get("status", "?")),
            dkim.get("status", "?")[:12], str(dmarc.get("policy") or "absent")[:12],
            (item["fixes"] or ["none"])[0][:60]))
    return "\n".join(lines)


def render_reports(report: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, sort_keys=True)
    lines = ["dnsmail-audit: %d report(s), %d domain(s), %d unreadable" % (
        report["reports_parsed"], len(report["domains"]), len(report["unreadable"])),
        "", "%-28s %-8s %-10s %-9s %-9s %s" % (
            "DOMAIN", "GRADE", "MESSAGES", "DMARC OK", "SPF OK", "POLICIES")]
    for entry in report["domains"]:
        lines.append("%-28s %-8s %-10d %-9s %-9s %s" % (
            entry["domain"][:28], entry["grade"], entry["messages"],
            "%s%%" % entry["dmarc_pass_rate"],
            "%d" % entry["spf_pass"], ",".join(entry["policies"]) or "-"))
    for issue in report["unreadable"]:
        lines.append("  ! %s: %s" % (issue["source"], issue["reason"]))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnsmail-audit",
        description="Batch SPF/DKIM/DMARC audit with local DMARC report parsing.")
    parser.add_argument("--version", action="version", version="dnsmail-audit " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="audit a domains.txt file")
    check.add_argument("domains_file")
    check.add_argument("--format", choices=("table", "json", "html"), default="table")
    check.add_argument("--selector", "--selectors", dest="selectors", action="append", default=[],
                       metavar="NAME", help="DKIM selector to probe (repeatable)")
    check.add_argument("--timeout", type=float, default=1.5, help="DNS timeout per resolver")
    check.add_argument("--resolver", action="append", default=[], metavar="IP",
                       help="DNS resolver IP (repeatable, default 1.1.1.1 then 8.8.8.8)")
    check.add_argument("--workers", type=int, default=8)
    check.add_argument("--ip", default="192.0.2.1", help="synthetic sender IP for SPF evaluation")

    reports = sub.add_parser("parse-reports", help="summarize DMARC aggregate reports")
    reports.add_argument("path", help="directory or .xml/.xml.gz/.zip file")
    reports.add_argument("--format", choices=("table", "json"), default="table")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "check":
            if not math.isfinite(args.timeout) or args.timeout <= 0:
                raise AuditError("--timeout must be a finite positive number")
            if args.workers < 1:
                raise AuditError("--workers must be at least 1")
            selectors = args.selectors or list(COMMON_SELECTORS)
            resolver = DNSResolver(args.resolver or DEFAULT_RESOLVERS, args.timeout)
            report = check_domains(args.domains_file, resolver, selectors, args.workers)
            print(render_check(report, args.format))
            return EXIT_RED if report["counts"]["RED"] else EXIT_OK
        report = parse_reports(args.path)
        print(render_reports(report, args.format))
        return EXIT_OK
    except (AuditError, OSError, ValueError) as exc:
        print("dnsmail-audit: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("dnsmail-audit: error: interrupted", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
