#!/usr/bin/env python3
"""Check a domain's MX, SPF, DMARC and DKIM records and write the status files.

Uses only the standard library and the `dig` binary (preinstalled on GitHub's
Ubuntu runners), so the workflow needs no dependency install.

Writes:
  dns-status.md  the table published between the README markers
  status.json    shields.io endpoint badge data

and, when GITHUB_OUTPUT is set, these step outputs:
  score, dmarc_policy, query_error, regressed
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

PASS, WARN, FAIL, INFO_MISSING = "✅", "⚠️", "❌", "➖"

DEFAULT_SELECTORS = ["default", "google", "google2", "k1", "dkim", "mail", "selector1", "selector2"]

# NOERROR and NXDOMAIN are real answers: "these records" or "no such name".
# Anything else (SERVFAIL, REFUSED, ...) means we don't know, which is not the same as "absent".
ANSWER_RCODES = {"NOERROR", "NXDOMAIN"}


class QueryError(Exception):
    """The resolver gave no usable answer; the record may or may not exist."""


@dataclass
class Row:
    status: str
    value: str


# ---------------------------------------------------------------- DNS lookups

_STATUS_RE = re.compile(r"status: ([A-Z]+)")


def parse_dig(output: str, rtype: str) -> tuple[str, list[str]]:
    """Return (rcode, rdata list) from `dig +noall +comments +answer` output.

    Only answer lines of the requested type are kept, so a CNAME that dig
    followed is skipped and the TXT it points to is returned.
    """
    statuses = _STATUS_RE.findall(output)
    if not statuses:
        raise QueryError("no response header in dig output")
    rcode = statuses[-1]

    records = []
    for line in output.splitlines():
        if not line or line.startswith(";"):
            continue
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[2] == "IN" and parts[3] == rtype:
            records.append(parts[4])
    return rcode, records


def join_txt(rdata: str) -> str:
    """Join a TXT record's quoted strings the way RFC 7208 says: no separator."""
    out, i, inside = [], 0, False
    while i < len(rdata):
        c = rdata[i]
        if c == '"':
            inside = not inside
        elif inside and c == "\\" and i + 1 < len(rdata):
            if rdata[i + 1 : i + 4].isdigit() and len(rdata[i + 1 : i + 4]) == 3:
                out.append(chr(int(rdata[i + 1 : i + 4])))
                i += 3
            else:
                out.append(rdata[i + 1])
                i += 1
        elif inside:
            out.append(c)
        i += 1
    return "".join(out)


def dig_query(name: str, rtype: str) -> list[str]:
    """Look up name/rtype. Returns rdata strings; [] when the name has none."""
    try:
        proc = subprocess.run(
            ["dig", "+noall", "+comments", "+answer", "+time=5", "+tries=3", name, rtype],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise QueryError(f"{rtype} {name}: {e}") from e
    if proc.returncode != 0:
        raise QueryError(f"{rtype} {name}: dig exited {proc.returncode}")
    rcode, records = parse_dig(proc.stdout, rtype)
    if rcode not in ANSWER_RCODES:
        raise QueryError(f"{rtype} {name}: {rcode}")
    if rtype == "TXT":
        records = [join_txt(r) for r in records]
    return records


Resolver = Callable[[str, str], list[str]]


# ---------------------------------------------------------------- evaluation


def evaluate_mx(records: list[str]) -> Row:
    mx = []
    for r in records:
        pref, _, host = r.partition(" ")
        mx.append((int(pref), host.strip()))
    if not mx:
        return Row(FAIL, "Not configured")
    # Null MX (RFC 7505): the domain says it accepts no mail.
    if len(mx) == 1 and mx[0][1] == ".":
        return Row(FAIL, "null MX")
    return Row(PASS, min(mx)[1])


_SPF_ALL_RE = re.compile(r"^([-~?+]?)all$", re.IGNORECASE)


def spf_records(txts: list[str]) -> list[str]:
    return [t for t in txts if re.match(r"(?i)v=spf1(\s|$)", t)]


def evaluate_spf(txts: list[str]) -> Row:
    spf = spf_records(txts)
    if not spf:
        return Row(FAIL, "Not configured")
    if len(spf) > 1:
        # RFC 7208 4.5: more than one SPF record is a permerror.
        return Row(FAIL, "multiple records")

    terms = spf[0].split()[1:]
    for term in terms:
        m = _SPF_ALL_RE.match(term)
        if m:
            qualifier = m.group(1) or "+"
            shown = f"{m.group(1)}all"
            # -all and ~all limit senders; ?all and +all let anyone send.
            return Row(PASS if qualifier in "-~" else FAIL, shown)
    if any(t.lower().startswith("redirect=") for t in terms):
        return Row(PASS, "redirect")
    return Row(WARN, "missing all")


SPF_LOOKUP_LIMIT = 10
_SPF_TERM_RE = re.compile(r"(?i)^[-~?+]?([a-z][a-z0-9_.-]*)([:=/]?)(.*)$")


class SpfError(Exception):
    """The SPF record can't be evaluated (an RFC 7208 permerror)."""


def count_spf_lookups(record: str, resolve: Resolver, seen: frozenset[str] = frozenset()) -> int:
    """Count the DNS lookups evaluating this record takes, following include: and redirect=.

    RFC 7208 4.6.4 allows at most 10. include, a, mx, ptr, exists and redirect
    each cost one; ip4, ip6 and all cost none. Raises SpfError for an include or
    redirect loop, or one pointing at a domain without exactly one SPF record.
    """
    terms = record.split()[1:]
    has_all = any(_SPF_ALL_RE.match(t) for t in terms)
    count = 0
    for term in terms:
        m = _SPF_TERM_RE.match(term)
        if not m:
            continue
        name, sep, arg = m.group(1).lower(), m.group(2), m.group(3)
        if sep == "=":
            # redirect= is ignored when the record has an all mechanism (RFC 7208 6.1).
            if name == "redirect" and not has_all:
                count += 1 + _nested_spf_lookups(arg, resolve, seen)
        elif name == "include" and sep == ":":
            count += 1 + _nested_spf_lookups(arg, resolve, seen)
        elif name in ("a", "mx", "ptr", "exists"):
            count += 1
    return count


def _nested_spf_lookups(domain: str, resolve: Resolver, seen: frozenset[str]) -> int:
    domain = domain.strip().rstrip(".").lower()
    if "%" in domain:
        return 0  # macro: depends on the message being checked, so it can't be followed here
    if domain in seen:
        raise SpfError(f"include loop: {domain}")
    records = spf_records(resolve(domain, "TXT"))
    if len(records) != 1:
        raise SpfError(f"broken include: {domain}")
    return count_spf_lookups(records[0], resolve, seen | {domain})


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


def evaluate_dmarc(txts: list[str]) -> tuple[Row, str, bool]:
    """Return (row, policy, has_rua). Only p=reject for all mail and all subdomains passes."""
    dmarc = [t for t in txts if re.match(r"v=DMARC1\s*(;|$)", t)]
    if not dmarc:
        return Row(FAIL, "Not configured"), "missing", False
    if len(dmarc) > 1:
        # RFC 7489 6.6.3: more than one record means no DMARC policy applies.
        return Row(FAIL, "multiple records"), "invalid", False

    tags = parse_tags(dmarc[0])
    policy = tags.get("p", "").lower()
    has_rua = "rua" in tags
    if policy not in ("reject", "quarantine", "none"):
        return Row(FAIL, "p=unknown"), "unknown", has_rua

    if policy != "reject":
        return Row(WARN, f"p={policy}"), policy, has_rua

    # p=reject only passes if it covers all mail and subdomains get it too.
    # sp= (subdomains) defaults to p=, and np= (subdomains that don't exist,
    # RFC 9091) defaults to sp=. So np= only needs reporting when it's set
    # explicitly; a weak sp= is already reported. Unknown values fall back too.
    weaker = []
    pct = tags.get("pct", "100")
    if pct != "100":
        weaker.append(f"pct={pct}")
    for tag in ("sp", "np"):
        value = tags.get(tag, "").lower()
        if value in ("quarantine", "none"):
            weaker.append(f"{tag}={value}")
    if weaker:
        return Row(WARN, "; ".join(["p=reject", *weaker])), policy, has_rua
    return Row(PASS, "p=reject"), policy, has_rua


def is_dkim_record(txt: str) -> bool:
    # v=DKIM1 is only RECOMMENDED (RFC 6376 3.6.1); p= is the required tag.
    tags = parse_tags(txt)
    return tags.get("v") == "DKIM1" or "p" in tags


@dataclass
class Result:
    rows: dict[str, Row]
    score: int
    dmarc_policy: str
    query_errors: list[str]
    notices: list[str]


def check(domain: str, selectors: list[str], resolve: Resolver) -> Result:
    errors: list[str] = []
    notices: list[str] = []

    def lookup(name: str, rtype: str) -> list[str]:
        try:
            return resolve(name, rtype)
        except QueryError as e:
            errors.append(str(e))
            return []

    mx = evaluate_mx(lookup(domain, "MX"))
    apex_txts = lookup(domain, "TXT")
    spf = evaluate_spf(apex_txts)
    if spf.status != FAIL:
        try:
            lookups = count_spf_lookups(spf_records(apex_txts)[0], resolve, frozenset({domain}))
        except SpfError as e:
            spf = Row(FAIL, str(e))
        except QueryError as e:
            errors.append(str(e))
        else:
            notices.append(f"SPF uses {lookups}/{SPF_LOOKUP_LIMIT} DNS lookups")
            if lookups > SPF_LOOKUP_LIMIT:
                spf = Row(FAIL, f"{lookups} lookups (max {SPF_LOOKUP_LIMIT})")
    dmarc, policy, has_rua = evaluate_dmarc(lookup(f"_dmarc.{domain}", "TXT"))
    if dmarc.status != FAIL and not has_rua:
        notices.append("Consider adding DMARC aggregate reporting (rua=)")

    dkim = Row(INFO_MISSING, "not detected")
    for selector in selectors:
        if any(is_dkim_record(t) for t in lookup(f"{selector}._domainkey.{domain}", "TXT")):
            dkim = Row(PASS, selector)
            break

    rows = {"MX": mx, "SPF": spf, "DMARC": dmarc, "DKIM": dkim}
    score = sum(rows[k].status == PASS for k in ("MX", "SPF", "DMARC"))
    return Result(rows, score, policy, errors, notices)


# ---------------------------------------------------------------- output


def render_table(result: Result, timestamp: str) -> str:
    lines = ["| Record | Status | Value |", "|--------|--------|-------|"]
    for name, row in result.rows.items():
        lines.append(f"| {name} | {row.status} | `{row.value}` |")
    lines += ["", f"*Last changed: {timestamp} • Score: {result.score}/3 (DKIM informational).*"]
    return "\n".join(lines) + "\n"


def render_badge(result: Result) -> str:
    color = {3: "brightgreen", 2: "yellow"}.get(result.score, "red")
    badge = {
        "schemaVersion": 1,
        "label": "mail alignment",
        "message": f"{result.score}/3 · p={result.dmarc_policy}",
        "color": color,
    }
    return json.dumps(badge, ensure_ascii=False) + "\n"


def published_score(badge_path: Path) -> int | None:
    """Score in the badge file already committed, or None if unreadable."""
    try:
        message = json.loads(badge_path.read_text())["message"]
        return int(message.split("/", 1)[0])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def main(argv: list[str] | None = None, resolve: Resolver = dig_query) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--domain", default=os.environ.get("MAIL_DOMAIN", ""))
    parser.add_argument("--selectors", default=os.environ.get("DKIM_SELECTORS", ""))
    parser.add_argument("--out-dir", type=Path, default=Path("."))
    args = parser.parse_args(argv)

    domain = args.domain.strip().rstrip(".").lower()
    if not domain:
        print("::error::No domain set. Set the MAIL_DOMAIN repository variable "
              "(Settings → Secrets and variables → Actions → Variables).")
        return 2
    selectors = [s.strip() for s in re.split(r"[,\s]+", args.selectors) if s.strip()] or DEFAULT_SELECTORS

    result = check(domain, selectors, resolve)

    for name, row in result.rows.items():
        print(f"{name}: {row.status} {row.value}")
    for notice in result.notices:
        print(f"::notice::{notice}")
    for err in result.query_errors:
        print(f"::error::DNS query failed: {err}")
    print(f"::notice::Mail alignment score for {domain}: {result.score}/3")

    badge_path = args.out_dir / "status.json"
    previous = published_score(badge_path)
    query_error = bool(result.query_errors)
    regressed = not query_error and previous is not None and result.score < previous
    if query_error:
        print("::warning::One or more DNS queries failed; README and badge will not be updated this run")
    if regressed:
        print(f"::error::Score dropped from {previous}/3 to {result.score}/3")

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    (args.out_dir / "dns-status.md").write_text(render_table(result, timestamp))
    if not query_error:
        badge_path.write_text(render_badge(result))

    outputs = {
        "score": result.score,
        "dmarc_policy": result.dmarc_policy,
        "query_error": str(query_error).lower(),
        "regressed": str(regressed).lower(),
    }
    if gh_output := os.environ.get("GITHUB_OUTPUT"):
        with open(gh_output, "a") as f:
            for key, value in outputs.items():
                f.write(f"{key}={value}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
