#!/usr/bin/env python3
"""Normalize an operator-provided public disclosure metadata export to PAH JSONL.

This utility deliberately does not fetch source websites or report writeups. It
reads a local JSON array/object or JSONL export and keeps only bounded metadata
fields used by the Web2 reference retriever.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")
SECRET = re.compile(
    r"(?i)(\b(?:access[_-]?token|refresh[_-]?token|client[_-]?secret|api[_-]?key|password|passwd|authorization)"
    r"\b\s*[:=]\s*[\"']?)[^\s\"'&,<>]{4,}"
)


def text(value: object, limit: int) -> str:
    if isinstance(value, list):
        value = ", ".join(str(item) for item in value[:20])
    normalized = " ".join(str(value or "").split())
    normalized = SECRET.sub(r"\1[redacted]", normalized)
    normalized = BEARER.sub("Bearer [redacted]", normalized)
    normalized = EMAIL.sub("[redacted-email]", normalized)
    return normalized[:limit]


def source_url(value: object) -> str:
    raw = str(value or "").strip()
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        return ""
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))[:2000]


def records_from(path: Path):
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        first = ""
        while not first:
            first = handle.read(1)
            if not first:
                return
            if first.isspace():
                first = ""
        handle.seek(0)
        if first == "[":
            payload = json.load(handle)
            yield from payload if isinstance(payload, list) else []
            return
        try:
            payload = json.load(handle)
        except json.JSONDecodeError:
            handle.seek(0)
            for line in handle:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
            return
        if isinstance(payload, list):
            yield from payload
        elif isinstance(payload, dict):
            if payload.get("title") or payload.get("name"):
                yield payload
                return
            for key in ("items", "results", "data", "disclosures"):
                value = payload.get(key)
                if isinstance(value, list):
                    yield from value
                    return


def normalized_record(raw: object, source: str) -> dict[str, object] | None:
    if not isinstance(raw, dict):
        return None
    url = source_url(raw.get("source_url") or raw.get("report_url") or raw.get("url"))
    title = text(raw.get("title") or raw.get("name"), 220)
    if not url or not title:
        return None
    identifier = text(raw.get("id") or raw.get("report_id"), 100)
    result: dict[str, object] = {
        "reference_id": f"{source}:{identifier}" if identifier else "",
        "source": source[:80],
        "source_url": url,
        "title": title,
        "severity": text(raw.get("severity") or raw.get("impact"), 40),
        "weakness": text(
            raw.get("weakness") or raw.get("cwe_name") or raw.get("cwe") or raw.get("vulnerability_type") or raw.get("category"),
            120,
        ),
        "summary": text(raw.get("summary") or raw.get("description") or raw.get("excerpt"), 320),
        "technology": text(raw.get("technology") or raw.get("technologies") or raw.get("framework") or raw.get("stack"), 240),
        "workflow": text(raw.get("workflow") or raw.get("feature") or raw.get("affected_feature") or raw.get("component"), 240),
        "asset": text(raw.get("asset") or raw.get("asset_type") or raw.get("host_type") or raw.get("program_type"), 120),
        "method": text(raw.get("method") or raw.get("http_method") or raw.get("input_channel"), 40),
        "disclosed_at": text(raw.get("disclosed_at") or raw.get("disclosure_date"), 40),
    }
    if not identifier:
        result.pop("reference_id")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Operator-provided JSON or JSONL metadata export")
    parser.add_argument("output", type=Path, help="Destination JSONL index")
    parser.add_argument("--source", default="operator_curated", help="Short citation label stored with each record")
    parser.add_argument("--max-records", type=int, default=250_000)
    args = parser.parse_args()
    if not args.input.is_file() or args.input.stat().st_size > 256 * 1024 * 1024:
        parser.error("input must be a local file no larger than 256 MiB")
    if args.max_records < 1 or args.max_records > 250_000:
        parser.error("--max-records must be between 1 and 250000")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    seen: set[tuple[str, str]] = set()
    written = 0
    with args.output.open("w", encoding="utf-8") as output:
        for raw in records_from(args.input):
            record = normalized_record(raw, args.source)
            if not record:
                continue
            key = (str(record["source_url"]), str(record["title"]).casefold())
            if key in seen:
                continue
            seen.add(key)
            output.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            written += 1
            if written >= args.max_records:
                break
    print(f"Wrote {written} metadata records to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
