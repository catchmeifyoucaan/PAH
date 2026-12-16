"""Local, provenance-preserving retrieval over curated public disclosures.

The scanner never fetches a disclosure site or executes material from a
report. Operators may provide a metadata export as JSONL or a JSON array. Only
small, cited metadata snippets are returned as hypothesis inspiration.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MAX_INDEX_BYTES = 256 * 1024 * 1024
MAX_RECORDS = 250_000
_TOKEN = re.compile(r"[a-z0-9][a-z0-9+#._/-]{1,48}", re.I)
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")
_SECRET = re.compile(
    r"(?i)(\b(?:access[_-]?token|refresh[_-]?token|client[_-]?secret|api[_-]?key|password|passwd|authorization)"
    r"\b\s*[:=]\s*[\"']?)[^\s\"'&,<>]{4,}"
)
_WEIGHTS = {
    "title": 3.0,
    "summary": 2.0,
    "weakness": 2.5,
    "cwe": 2.5,
    "technology": 2.2,
    "workflow": 2.8,
    "asset": 1.7,
    "method": 1.4,
}


def _tokens(value: Any) -> set[str]:
    return {item.lower().strip("._/-") for item in _TOKEN.findall(str(value or "")) if len(item) > 1}


def _text(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    text = _SECRET.sub(r"\1[redacted]", text)
    text = _BEARER.sub("Bearer [redacted]", text)
    text = _EMAIL.sub("[redacted-email]", text)
    return text[:limit]


def _safe_url(value: Any) -> str:
    raw = str(value or "").strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        return ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))[:2000]


def _record_text(record: dict[str, Any], key: str) -> str:
    aliases = {
        "title": ("title", "name"),
        "summary": ("summary", "description", "excerpt"),
        "weakness": ("weakness", "cwe_name", "cwe", "vulnerability_type", "category"),
        "technology": ("technology", "technologies", "framework", "stack"),
        "workflow": ("workflow", "feature", "affected_feature", "component"),
        "asset": ("asset", "asset_type", "host_type", "program_type"),
        "method": ("method", "http_method", "input_channel"),
    }
    values = []
    for alias in aliases[key]:
        value = record.get(alias)
        if isinstance(value, list):
            values.extend(str(item) for item in value[:20])
        elif value is not None:
            values.append(str(value))
    return " ".join(values)[:4000]


@lru_cache(maxsize=2)
def _load_index(path_text: str, modified_ns: int, size: int) -> tuple[dict[str, Any], ...]:
    del modified_ns
    path = Path(path_text)
    if size > MAX_INDEX_BYTES:
        return ()
    records: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            first = ""
            while not first:
                character = handle.read(1)
                if not character:
                    return ()
                if not character.isspace():
                    first = character
            handle.seek(0)
            if first == "[":
                payload = json.load(handle)
                source = payload if isinstance(payload, list) else []
                for item in source[:MAX_RECORDS]:
                    if isinstance(item, dict):
                        records.append(item)
            else:
                for line in handle:
                    if len(records) >= MAX_RECORDS:
                        break
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(item, dict):
                        records.append(item)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return ()
    return tuple(records)


@lru_cache(maxsize=2)
def _token_index(path_text: str, modified_ns: int, size: int) -> tuple[tuple[dict[str, Any], dict[str, set[str]]], ...]:
    return tuple(
        (record, {key: _tokens(_record_text(record, key)) for key in _WEIGHTS})
        for record in _load_index(path_text, modified_ns, size)
    )


def _index_path(data_dir: str | Path | None) -> Path | None:
    configured = os.getenv("ENGINE_WEB_DISCLOSURE_INDEX", "").strip()
    path = Path(configured) if configured else Path(data_dir) / "web-disclosure-index.jsonl" if data_dir else None
    if path is None:
        return None
    try:
        stat = path.stat()
    except OSError:
        return None
    if not path.is_file() or stat.st_size > MAX_INDEX_BYTES:
        return None
    return path


def retrieve_disclosures(
    *,
    data_dir: str | Path | None,
    target_profile: dict[str, Any] | None,
    goals: list[str] | None = None,
    checkpoint: dict[str, Any] | None = None,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Return a small diverse reference set with citations and match reasons."""

    path = _index_path(data_dir)
    if path is None:
        return []
    stat = path.stat()
    corpus = _token_index(str(path), stat.st_mtime_ns, stat.st_size)
    index_updated_at = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()
    profile = target_profile if isinstance(target_profile, dict) else {}
    checkpoint = checkpoint if isinstance(checkpoint, dict) else {}
    technology_terms = [
        str(item.get("name") or "")
        for item in profile.get("technologies") or []
        if isinstance(item, dict) and item.get("name")
    ]
    context_terms = [
        *technology_terms,
        *(str(item) for item in profile.get("workflow_hints") or []),
        *(str(item.get("path") or item.get("url") or "") for item in profile.get("routes") or [] if isinstance(item, dict)),
        *(str(item.get("action") or "") for item in profile.get("forms") or [] if isinstance(item, dict)),
        *(str(item) for item in goals or []),
        str(checkpoint.get("next_focus") or ""),
        str(checkpoint.get("summary") or ""),
    ]
    query_tokens = _tokens(" ".join(context_terms))
    if not query_tokens:
        return []

    ranked: list[tuple[float, dict[str, Any], set[str]]] = []
    for record, fields in corpus:
        matched: set[str] = set()
        score = 0.0
        for name, weight in _WEIGHTS.items():
            overlap = query_tokens & fields[name]
            if overlap:
                score += weight * len(overlap) / max(2, len(fields[name]) ** 0.45)
                matched.update(overlap)
        for technology in technology_terms:
            tech_tokens = _tokens(technology)
            if tech_tokens and tech_tokens.issubset(fields["technology"]):
                score += 4.0
        if score <= 0 or not matched:
            continue
        source_url = _safe_url(record.get("source_url") or record.get("url") or record.get("report_url"))
        if not source_url:
            continue
        title = _text(record.get("title") or record.get("name"), 220)
        if not title:
            continue
        weakness = _text(record.get("weakness") or record.get("cwe_name") or record.get("cwe"), 120)
        summary = _text(record.get("summary") or record.get("description") or record.get("excerpt"), 320)
        normalized = {
            "reference_id": _text(record.get("reference_id"), 100)
            or (_text(record.get("id") or record.get("report_id"), 100) or hashlib.sha256(source_url.encode()).hexdigest()[:20]),
            "source": _text(record.get("source") or record.get("platform") or "operator_curated", 80),
            "source_url": source_url,
            "index_updated_at": index_updated_at,
            "source_id": _text(record.get("id") or record.get("report_id"), 100) or None,
            "title": title,
            "weakness": weakness,
            "severity": _text(record.get("severity") or record.get("impact"), 40),
            "summary": summary,
            "disclosed_at": _text(record.get("disclosed_at") or record.get("disclosure_date"), 40) or None,
        }
        ranked.append((score, normalized, matched))

    ranked.sort(key=lambda row: row[0], reverse=True)
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for score, record, matched in ranked:
        identity = (record["title"].casefold(), record["weakness"].casefold())
        if identity in seen:
            continue
        seen.add(identity)
        results.append(
            {
                **record,
                "match_score": round(score, 2),
                "matched_terms": sorted(matched)[:12],
                "use": "hypothesis inspiration only; not evidence for this scan",
            }
        )
        if len(results) >= max(1, min(12, int(limit))):
            break
    return results
