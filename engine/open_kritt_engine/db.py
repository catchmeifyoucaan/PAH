import hashlib
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any
from urllib.parse import urlsplit

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .assessment import database_fields, resource_snapshot
from .artifact_cleanup import POST_WORKSPACE_ID_OFFSET
from .models import Step, StepResultRow, Workflow
from .web_scope import is_protected_url, scope_state

RATE_LIMIT_RETRY_BASE_SECONDS = 60.0
RATE_LIMIT_RETRY_MAX_SECONDS = 10 * 60.0
QUEUED_SCAN_ADMISSION_LOCK = (0x6B726974, 0x71756575)

SURFACE_SOURCE_CONFIDENCE = {
    "scope": 1.0,
    "manual": 1.0,
    "uploaded": 1.0,
    "root": 1.0,
    "target": 1.0,
    "browser": 0.98,
    "browser_network": 0.98,
    "http_probe": 0.96,
    "crawl": 0.94,
    "form": 0.94,
    "recon": 0.92,
    "openapi": 0.90,
    "api_spec": 0.90,
    "javascript": 0.82,
    "wildcard_scope": 0.78,
    "historical_archive": 0.65,
    "discovered": 0.78,
    "context": 0.75,
}
SURFACE_LIVE_RESPONSE_SOURCES = {"browser", "browser_network", "crawl", "http_probe"}


def _surface_observations(item: dict[str, Any], *, scope_decision: str) -> list[dict[str, Any]]:
    observed_at = now_utc().isoformat()
    has_observation_source_override = "_observation_sources" in item
    raw_sources = item.get("_observation_sources") if has_observation_source_override else item.get("source") or "recon"
    source_values = raw_sources if isinstance(raw_sources, list) else str(raw_sources or "").split(",")
    sources = list(
        dict.fromkeys(
            value if value in SURFACE_SOURCE_CONFIDENCE else "context"
            for raw in source_values
            if (value := raw.strip())
        )
    )
    if not sources and not has_observation_source_override:
        sources = ["recon"]
    status = _surface_http_status(item.get("response_status", item.get("status")))
    try:
        confidence_override = float(item.get("confidence")) if item.get("confidence") is not None else None
    except (TypeError, ValueError):
        confidence_override = None
    if confidence_override is not None:
        confidence_override = max(0.0, min(1.0, confidence_override))
    return [
        {
            "source": source,
            "observed_at": observed_at,
            "confidence": confidence_override
            if confidence_override is not None
            else SURFACE_SOURCE_CONFIDENCE.get(source, 0.75),
            "scope_decision": scope_decision,
            **({"response_status": status} if source in SURFACE_LIVE_RESPONSE_SOURCES and status is not None else {}),
            **(
                {"content_type": str(item.get("content_type")).split(";", 1)[0][:120]}
                if source in SURFACE_LIVE_RESPONSE_SOURCES and item.get("content_type")
                else {}
            ),
        }
        for source in sources
    ]


def _surface_http_status(value: Any) -> int | None:
    try:
        status = int(value) if value is not None else None
    except (TypeError, ValueError):
        status = None
    return status if status is not None and 100 <= status <= 599 else None


def rate_limit_retry_delay(retry_count: int, provider_retry_after_seconds: float = 0.0) -> float:
    """Return the persistent retry delay for a rate-limited scan."""

    exponent = max(0, retry_count - 1)
    exponential_delay = (
        RATE_LIMIT_RETRY_MAX_SECONDS
        if exponent >= 8
        else min(RATE_LIMIT_RETRY_BASE_SECONDS * (2**exponent), RATE_LIMIT_RETRY_MAX_SECONDS)
    )
    provider_delay = max(0.0, float(provider_retry_after_seconds))
    return min(max(exponential_delay, provider_delay), RATE_LIMIT_RETRY_MAX_SECONDS)


def _json(value):
    return Jsonb(value) if value is not None else None


def _to_int(value):
    if isinstance(value, Decimal):
        return int(value)
    return int(value)


def configured_agent_skill_ids(scan: dict[str, Any]) -> list[int]:
    ids: list[int] = []

    def add(value):
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return
        if parsed > 0 and parsed not in ids:
            ids.append(parsed)

    configured = scan.get("agent_skill_ids")
    if configured is None:
        configured = scan.get("agentSkillIds")
    if isinstance(configured, list):
        for item in configured:
            add(item.get("id") if isinstance(item, dict) else item)

    config = scan.get("configuration") if isinstance(scan.get("configuration"), dict) else {}
    configured = config.get("agent_skill_ids") or config.get("agent_skills") or []
    if isinstance(configured, str):
        try:
            configured = json.loads(configured)
        except json.JSONDecodeError:
            configured = [part.strip() for part in configured.split(",")]
    if isinstance(configured, list):
        for item in configured:
            add(item.get("id") if isinstance(item, dict) else item)
    return ids


def _completed_scan_reasoning_sql() -> str:
    return """CASE
        WHEN reasoning->>'code' = 'rate_limited'
        THEN NULLIF(
            reasoning - 'code' - 'limit_kind' - 'error' - 'retry_after' - 'retry_count',
            '{}'::jsonb
        )
        ELSE reasoning
    END"""


class Database:
    def __init__(self, database_url: str):
        self.database_url = database_url

    @contextmanager
    def connect(self):
        with psycopg.connect(self.database_url, row_factory=dict_row) as conn:
            yield conn

    def claim_scans(self, conn, *, max_concurrent_scans: int = 4) -> list[dict[str, Any]]:
        """Admit at most one waiting scan and return the active scan pool.

        Pending scans may fill configured concurrent slots. Queued scans only
        start once the active pool is empty.
        """

        limit = max(1, int(max_concurrent_scans))
        conn.execute(
            "SELECT pg_advisory_xact_lock(%s, %s)",
            QUEUED_SCAN_ADMISSION_LOCK,
        )
        active_row = conn.execute(
            """
            SELECT count(*) AS count
            FROM public.scans
            WHERE status IN ('prewarming_cache', 'running', 'post_processing')
            """
        ).fetchone()
        active_count = int((active_row or {}).get("count") or 0)

        admitted = None
        if active_count < limit:
            admitted = conn.execute(
                """
            WITH next_scan AS (
                SELECT id FROM public.scans
                WHERE status = 'pending'
                   OR (
                      status = 'rate_limited'
                      AND reasoning->>'retry_after' IS NOT NULL
                      AND (reasoning->>'retry_after')::timestamptz <= now()
                  )
                ORDER BY inserted_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE public.scans s
            SET status = 'running',
                reasoning = CASE
                    WHEN s.status = 'rate_limited'
                    THEN reasoning - 'error' - 'retry_after'
                    ELSE reasoning
                END,
                last_resumed_at = CASE
                    WHEN s.status = 'rate_limited' THEN now()
                    ELSE last_resumed_at
                END,
                updated_at = now()
            FROM next_scan
            WHERE s.id = next_scan.id
            RETURNING s.*
            """
            ).fetchone()

        if active_count == 0 and not admitted:
            admitted = conn.execute(
                """
            WITH next_scan AS (
                SELECT s.id
                FROM public.scans s
                WHERE s.status = 'queued'
                ORDER BY s.inserted_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE public.scans s
            SET status = 'running',
                reasoning = NULL,
                updated_at = now()
            FROM next_scan
            WHERE s.id = next_scan.id
            RETURNING s.*
            """
            ).fetchone()

        if active_count < limit and not admitted:
            conn.execute(
                """
            WITH next_scan AS (
                SELECT s.id
                FROM public.scans s
                WHERE s.status = 'completed'
                  AND EXISTS (
                      SELECT 1 FROM workflows.vulnerabilities v WHERE v.scan_id = s.id
                  )
                  AND (
                      EXISTS (
                          SELECT 1
                          FROM workflows.vulnerabilities v
                          WHERE v.scan_id = s.id
                            AND (v.dedupe_is_canonical IS NULL OR (v.dedupe_is_canonical = true AND v.bounty_rank IS NULL))
                      )
                      OR EXISTS (
                          SELECT 1
                          FROM workflows.vulnerabilities v
                          WHERE v.scan_id = s.id
                            AND s.post_script_id IS NOT NULL
                            AND EXISTS (SELECT 1 FROM public.post_scripts ps WHERE ps.id = s.post_script_id)
                            AND v.dedupe_is_canonical = true
                            AND NOT EXISTS (
                                SELECT 1
                                FROM workflows.vulnerability_enrichments e
                                WHERE e.vulnerability_id = v.id
                                  AND e.post_script_id = s.post_script_id
                            )
                      )
                  )
                ORDER BY s.inserted_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE public.scans s
            SET status = 'post_processing',
                updated_at = now()
            FROM next_scan
            WHERE s.id = next_scan.id
            RETURNING s.*
            """
            ).fetchone()

        return conn.execute(
            """
            SELECT *
            FROM public.scans
            WHERE status IN ('prewarming_cache', 'running', 'post_processing')
            ORDER BY inserted_at ASC, id ASC
            """
        ).fetchall()

    def claim_scan(self, conn, *, max_concurrent_scans: int = 1) -> dict[str, Any] | None:
        """Compatibility wrapper for callers that do not allocate the active pool."""

        scans = self.claim_scans(conn, max_concurrent_scans=max_concurrent_scans)
        return scans[0] if scans else None

    def claim_generation(self, conn) -> dict[str, Any] | None:
        """Atomically claim one pending draft-generation job."""

        return conn.execute(
            """
            WITH next_generation AS (
                SELECT id
                FROM public.generations
                WHERE status = 'pending'
                ORDER BY inserted_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE public.generations AS generation
            SET status = 'running',
                result = NULL,
                error = NULL,
                validation_errors = NULL,
                raw_token_usage = NULL,
                codex_session_id = NULL,
                run_started_at = now(),
                completed_at = NULL,
                updated_at = now()
            FROM next_generation
            WHERE generation.id = next_generation.id
            RETURNING generation.*
            """
        ).fetchone()

    def fail_stale_generations(self, conn, *, stale_after_seconds: int) -> int:
        """Fail generation jobs whose worker lease has expired."""

        rows = conn.execute(
            """
            UPDATE public.generations
            SET status = 'failed',
                result = NULL,
                error = 'Generation was interrupted before the draft completed. Please try again.',
                validation_errors = NULL,
                raw_token_usage = NULL,
                codex_session_id = NULL,
                completed_at = now(),
                updated_at = now()
            WHERE status = 'running'
              AND COALESCE(updated_at, run_started_at, inserted_at)
                    < now() - make_interval(secs => %s)
            RETURNING id
            """,
            (max(1, int(stale_after_seconds)),),
        ).fetchall()
        return len(rows)

    def heartbeat_generation(self, conn, generation_id: int) -> bool:
        """Extend the lease for a generation that is still running."""

        row = conn.execute(
            """
            UPDATE public.generations
            SET updated_at = now()
            WHERE id = %s
              AND status = 'running'
            RETURNING id
            """,
            (generation_id,),
        ).fetchone()
        return row is not None

    def complete_generation(
        self,
        conn,
        generation_id: int,
        *,
        result: dict[str, Any],
        raw_token_usage: dict[str, Any] | None,
        codex_session_id: str | None,
    ) -> bool:
        row = conn.execute(
            """
            UPDATE public.generations
            SET status = 'completed',
                result = %s,
                error = NULL,
                validation_errors = NULL,
                raw_token_usage = %s,
                codex_session_id = %s,
                completed_at = now(),
                updated_at = now()
            WHERE id = %s
              AND status = 'running'
            RETURNING id
            """,
            (_json(result), _json(raw_token_usage), codex_session_id, generation_id),
        ).fetchone()
        return row is not None

    def fail_generation(
        self,
        conn,
        generation_id: int,
        *,
        error: str,
        validation_errors: list[dict[str, str]] | None = None,
        raw_token_usage: dict[str, Any] | None = None,
        codex_session_id: str | None = None,
    ) -> bool:
        row = conn.execute(
            """
            UPDATE public.generations
            SET status = 'failed',
                result = NULL,
                error = %s,
                validation_errors = %s,
                raw_token_usage = %s,
                codex_session_id = %s,
                completed_at = now(),
                updated_at = now()
            WHERE id = %s
              AND status = 'running'
            RETURNING id
            """,
            (error, _json(validation_errors), _json(raw_token_usage), codex_session_id, generation_id),
        ).fetchone()
        return row is not None

    def load_scan(self, conn, scan_id: int) -> dict[str, Any] | None:
        return conn.execute("SELECT * FROM public.scans WHERE id = %s", (scan_id,)).fetchone()

    def claim_logical_job_slot(
        self,
        conn,
        *,
        scan: dict[str, Any],
        scan_id: int,
        already_started: bool,
    ) -> bool:
        """Atomically consume one new logical-job slot for a scan."""

        if already_started:
            return True
        limit = scan.get("job_limit")
        started = int(scan.get("jobs_started") or 0)
        if limit is not None and started >= int(limit):
            running = conn.execute(
                """
                SELECT count(*) AS count
                FROM workflows.step_metadata
                WHERE scan_id = %s
                  AND status = 'running'
                """,
                (scan_id,),
            ).fetchone()
            if int((running or {}).get("count") or 0) == 0:
                conn.execute(
                    """
                    UPDATE public.scans
                    SET status = 'stopped',
                        reasoning = %s,
                        updated_at = now()
                    WHERE id = %s
                      AND status IN ('prewarming_cache', 'running', 'post_processing')
                    """,
                    (_json({"code": "job_limit_reached", "limit": int(limit), "used": started}), scan_id),
                )
            return False
        conn.execute(
            """
            UPDATE public.scans
            SET jobs_started = jobs_started + 1,
                updated_at = now()
            WHERE id = %s
            """,
            (scan_id,),
        )
        return True

    def upsert_model_catalog(
        self,
        conn,
        *,
        provider: str,
        models: list[dict[str, Any]],
        default_model: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO public.model_catalogs (provider, models, default_model, fetched_at, last_error, updated_at)
            VALUES (%s, %s, %s, now(), NULL, now())
            ON CONFLICT (provider)
            DO UPDATE SET
                models = EXCLUDED.models,
                default_model = EXCLUDED.default_model,
                fetched_at = EXCLUDED.fetched_at,
                last_error = NULL,
                updated_at = now()
            """,
            (provider, _json(models), default_model),
        )

    def load_model_catalog_models(self, conn, provider: str) -> list[dict[str, Any]]:
        """Return the last successful safe model catalog for one provider."""

        row = conn.execute(
            "SELECT models FROM public.model_catalogs WHERE provider = %s",
            (provider,),
        ).fetchone()
        models = row.get("models") if row else None
        if isinstance(models, str):
            try:
                models = json.loads(models)
            except json.JSONDecodeError:
                return []
        if not isinstance(models, list):
            return []
        return [dict(model) for model in models if isinstance(model, dict)]

    def record_model_catalog_error(self, conn, *, provider: str, error: str) -> None:
        # Retain any successful catalog so a transient provider outage does not
        # erase selectable models already known to work for this account.
        conn.execute(
            """
            INSERT INTO public.model_catalogs (provider, models, default_model, fetched_at, last_error, updated_at)
            VALUES (%s, '[]'::jsonb, NULL, NULL, %s, now())
            ON CONFLICT (provider)
            DO UPDATE SET
                last_error = EXCLUDED.last_error,
                updated_at = now()
            """,
            (provider, error),
        )

    def set_scan_status(self, conn, scan_id: int, status: str, error: str | None = None):
        reasoning_sql = ""
        if error:
            reasoning_sql = ", reasoning = %s::jsonb"
        elif status == "completed":
            reasoning_sql = ", reasoning = " + _completed_scan_reasoning_sql()
        params: list[Any] = [status]
        if error:
            params.append(_json({"error": error}))
        params.append(scan_id)
        conn.execute(
            f"""
            UPDATE public.scans
            SET status = %s,
                updated_at = now()
                {reasoning_sql}
            WHERE id = %s
            """,
            params,
        )

    def set_scan_storage_warning(
        self,
        conn,
        scan_id: int,
        *,
        free_bytes: int | None,
        required_bytes: int,
        check_error: str | None = None,
    ) -> bool:
        code = "storage_check_unavailable" if check_error else "low_storage"
        if check_error:
            message = (
                "New scan containers are paused because free storage could not be checked. "
                "This scan will resume automatically after the storage check succeeds."
            )
        else:
            free_gib = max(0, int(free_bytes or 0)) / 1024**3
            required_gib = max(0, int(required_bytes)) / 1024**3
            message = (
                f"New scan containers are paused because only {free_gib:.1f} GiB is free; "
                f"at least {required_gib:g} GiB is required. Running containers are not interrupted, "
                "and this scan will resume automatically when space is available."
            )
        warning = {
            "code": code,
            "message": message,
            "free_bytes": free_bytes,
            "required_bytes": required_bytes,
            "detected_at": now_utc().isoformat(),
        }
        if check_error:
            warning["check_error"] = str(check_error)[:500]

        row = conn.execute(
            """
            UPDATE public.scans
            SET reasoning = jsonb_set(
                    coalesce(reasoning, '{}'::jsonb),
                    '{storage_warning}',
                    %s::jsonb,
                    true
                ),
                updated_at = now()
            WHERE id = %s
              AND status IN ('prewarming_cache', 'running', 'post_processing')
              AND reasoning->'storage_warning'->>'code' IS DISTINCT FROM %s
            RETURNING id
            """,
            (_json(warning), scan_id, code),
        ).fetchone()
        return row is not None

    def clear_scan_storage_warning(self, conn, scan_id: int) -> bool:
        row = conn.execute(
            """
            UPDATE public.scans
            SET reasoning = nullif(reasoning - 'storage_warning', '{}'::jsonb),
                updated_at = now()
            WHERE id = %s
              AND reasoning ? 'storage_warning'
            RETURNING id
            """,
            (scan_id,),
        ).fetchone()
        return row is not None

    def defer_scan_after_rate_limit(
        self,
        conn,
        scan_id: int,
        *,
        retry_after_seconds: float,
        error: str,
        limit_kind: str = "rate_limited",
        autoscale_workers: bool = False,
        current_worker_cap: int | None = None,
    ) -> bool:
        current = conn.execute(
            """
            SELECT reasoning
            FROM public.scans
            WHERE id = %s
              AND status IN ('running', 'prewarming_cache', 'post_processing', 'failed')
            FOR UPDATE
            """,
            (scan_id,),
        ).fetchone()
        if current is None:
            return False

        reasoning = current.get("reasoning") if isinstance(current, dict) else None
        previous_retries = reasoning.get("retry_count", 0) if isinstance(reasoning, dict) else 0
        if not isinstance(previous_retries, int) or isinstance(previous_retries, bool) or previous_retries < 0:
            previous_retries = 0
        retry_count = previous_retries + 1
        retry_delay_seconds = rate_limit_retry_delay(retry_count, retry_after_seconds)

        next_reasoning = dict(reasoning) if isinstance(reasoning, dict) else {}
        next_reasoning.update(
            {
                "code": "rate_limited",
                "limit_kind": limit_kind,
                "error": error,
                "retry_count": retry_count,
            }
        )
        if autoscale_workers and limit_kind == "provider_throttled":
            stored_cap = next_reasoning.get("provider_capacity_worker_cap")
            if not isinstance(stored_cap, int) or isinstance(stored_cap, bool) or stored_cap < 1:
                stored_cap = current_worker_cap
            if isinstance(stored_cap, int) and not isinstance(stored_cap, bool) and stored_cap > 0:
                next_cap = max(1, stored_cap - 1)
                events = next_reasoning.get("provider_capacity_autoscale_events", 0)
                if not isinstance(events, int) or isinstance(events, bool) or events < 0:
                    events = 0
                initial_cap = next_reasoning.get("provider_capacity_initial_worker_cap")
                if not isinstance(initial_cap, int) or isinstance(initial_cap, bool) or initial_cap < 1:
                    initial_cap = stored_cap
                next_reasoning.update(
                    {
                        "provider_capacity_autoscale_enabled": True,
                        "provider_capacity_initial_worker_cap": initial_cap,
                        "provider_capacity_previous_worker_cap": stored_cap,
                        "provider_capacity_worker_cap": next_cap,
                        "provider_capacity_autoscale_events": events + (1 if next_cap < stored_cap else 0),
                        "provider_capacity_autoscaled_at": now_utc().isoformat(),
                    }
                )

        row = conn.execute(
            """
            UPDATE public.scans
            SET status = 'rate_limited',
                reasoning = %s::jsonb || jsonb_build_object(
                    'retry_after', now() + make_interval(secs => %s::double precision)
                ),
                updated_at = now()
            WHERE id = %s
              AND status IN ('running', 'prewarming_cache', 'post_processing', 'failed')
            RETURNING id
            """,
            (_json(next_reasoning), retry_delay_seconds, scan_id),
        ).fetchone()
        return row is not None

    def set_scan_status_if_current(
        self,
        conn,
        scan_id: int,
        current_status: str,
        status: str,
        *,
        error: str | None = None,
    ) -> bool:
        reasoning_sql = ", reasoning = %s" if error else ""
        if not error and status == "completed":
            reasoning_sql = ", reasoning = " + _completed_scan_reasoning_sql()
        params: list[Any] = [status]
        if error:
            params.append(_json({"error": error}))
        params.extend((scan_id, current_status))
        row = conn.execute(
            f"""
            UPDATE public.scans
            SET status = %s,
                updated_at = now()
                {reasoning_sql}
            WHERE id = %s
              AND status = %s
            RETURNING id
            """,
            params,
        ).fetchone()
        return row is not None

    def set_scan_status_if_active(
        self,
        conn,
        scan_id: int,
        status: str,
        *,
        error: str | None = None,
    ) -> bool:
        reasoning_sql = ", reasoning = %s" if error else ""
        params: list[Any] = [status]
        if error:
            params.append(_json({"error": error}))
        params.append(scan_id)
        row = conn.execute(
            f"""
            UPDATE public.scans
            SET status = %s,
                updated_at = now()
                {reasoning_sql}
            WHERE id = %s
              AND status IN ('prewarming_cache', 'running', 'post_processing')
            RETURNING id
            """,
            params,
        ).fetchone()
        return row is not None

    def load_workflow(self, conn, workflow_id: int) -> Workflow:
        workflow = conn.execute(
            "SELECT * FROM public.llm_workflows WHERE id = %s",
            (workflow_id,),
        ).fetchone()
        if not workflow:
            raise ValueError(f"workflow {workflow_id} not found")

        step_ids = [_to_int(sid) for sid in workflow["step_ids"]]
        if not step_ids:
            raise ValueError(f"workflow {workflow_id} has no steps")

        rows = conn.execute(
            "SELECT * FROM public.steps WHERE id = ANY(%s::bigint[])",
            (step_ids,),
        ).fetchall()
        by_id = {_to_int(row["id"]): row for row in rows}
        steps = []
        for order, step_id in enumerate(step_ids):
            row = by_id.get(step_id)
            if not row:
                raise ValueError(f"workflow {workflow_id} references missing step {step_id}")
            steps.append(
                Step(
                    id=step_id,
                    content=row["content"],
                    output_format=row["output_format"],
                    name=row["name"],
                    depth=row["depth"],
                    multi_output=row["multi_output"],
                    is_last_step=row["is_last_step"],
                    output_table=row["output_table"],
                    order=order,
                    consumes_all=bool(row.get("consume_all_previous", False)),
                )
            )
        return Workflow(id=_to_int(workflow["id"]), name=workflow["name"], steps=tuple(steps))

    def load_completed_metadata(self, conn, scan_id: int) -> set[tuple[int, int, str | None, int]]:
        # A policy-blocked web branch is terminal for scheduling, but not a successful completion.
        return self.load_metadata_keys(conn, scan_id, ("completed", "blocked"))

    def load_claimed_metadata(self, conn, scan_id: int) -> set[tuple[int, int, str | None, int]]:
        return self.load_metadata_keys(conn, scan_id, ("completed", "blocked", "running"))

    def load_metadata_keys(
        self, conn, scan_id: int, statuses: tuple[str, ...]
    ) -> set[tuple[int, int, str | None, int]]:
        rows = conn.execute(
            """
            SELECT step_id, coalesce(prev_id, 0) AS prev_id, prev_table, coalesce(repeat_run, 1) AS repeat_run
            FROM workflows.step_metadata
            WHERE scan_id = %s
              AND status = ANY(%s)
              AND coalesce(kind, 'step') = 'step'
            """,
            (scan_id, list(statuses)),
        ).fetchall()
        return {
            (_to_int(row["step_id"]), _to_int(row["prev_id"]), row["prev_table"], int(row["repeat_run"]))
            for row in rows
        }

    def load_step_results(self, conn, scan_id: int) -> dict[tuple[int, int, str | None, int], list[StepResultRow]]:
        rows = conn.execute(
            """
            SELECT id, step_id, coalesce(prev_id, 0) AS prev_id, prev_table,
                   coalesce(repeat_run, 1) AS repeat_run, json_answer
            FROM workflows.step_results
            WHERE scan_id = %s
            ORDER BY id ASC
            """,
            (scan_id,),
        ).fetchall()
        out: dict[tuple[int, int, str | None, int], list[StepResultRow]] = {}
        for row in rows:
            key = (_to_int(row["step_id"]), _to_int(row["prev_id"]), row["prev_table"], int(row["repeat_run"]))
            out.setdefault(key, []).append(
                StepResultRow(
                    id=_to_int(row["id"]),
                    step_id=_to_int(row["step_id"]),
                    prev_id=_to_int(row["prev_id"]),
                    prev_table=row["prev_table"],
                    repeat_run=int(row["repeat_run"]),
                    json_answer=row["json_answer"] or {},
                )
            )
        return out

    def load_prior_repeat_results(
        self,
        conn,
        *,
        scan_id: int,
        step_id: int,
        prev_id: int,
        prev_table: str | None,
        repeat_run: int,
    ) -> list[dict[str, Any]]:
        if repeat_run <= 1:
            return []
        rows = conn.execute(
            """
            SELECT result_kind, result_id, repeat_run, json_answer
            FROM (
                SELECT 'step_result'::text AS result_kind, r.id AS result_id,
                       coalesce(r.repeat_run, 1) AS repeat_run, r.json_answer
                FROM workflows.step_results r
                WHERE r.scan_id = %(scan_id)s
                  AND r.step_id = %(step_id)s
                  AND coalesce(r.prev_id, 0) = %(prev_id)s
                  AND r.prev_table IS NOT DISTINCT FROM %(prev_table)s
                  AND coalesce(r.repeat_run, 1) < %(repeat_run)s

                UNION ALL

                SELECT 'finding'::text AS result_kind, v.id AS result_id,
                       coalesce(v.repeat_run, 1) AS repeat_run, v.json_answer
                FROM workflows.vulnerabilities v
                JOIN workflows.step_metadata m ON m.id = v.scan_metadata_id
                WHERE v.scan_id = %(scan_id)s
                  AND m.step_id = %(step_id)s
                  AND coalesce(v.prev_id, 0) = %(prev_id)s
                  AND v.prev_table IS NOT DISTINCT FROM %(prev_table)s
                  AND coalesce(v.repeat_run, 1) < %(repeat_run)s
            ) prior
            ORDER BY repeat_run ASC, result_kind ASC, result_id ASC
            """,
            {
                "scan_id": scan_id,
                "step_id": step_id,
                "prev_id": prev_id,
                "prev_table": prev_table,
                "repeat_run": repeat_run,
            },
        ).fetchall()
        return [
            {
                "repeat_run": int(row["repeat_run"]),
                "result": row["json_answer"] or {},
            }
            for row in rows
        ]

    def load_post_script(self, conn, post_script_id: int) -> dict[str, Any] | None:
        return conn.execute("SELECT * FROM public.post_scripts WHERE id = %s", (post_script_id,)).fetchone()

    def load_agent_skills(self, conn, scan: dict[str, Any]) -> list[dict[str, Any]]:
        snapshot = resource_snapshot(scan)
        if snapshot is not None:
            return [database_fields(row) for row in snapshot["skills"]]
        skill_ids = configured_agent_skill_ids(scan)
        target_kind = str(scan.get("target_kind") or "")
        is_web_target = target_kind in {"web_app", "domain", "domain_list"} or (
            not target_kind and str(scan.get("repo_kind") or "") == "web"
        )
        compatible_profiles = ("all", "web2") if is_web_target else ("all", "repository", "web3")
        rows = []
        if skill_ids:
            rows = conn.execute(
                """
                SELECT id, slug, name, description, content, source_url, license_spdx, attribution, pack_files
                FROM public.agent_skills
                WHERE id = ANY(%s::bigint[])
                  AND target_profile = ANY(%s::text[])
                  AND stale = false
                """,
                (skill_ids, list(compatible_profiles)),
            ).fetchall()
        if is_web_target and not rows:
            # Old scans can carry only Web3 or stale resource ids. Give their
            # campaign the current managed Web2 methodology instead of an
            # empty prompt pack.
            rows = conn.execute(
                """
                SELECT id, slug, name, description, content, source_url, license_spdx, attribution, pack_files
                FROM public.agent_skills
                WHERE target_profile = 'web2' AND stale = false
                  AND managed_by = 'open-kritt'
                ORDER BY slug
                """
            ).fetchall()
        by_id = {_to_int(row["id"]): row for row in rows}
        if skill_ids and any(skill_id in by_id for skill_id in skill_ids):
            return [by_id[skill_id] for skill_id in skill_ids if skill_id in by_id]
        return [dict(row) for row in rows]

    def load_vulnerabilities(self, conn, scan_id: int) -> list[dict[str, Any]]:
        return conn.execute(
            """
            SELECT *
            FROM workflows.vulnerabilities
            WHERE scan_id = %s
            ORDER BY rank NULLS LAST, id ASC
            """,
            (scan_id,),
        ).fetchall()

    def count_running_post_process(self, conn, scan_id: int, kind: str | None = None) -> int:
        params: list[Any] = [scan_id]
        kind_sql = ""
        if kind:
            kind_sql = " AND kind = %s"
            params.append(kind)
        row = conn.execute(
            f"""
            SELECT count(*) AS count
            FROM workflows.post_process_metadata
            WHERE scan_id = %s
              AND status = 'running'
              {kind_sql}
            """,
            params,
        ).fetchone()
        return int(row["count"])

    def next_post_process_batch_index(self, conn, scan_id: int, kind: str) -> int:
        row = conn.execute(
            """
            SELECT coalesce(max(batch_index), 0) + 1 AS batch_index
            FROM workflows.post_process_metadata
            WHERE scan_id = %s AND kind = %s
            """,
            (scan_id, kind),
        ).fetchone()
        return int(row["batch_index"])

    def claim_post_process_metadata(
        self,
        conn,
        *,
        scan_id: int,
        workflow_id: int,
        kind: str,
        batch_index: int | None,
        target_vulnerability_ids: list[int],
        prompt_template: str,
        prompt_filled: str,
        model: str,
        harness: str,
        thinking_effort: str | None,
        model_provider: str | None,
        run_started_at: datetime,
        codex_source_home: str | None = None,
        codex_account_id: str | None = None,
        codex_account_email: str | None = None,
        post_script_id: int | None = None,
        post_script_name: str | None = None,
        vulnerability_id: int | None = None,
    ) -> int | None:
        lock_key = f"post-process:{scan_id}:{kind}:{batch_index or 0}:{post_script_id or 0}:{vulnerability_id or 0}"
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
        scan = conn.execute(
            """
            SELECT id, status, job_limit, jobs_started
            FROM public.scans
            WHERE id = %s
              AND status IN ('prewarming_cache', 'running', 'post_processing')
            FOR UPDATE
            """,
            (scan_id,),
        ).fetchone()
        if not scan:
            return None
        if kind == "post_script":
            existing = conn.execute(
                """
                SELECT id
                FROM workflows.post_process_metadata
                WHERE scan_id = %s
                  AND kind = %s
                  AND vulnerability_id = %s
                  AND post_script_id = %s
                  AND status IN ('running', 'completed')
                LIMIT 1
                """,
                (scan_id, kind, vulnerability_id, post_script_id),
            ).fetchone()
        else:
            existing = conn.execute(
                """
                SELECT id
                FROM workflows.post_process_metadata
                WHERE scan_id = %s
                  AND kind = %s
                  AND batch_index = %s
                  AND status IN ('running', 'completed')
                LIMIT 1
                """,
                (scan_id, kind, batch_index),
            ).fetchone()
        if existing:
            return None
        previous = conn.execute(
            """
            SELECT id
            FROM workflows.post_process_metadata
            WHERE scan_id = %s
              AND kind = %s
              AND (
                  (%s = 'post_script' AND vulnerability_id = %s AND post_script_id = %s)
                  OR (%s <> 'post_script' AND batch_index = %s)
              )
            LIMIT 1
            """,
            (scan_id, kind, kind, vulnerability_id, post_script_id, kind, batch_index),
        ).fetchone()
        if not self.claim_logical_job_slot(
            conn,
            scan=scan,
            scan_id=scan_id,
            already_started=previous is not None,
        ):
            return None
        row = conn.execute(
            """
            INSERT INTO workflows.post_process_metadata (
                scan_id, workflow_id, post_script_id, post_script_name, vulnerability_id,
                kind, batch_index, target_vulnerability_ids, status, phase, prompt_template,
                prompt_filled, run_started_at, run_time_ms, codex_source_home, codex_account_id,
                codex_account_email, model, harness, thinking_effort, model_provider
            )
            VALUES (
                %(scan_id)s, %(workflow_id)s, %(post_script_id)s, %(post_script_name)s, %(vulnerability_id)s,
                %(kind)s, %(batch_index)s, %(target_vulnerability_ids)s, 'running', 'building_workspace', %(prompt_template)s,
                %(prompt_filled)s, %(run_started_at)s, 0, %(codex_source_home)s, %(codex_account_id)s,
                %(codex_account_email)s, %(model)s, %(harness)s, %(thinking_effort)s, %(model_provider)s
            )
            RETURNING id
            """,
            {
                "scan_id": scan_id,
                "workflow_id": workflow_id,
                "post_script_id": post_script_id,
                "post_script_name": post_script_name,
                "vulnerability_id": vulnerability_id,
                "kind": kind,
                "batch_index": batch_index,
                "target_vulnerability_ids": target_vulnerability_ids,
                "prompt_template": prompt_template,
                "prompt_filled": prompt_filled,
                "run_started_at": run_started_at,
                "codex_source_home": codex_source_home,
                "codex_account_id": codex_account_id,
                "codex_account_email": codex_account_email,
                "model": model,
                "harness": harness,
                "thinking_effort": thinking_effort,
                "model_provider": model_provider,
            },
        ).fetchone()
        metadata_id = _to_int(row["id"])
        self.mirror_post_process_metadata(conn, metadata_id)
        return metadata_id

    def mirror_post_process_metadata(self, conn, metadata_id: int):
        conn.execute(
            """
            INSERT INTO workflows.step_metadata (
                scan_id, workflow_id, step_id, prev_id, prev_table, repeat_run,
                status, phase, error, kind, post_process_metadata_id, post_script_id,
                post_script_name, vulnerability_id, target_vulnerability_ids, batch_index,
                prompt_template, prompt_filled, output_json, checked_out_commit,
                run_started_at, run_time_ms, raw_token_usage, token_count_cached_input,
                token_count_input, token_count_output, token_count_reasoning_output,
                token_count_total, codex_session_id, codex_source_home, codex_account_id,
                codex_account_email, model, harness, thinking_effort, model_provider, subagent_count,
                inserted_at, updated_at
            )
            SELECT
                p.scan_id,
                p.workflow_id,
                0,
                p.vulnerability_id,
                CASE WHEN p.vulnerability_id IS NULL THEN NULL ELSE 'workflows.vulnerabilities' END,
                1,
                p.status,
                p.phase,
                p.error,
                p.kind,
                p.id,
                p.post_script_id,
                p.post_script_name,
                p.vulnerability_id,
                p.target_vulnerability_ids,
                p.batch_index,
                p.prompt_template,
                p.prompt_filled,
                p.output_json,
                p.checked_out_commit,
                p.run_started_at,
                p.run_time_ms,
                p.raw_token_usage,
                p.token_count_cached_input,
                p.token_count_input,
                p.token_count_output,
                p.token_count_reasoning_output,
                p.token_count_total,
                p.codex_session_id,
                p.codex_source_home,
                p.codex_account_id,
                p.codex_account_email,
                p.model,
                p.harness,
                p.thinking_effort,
                p.model_provider,
                p.subagent_count,
                p.inserted_at,
                p.updated_at
            FROM workflows.post_process_metadata p
            WHERE p.id = %(metadata_id)s
            ON CONFLICT (post_process_metadata_id)
                WHERE kind <> 'step' AND post_process_metadata_id IS NOT NULL
            DO UPDATE SET
                scan_id = EXCLUDED.scan_id,
                workflow_id = EXCLUDED.workflow_id,
                prev_id = EXCLUDED.prev_id,
                prev_table = EXCLUDED.prev_table,
                repeat_run = EXCLUDED.repeat_run,
                status = EXCLUDED.status,
                phase = EXCLUDED.phase,
                error = EXCLUDED.error,
                kind = EXCLUDED.kind,
                post_script_id = EXCLUDED.post_script_id,
                post_script_name = EXCLUDED.post_script_name,
                vulnerability_id = EXCLUDED.vulnerability_id,
                target_vulnerability_ids = EXCLUDED.target_vulnerability_ids,
                batch_index = EXCLUDED.batch_index,
                prompt_template = EXCLUDED.prompt_template,
                prompt_filled = EXCLUDED.prompt_filled,
                output_json = EXCLUDED.output_json,
                checked_out_commit = EXCLUDED.checked_out_commit,
                run_started_at = EXCLUDED.run_started_at,
                run_time_ms = EXCLUDED.run_time_ms,
                raw_token_usage = EXCLUDED.raw_token_usage,
                token_count_cached_input = EXCLUDED.token_count_cached_input,
                token_count_input = EXCLUDED.token_count_input,
                token_count_output = EXCLUDED.token_count_output,
                token_count_reasoning_output = EXCLUDED.token_count_reasoning_output,
                token_count_total = EXCLUDED.token_count_total,
                codex_session_id = EXCLUDED.codex_session_id,
                codex_source_home = EXCLUDED.codex_source_home,
                codex_account_id = EXCLUDED.codex_account_id,
                codex_account_email = EXCLUDED.codex_account_email,
                model = EXCLUDED.model,
                harness = EXCLUDED.harness,
                thinking_effort = EXCLUDED.thinking_effort,
                model_provider = EXCLUDED.model_provider,
                subagent_count = EXCLUDED.subagent_count,
                updated_at = EXCLUDED.updated_at
            """,
            {"metadata_id": metadata_id},
        )

    def update_post_process_metadata(
        self,
        conn,
        metadata_id: int,
        *,
        status: str,
        error: str | None,
        run_time_ms: int,
        raw_token_usage: dict[str, Any] | None,
        output_json: dict[str, Any] | None = None,
        codex_session_id: str | None = None,
        checked_out_commit: str | None = None,
        prompt_filled: str | None = None,
        phase: str | None = None,
        codex_source_home: str | None = None,
        codex_account_id: str | None = None,
        codex_account_email: str | None = None,
    ):
        conn.execute(
            """
            UPDATE workflows.post_process_metadata
            SET status = %(status)s,
                phase = coalesce(%(phase)s, phase),
                error = %(error)s,
                output_json = %(output_json)s,
                prompt_filled = coalesce(%(prompt_filled)s, prompt_filled),
                checked_out_commit = coalesce(%(checked_out_commit)s, checked_out_commit),
                run_time_ms = %(run_time_ms)s,
                raw_token_usage = %(raw_token_usage)s,
                token_count_cached_input = %(cached_input)s,
                token_count_input = %(input_tokens)s,
                token_count_output = %(output_tokens)s,
                token_count_reasoning_output = %(reasoning_output)s,
                token_count_total = %(total_tokens)s,
                subagent_count = %(subagent_count)s,
                codex_session_id = %(codex_session_id)s,
                codex_source_home = coalesce(%(codex_source_home)s, codex_source_home),
                codex_account_id = coalesce(%(codex_account_id)s, codex_account_id),
                codex_account_email = coalesce(%(codex_account_email)s, codex_account_email),
                updated_at = now()
            WHERE id = %(metadata_id)s
            """,
            {
                "metadata_id": metadata_id,
                "status": status,
                "phase": phase,
                "error": error,
                "output_json": _json(output_json),
                "run_time_ms": run_time_ms,
                "raw_token_usage": _json(raw_token_usage),
                "cached_input": _json(_usage_part(raw_token_usage, "cached_input_tokens")),
                "input_tokens": _json(_usage_part(raw_token_usage, "input_tokens")),
                "output_tokens": _json(_usage_part(raw_token_usage, "output_tokens")),
                "reasoning_output": _json(_usage_part(raw_token_usage, "reasoning_output_tokens")),
                "total_tokens": _json(_usage_part(raw_token_usage, "total_tokens")),
                "subagent_count": _usage_subagent_count(raw_token_usage),
                "codex_session_id": codex_session_id,
                "codex_source_home": codex_source_home,
                "codex_account_id": codex_account_id,
                "codex_account_email": codex_account_email,
                "checked_out_commit": checked_out_commit,
                "prompt_filled": prompt_filled,
            },
        )
        self.mirror_post_process_metadata(conn, metadata_id)

    def apply_dedupe_mapping(
        self,
        conn,
        *,
        scan_id: int,
        dedupe_run_id: int,
        dedupe_model: str,
        mapping: dict[int, tuple[int, bool, str, str]],
    ) -> int:
        if not mapping:
            return 0
        items = list(mapping.items())
        values_sql = ", ".join(["(%s,%s,%s,%s,%s)"] * len(items))
        params: list[Any] = [dedupe_run_id, dedupe_model]
        for row_id, (canonical_id, is_canonical, cluster_id, reason) in items:
            params.extend([int(row_id), bool(is_canonical), int(canonical_id), cluster_id, reason])
        params.append(scan_id)
        conn.execute(
            f"""
            UPDATE workflows.vulnerabilities AS v
            SET dedupe_run_id = %s,
                dedupe_model = %s,
                dedupe_is_canonical = m.dedupe_is_canonical,
                dedupe_canonical_id = m.dedupe_canonical_id,
                dedupe_cluster_id = m.dedupe_cluster_id,
                dedupe_reason = m.dedupe_reason,
                updated_at = now()
            FROM (VALUES {values_sql}) AS m(id, dedupe_is_canonical, dedupe_canonical_id, dedupe_cluster_id, dedupe_reason)
            WHERE v.id = m.id
              AND v.scan_id = %s
            """,
            params,
        )
        return len(items)

    def apply_rank_updates(
        self,
        conn,
        *,
        scan_id: int,
        updates: list[dict[str, Any]],
    ) -> int:
        for item in updates:
            conn.execute(
                """
                UPDATE workflows.vulnerabilities
                SET bounty_rank_response = coalesce(%(bounty_rank_response)s, bounty_rank_response),
                    bounty_rank = %(bounty_rank)s,
                    bounty_rank_impact_level = coalesce(%(bounty_rank_impact_level)s, bounty_rank_impact_level),
                    bounty_rank_minimum_reward = coalesce(%(bounty_rank_minimum_reward)s, bounty_rank_minimum_reward),
                    bounty_rank_maximum_reward = coalesce(%(bounty_rank_maximum_reward)s, bounty_rank_maximum_reward),
                    bounty_rank_reasoning = coalesce(%(bounty_rank_reasoning)s, bounty_rank_reasoning),
                    rank_root_bug = coalesce(%(rank_root_bug)s, rank_root_bug),
                    bounty_rank_missing_from_prompt = coalesce(%(bounty_rank_missing_from_prompt)s, bounty_rank_missing_from_prompt),
                    bounty_rank_total_issues = coalesce(%(bounty_rank_total_issues)s, bounty_rank_total_issues),
                    bounty_rank_run_id = coalesce(%(bounty_rank_run_id)s, bounty_rank_run_id),
                    bounty_rank_model = coalesce(%(bounty_rank_model)s, bounty_rank_model),
                    bounty_rank_ts = coalesce(%(bounty_rank_ts)s, bounty_rank_ts),
                    rank = %(bounty_rank)s,
                    updated_at = now()
                WHERE scan_id = %(scan_id)s
                  AND id = %(id)s
                """,
                {
                    "scan_id": scan_id,
                    "id": int(item["id"]),
                    "bounty_rank_response": _json(item.get("bounty_rank_response")),
                    "bounty_rank": int(item["bounty_rank"]),
                    "bounty_rank_impact_level": item.get("bounty_rank_impact_level"),
                    "bounty_rank_minimum_reward": item.get("bounty_rank_minimum_reward"),
                    "bounty_rank_maximum_reward": item.get("bounty_rank_maximum_reward"),
                    "bounty_rank_reasoning": item.get("bounty_rank_reasoning"),
                    "rank_root_bug": item.get("rank_root_bug"),
                    "bounty_rank_missing_from_prompt": item.get("bounty_rank_missing_from_prompt"),
                    "bounty_rank_total_issues": item.get("bounty_rank_total_issues"),
                    "bounty_rank_run_id": item.get("bounty_rank_run_id"),
                    "bounty_rank_model": item.get("bounty_rank_model"),
                    "bounty_rank_ts": item.get("bounty_rank_ts"),
                },
            )
        return len(updates)

    def upsert_vulnerability_enrichment(
        self,
        conn,
        *,
        scan_id: int,
        vulnerability_id: int,
        post_script_id: int,
        post_script_name: str,
        result: dict[str, Any] | None,
        stub: bool,
        stub_explanation: str | None,
    ) -> int:
        row = conn.execute(
            """
            INSERT INTO workflows.vulnerability_enrichments (
                scan_id, vulnerability_id, post_script_id, post_script_name,
                result, stub, stub_explanation
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (vulnerability_id, post_script_id)
            DO UPDATE SET
                scan_id = EXCLUDED.scan_id,
                post_script_name = EXCLUDED.post_script_name,
                result = EXCLUDED.result,
                stub = EXCLUDED.stub,
                stub_explanation = EXCLUDED.stub_explanation,
                updated_at = now()
            RETURNING id
            """,
            (scan_id, vulnerability_id, post_script_id, post_script_name, _json(result), stub, stub_explanation),
        ).fetchone()
        return _to_int(row["id"])

    def insert_metadata(
        self,
        conn,
        *,
        scan_id: int,
        workflow_id: int,
        step_id: int,
        prev_id: int,
        prev_table: str | None,
        repeat_run: int,
        status: str,
        error: str | None,
        prompt_template: str,
        prompt_filled: str,
        checked_out_commit: str | None,
        run_started_at: datetime,
        run_time_ms: int,
        raw_token_usage: dict[str, Any] | None,
        codex_session_id: str | None = None,
        codex_source_home: str | None = None,
        codex_account_id: str | None = None,
        codex_account_email: str | None = None,
        model: str | None = None,
        harness: str | None = None,
        thinking_effort: str | None = None,
        model_provider: str | None = None,
        stub_explanation: str | None = None,
        phase: str | None = None,
    ) -> int:
        row = conn.execute(
            """
            INSERT INTO workflows.step_metadata (
                scan_id, workflow_id, step_id, prev_id, prev_table, repeat_run,
                status, phase, error, stub_explanation, prompt_template, prompt_filled, checked_out_commit,
                run_started_at, run_time_ms, raw_token_usage,
                token_count_cached_input, token_count_input, token_count_output,
                token_count_reasoning_output, token_count_total, codex_session_id,
                codex_source_home, codex_account_id, codex_account_email,
                model, harness, thinking_effort, model_provider, subagent_count
            )
            VALUES (
                %(scan_id)s, %(workflow_id)s, %(step_id)s, %(prev_id)s, %(prev_table)s, %(repeat_run)s,
                %(status)s, %(phase)s, %(error)s, %(stub_explanation)s, %(prompt_template)s, %(prompt_filled)s, %(checked_out_commit)s,
                %(run_started_at)s, %(run_time_ms)s, %(raw_token_usage)s,
                %(cached_input)s, %(input_tokens)s, %(output_tokens)s,
                %(reasoning_output)s, %(total_tokens)s, %(codex_session_id)s,
                %(codex_source_home)s, %(codex_account_id)s, %(codex_account_email)s,
                %(model)s, %(harness)s, %(thinking_effort)s, %(model_provider)s, %(subagent_count)s
            )
            RETURNING id
            """,
            {
                "scan_id": scan_id,
                "workflow_id": workflow_id,
                "step_id": step_id,
                "prev_id": prev_id,
                "prev_table": prev_table,
                "repeat_run": repeat_run,
                "status": status,
                "phase": phase,
                "error": error,
                "stub_explanation": stub_explanation,
                "prompt_template": prompt_template,
                "prompt_filled": prompt_filled,
                "checked_out_commit": checked_out_commit,
                "run_started_at": run_started_at,
                "run_time_ms": run_time_ms,
                "raw_token_usage": _json(raw_token_usage),
                "cached_input": _json(_usage_part(raw_token_usage, "cached_input_tokens")),
                "input_tokens": _json(_usage_part(raw_token_usage, "input_tokens")),
                "output_tokens": _json(_usage_part(raw_token_usage, "output_tokens")),
                "reasoning_output": _json(_usage_part(raw_token_usage, "reasoning_output_tokens")),
                "total_tokens": _json(_usage_part(raw_token_usage, "total_tokens")),
                "subagent_count": _usage_subagent_count(raw_token_usage),
                "codex_session_id": codex_session_id,
                "codex_source_home": codex_source_home,
                "codex_account_id": codex_account_id,
                "codex_account_email": codex_account_email,
                "model": model,
                "harness": harness,
                "thinking_effort": thinking_effort,
                "model_provider": model_provider,
            },
        ).fetchone()
        return _to_int(row["id"])

    def claim_step_metadata(
        self,
        conn,
        *,
        scan_id: int,
        workflow_id: int,
        step_id: int,
        prev_id: int,
        prev_table: str | None,
        repeat_run: int,
        prompt_template: str,
        prompt_filled: str,
        checked_out_commit: str | None,
        run_started_at: datetime,
        model: str | None = None,
        harness: str | None = None,
        thinking_effort: str | None = None,
        model_provider: str | None = None,
        codex_source_home: str | None = None,
        codex_account_id: str | None = None,
        codex_account_email: str | None = None,
    ) -> int | None:
        lock_key = f"{scan_id}:{step_id}:{prev_id}:{prev_table or ''}:{repeat_run}"
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
        scan = conn.execute(
            """
            SELECT id, status, job_limit, jobs_started
            FROM public.scans
            WHERE id = %s
              AND status IN ('prewarming_cache', 'running', 'post_processing')
            FOR UPDATE
            """,
            (scan_id,),
        ).fetchone()
        if not scan:
            return None
        existing = conn.execute(
            """
            SELECT id
            FROM workflows.step_metadata
            WHERE scan_id = %s
              AND step_id = %s
              AND coalesce(prev_id, 0) = %s
              AND prev_table IS NOT DISTINCT FROM %s
              AND coalesce(repeat_run, 1) = %s
              AND status IN ('running', 'completed')
              AND coalesce(kind, 'step') = 'step'
            LIMIT 1
            """,
            (scan_id, step_id, prev_id, prev_table, repeat_run),
        ).fetchone()
        if existing:
            return None
        previous = conn.execute(
            """
            SELECT id
            FROM workflows.step_metadata
            WHERE scan_id = %s
              AND step_id = %s
              AND coalesce(prev_id, 0) = %s
              AND prev_table IS NOT DISTINCT FROM %s
              AND coalesce(repeat_run, 1) = %s
              AND coalesce(kind, 'step') = 'step'
            LIMIT 1
            """,
            (scan_id, step_id, prev_id, prev_table, repeat_run),
        ).fetchone()
        if not self.claim_logical_job_slot(
            conn,
            scan=scan,
            scan_id=scan_id,
            already_started=previous is not None,
        ):
            return None
        return self.insert_metadata(
            conn,
            scan_id=scan_id,
            workflow_id=workflow_id,
            step_id=step_id,
            prev_id=prev_id,
            prev_table=prev_table,
            repeat_run=repeat_run,
            status="running",
            error=None,
            prompt_template=prompt_template,
            prompt_filled=prompt_filled,
            checked_out_commit=checked_out_commit,
            run_started_at=run_started_at,
            run_time_ms=0,
            raw_token_usage=None,
            phase="building_workspace",
            model=model,
            harness=harness,
            thinking_effort=thinking_effort,
            model_provider=model_provider,
            codex_source_home=codex_source_home,
            codex_account_id=codex_account_id,
            codex_account_email=codex_account_email,
        )

    def update_metadata(
        self,
        conn,
        metadata_id: int,
        *,
        status: str,
        error: str | None,
        run_time_ms: int,
        raw_token_usage: dict[str, Any] | None,
        codex_session_id: str | None = None,
        checked_out_commit: str | None = None,
        stub: bool | None = None,
        stub_explanation: str | None = None,
        prompt_filled: str | None = None,
        phase: str | None = None,
        codex_source_home: str | None = None,
        codex_account_id: str | None = None,
        codex_account_email: str | None = None,
        model: str | None = None,
        model_provider: str | None = None,
    ):
        conn.execute(
            """
            UPDATE workflows.step_metadata
            SET status = %(status)s,
                phase = coalesce(%(phase)s, phase),
                error = %(error)s,
                prompt_filled = coalesce(%(prompt_filled)s, prompt_filled),
                checked_out_commit = coalesce(%(checked_out_commit)s, checked_out_commit),
                stub = coalesce(%(stub)s, stub),
                stub_explanation = coalesce(%(stub_explanation)s, stub_explanation),
                model = coalesce(%(model)s, model),
                model_provider = coalesce(%(model_provider)s, model_provider),
                run_time_ms = %(run_time_ms)s,
                raw_token_usage = %(raw_token_usage)s,
                token_count_cached_input = %(cached_input)s,
                token_count_input = %(input_tokens)s,
                token_count_output = %(output_tokens)s,
                token_count_reasoning_output = %(reasoning_output)s,
                token_count_total = %(total_tokens)s,
                subagent_count = %(subagent_count)s,
                codex_session_id = %(codex_session_id)s,
                codex_source_home = coalesce(%(codex_source_home)s, codex_source_home),
                codex_account_id = coalesce(%(codex_account_id)s, codex_account_id),
                codex_account_email = coalesce(%(codex_account_email)s, codex_account_email),
                updated_at = now()
            WHERE id = %(metadata_id)s
            """,
            {
                "metadata_id": metadata_id,
                "status": status,
                "phase": phase,
                "error": error,
                "run_time_ms": run_time_ms,
                "raw_token_usage": _json(raw_token_usage),
                "cached_input": _json(_usage_part(raw_token_usage, "cached_input_tokens")),
                "input_tokens": _json(_usage_part(raw_token_usage, "input_tokens")),
                "output_tokens": _json(_usage_part(raw_token_usage, "output_tokens")),
                "reasoning_output": _json(_usage_part(raw_token_usage, "reasoning_output_tokens")),
                "total_tokens": _json(_usage_part(raw_token_usage, "total_tokens")),
                "subagent_count": _usage_subagent_count(raw_token_usage),
                "codex_session_id": codex_session_id,
                "codex_source_home": codex_source_home,
                "codex_account_id": codex_account_id,
                "codex_account_email": codex_account_email,
                "checked_out_commit": checked_out_commit,
                "stub": stub,
                "stub_explanation": stub_explanation,
                "prompt_filled": prompt_filled,
                "model": model,
                "model_provider": model_provider,
            },
        )

    def insert_step_result(
        self,
        conn,
        *,
        scan_id: int,
        workflow_id: int,
        step_id: int,
        depth: int,
        prev_id: int,
        prev_table: str | None,
        repeat_run: int,
        json_answer: dict[str, Any],
    ) -> int:
        row = conn.execute(
            """
            INSERT INTO workflows.step_results (
                step_id, scan_id, workflow_id, partition_key,
                prev_id, prev_table, repeat_run, json_answer
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                step_id,
                scan_id,
                workflow_id,
                f"{scan_id}-{depth}",
                prev_id,
                prev_table,
                repeat_run,
                _json(json_answer),
            ),
        ).fetchone()
        return _to_int(row["id"])

    def next_vulnerability_rank(self, conn, scan_id: int) -> int:
        row = conn.execute(
            "SELECT coalesce(max(rank), 0) + 1 AS rank FROM workflows.vulnerabilities WHERE scan_id = %s",
            (scan_id,),
        ).fetchone()
        return int(row["rank"])

    def insert_vulnerability(
        self,
        conn,
        *,
        scan_id: int,
        workflow_id: int,
        scan_metadata_id: int,
        prev_id: int,
        prev_table: str | None,
        repeat_run: int,
        rank: int,
        json_answer: dict[str, Any],
    ) -> int:
        row = conn.execute(
            """
            INSERT INTO workflows.vulnerabilities (
                scan_id, workflow_id, scan_metadata_id, prev_id, prev_table,
                repeat_run, rank, json_answer
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                scan_id,
                workflow_id,
                scan_metadata_id,
                prev_id,
                prev_table,
                repeat_run,
                rank,
                _json(json_answer),
            ),
        ).fetchone()
        return _to_int(row["id"])

    def insert_pah_artifact(
        self,
        conn,
        *,
        scan_id: int,
        metadata_id: int,
        kind: str,
        producer: str,
        payload: dict[str, Any],
        status: str = "captured",
        vulnerability_id: int | None = None,
        repo_commit: str | None = None,
        command: list[str] | None = None,
        exit_code: int | None = None,
        stdout_sha256: str | None = None,
        stderr_sha256: str | None = None,
        manifest_sha256: str | None = None,
        artifact_path: str | None = None,
    ) -> int:
        row = conn.execute(
            """
            INSERT INTO public.pah_artifacts (
                scan_id, vulnerability_id, campaign_id, metadata_id, kind, status, producer,
                repo_commit, command, exit_code, stdout_sha256, stderr_sha256,
                manifest_sha256, payload, artifact_path, verified_at
            )
            VALUES (
                %(scan_id)s, %(vulnerability_id)s,
                (SELECT id FROM public.pah_campaigns WHERE scan_id = %(scan_id)s ORDER BY id DESC LIMIT 1),
                %(metadata_id)s, %(kind)s, %(status)s, %(producer)s,
                %(repo_commit)s, %(command)s, %(exit_code)s, %(stdout_sha256)s, %(stderr_sha256)s,
                %(manifest_sha256)s, %(payload)s, %(artifact_path)s,
                CASE WHEN %(status)s = 'verified' THEN now() ELSE NULL END
            )
            RETURNING id
            """,
            {
                "scan_id": scan_id,
                "vulnerability_id": vulnerability_id,
                "metadata_id": metadata_id,
                "kind": kind,
                "status": status,
                "producer": producer,
                "repo_commit": repo_commit,
                "command": _json(command) if command is not None else None,
                "exit_code": exit_code,
                "stdout_sha256": stdout_sha256,
                "stderr_sha256": stderr_sha256,
                "manifest_sha256": manifest_sha256,
                "payload": _json(payload),
                "artifact_path": artifact_path,
            },
        ).fetchone()
        return _to_int(row["id"])

    def promote_web_finding(
        self,
        conn,
        *,
        scan_id: int,
        vulnerability_id: int,
        metadata_id: int,
        artifact_payload: dict[str, Any],
        artifact_path: str | None,
        manifest_sha256: str,
    ) -> int | None:
        """Capture first-pass deterministic web evidence without PAH promotion.

        A campaign validator is useful reproduction evidence, but it is not an
        independent escalation replay. This record therefore remains captured
        and the finding stays in the candidate state.
        """

        if artifact_payload.get("status") != "confirmed":
            return None

        payload = {
            **artifact_payload,
            "kind": "web_validation",
            "status": "captured",
            "proofType": "web",
            "verificationMethod": "deterministic_web_validator",
            "validatorStatus": "confirmed",
            "requestReplayPerformed": True,
            "independentReplay": False,
            "assertion": {
                "decisive": True,
                "reason": artifact_payload.get("detail") or "Deterministic web validator confirmed the finding.",
            },
        }

        artifact_id = self.insert_pah_artifact(
            conn,
            scan_id=scan_id,
            metadata_id=metadata_id,
            kind="web_validation",
            producer="web_validator",
            payload=payload,
            status="captured",
            vulnerability_id=vulnerability_id,
            repo_commit="LIVE_TARGET",
            command=None,
            exit_code=None,
            stdout_sha256=None,
            stderr_sha256=None,
            manifest_sha256=manifest_sha256,
            artifact_path=artifact_path,
        )
        return artifact_id

    def mark_orphaned_running_metadata_interrupted(
        self,
        conn,
        *,
        engine_started_at: datetime,
        error: str,
    ) -> dict[str, int]:
        step_rows = conn.execute(
            """
            UPDATE workflows.step_metadata m
            SET status = 'stopped',
                phase = 'interrupted',
                error = %(error)s,
                updated_at = now()
            FROM public.scans s
            WHERE m.scan_id = s.id
              AND m.status = 'running'
              AND coalesce(m.kind, 'step') = 'step'
              AND m.updated_at < %(engine_started_at)s
            RETURNING m.id
            """,
            {"engine_started_at": engine_started_at, "error": error},
        ).fetchall()

        post_rows = conn.execute(
            """
            UPDATE workflows.post_process_metadata p
            SET status = 'stopped',
                phase = 'interrupted',
                error = %(error)s,
                updated_at = now()
            FROM public.scans s
            WHERE p.scan_id = s.id
              AND p.status = 'running'
              AND p.updated_at < %(engine_started_at)s
            RETURNING p.id
            """,
            {"engine_started_at": engine_started_at, "error": error},
        ).fetchall()

        post_ids = [_to_int(row["id"]) for row in post_rows]
        if post_ids:
            conn.execute(
                """
                UPDATE workflows.step_metadata
                SET status = 'stopped',
                    phase = 'interrupted',
                    error = %(error)s,
                    updated_at = now()
                WHERE post_process_metadata_id = ANY(%(post_ids)s::bigint[])
                """,
                {"post_ids": post_ids, "error": error},
            )

        return {"step": len(step_rows), "post": len(post_rows)}

    def load_artifact_cleanup_state(
        self,
        conn,
        *,
        retain_inactive_scan_caches_after: datetime,
    ) -> tuple[set[int], set[int]]:
        # Keep cleanup mutually exclusive with scan admission. This prevents a
        # completed/failed scan from being resumed while its stale cache is
        # being removed; after this transaction commits, admission can safely
        # rebuild any cache that was intentionally expired.
        conn.execute("SELECT pg_advisory_xact_lock(%s, %s)", QUEUED_SCAN_ADMISSION_LOCK)
        workspace_rows = conn.execute(
            """
            SELECT id::bigint AS workspace_id
            FROM workflows.step_metadata
            WHERE status = 'running'
              AND coalesce(kind, 'step') = 'step'
            UNION ALL
            -- Web campaigns reuse the latest step workspace after that step
            -- completes. Keep it while the scan runs so the artifact cleaner
            -- cannot remove SCOPE.json or a live model's temporary output.
            SELECT latest.id::bigint AS workspace_id
            FROM public.scans s
            CROSS JOIN LATERAL (
                SELECT m.id
                FROM workflows.step_metadata m
                WHERE m.scan_id = s.id
                ORDER BY m.id DESC
                LIMIT 1
            ) latest
            WHERE s.status = 'running'
              AND s.target_kind IN ('web_app', 'domain', 'domain_list')
            UNION ALL
            SELECT (%s::bigint + id)::bigint AS workspace_id
            FROM workflows.post_process_metadata
            WHERE status = 'running'
            """,
            (POST_WORKSPACE_ID_OFFSET,),
        ).fetchall()
        scan_rows = conn.execute(
            """
            SELECT id
            FROM public.scans
            WHERE status IN ('queued', 'pending', 'prewarming_cache', 'running', 'post_processing', 'rate_limited')
               OR (
                    status IN ('paused', 'failed', 'stopped')
                    AND updated_at >= %s
               )
            """,
            (retain_inactive_scan_caches_after,),
        ).fetchall()
        return (
            {_to_int(row["workspace_id"]) for row in workspace_rows},
            {_to_int(row["id"]) for row in scan_rows},
        )

    def upsert_scan_artifacts(self, conn, scan_id: int, artifacts: list[dict[str, Any]]) -> dict[str, int]:
        """Index durable scan evidence and return its database IDs by relative path."""

        artifact_ids: dict[str, int] = {}
        for artifact in artifacts:
            row = conn.execute(
                """
                INSERT INTO public.scan_artifacts
                    (scan_id, artifact_type, relative_path, sha256, size_bytes, metadata)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (scan_id, relative_path) DO UPDATE
                SET artifact_type = EXCLUDED.artifact_type,
                    sha256 = EXCLUDED.sha256,
                    size_bytes = EXCLUDED.size_bytes,
                    metadata = EXCLUDED.metadata,
                    updated_at = now()
                RETURNING id
                """,
                (
                    int(scan_id),
                    str(artifact["artifact_type"]),
                    str(artifact["relative_path"]),
                    str(artifact["sha256"]),
                    int(artifact["size_bytes"]),
                    _json(artifact.get("metadata") or {}),
                ),
            ).fetchone()
            if row:
                artifact_ids[str(artifact["relative_path"])] = int(row["id"])
        return artifact_ids

    def load_scan_artifacts(self, conn, scan_id: int) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT scan_id, artifact_type, relative_path, sha256, size_bytes, metadata
            FROM public.scan_artifacts
            WHERE scan_id = %s
            ORDER BY relative_path
            """,
            (int(scan_id),),
        ).fetchall()
        return [dict(row) for row in rows]

    def list_web_scan_workspaces(self, conn) -> list[dict[str, int]]:
        rows = conn.execute(
            """
            SELECT DISTINCT s.id AS scan_id, m.id AS metadata_id
            FROM public.scans s
            JOIN workflows.step_metadata m ON m.scan_id = s.id
            WHERE s.target_kind IN ('web_app', 'domain', 'domain_list')
               OR s.repo_kind = 'web'
            ORDER BY s.id, m.id
            """
        ).fetchall()
        return [{"scan_id": _to_int(row["scan_id"]), "metadata_id": _to_int(row["metadata_id"])} for row in rows]

    def load_existing_scan_ids(self, conn) -> set[int]:
        rows = conn.execute("SELECT id FROM public.scans").fetchall()
        return {_to_int(row["id"]) for row in rows}

    def rewrite_scan_artifact_paths(self, conn, scan_id: int, path_map: dict[str, str]) -> None:
        """Update legacy file references after their workspace files are archived."""

        if not path_map:
            return

        def rewrite(value):
            if isinstance(value, str):
                return path_map.get(value, value)
            if isinstance(value, list):
                return [rewrite(item) for item in value]
            if isinstance(value, dict):
                return {key: rewrite(item) for key, item in value.items()}
            return value

        for old_path, new_path in path_map.items():
            conn.execute(
                "UPDATE public.pah_artifacts SET artifact_path = %s WHERE scan_id = %s AND artifact_path = %s",
                (new_path, int(scan_id), old_path),
            )
        for table, columns in (
            ("workflows.vulnerabilities", ("json_answer", "pah_state_artifact", "pah_runtime_result")),
            ("public.web_tasks", ("input", "result")),
        ):
            for column in columns:
                rows = conn.execute(
                    f"SELECT id, {column} AS payload FROM {table} WHERE scan_id = %s AND {column} IS NOT NULL",
                    (int(scan_id),),
                ).fetchall()
                for row in rows:
                    before = row.get("payload")
                    after = rewrite(before)
                    if after != before:
                        conn.execute(
                            f"UPDATE {table} SET {column} = %s WHERE id = %s",
                            (_json(after), row["id"]),
                        )

    def load_web_surface(self, conn, scan_id: int) -> dict[str, Any]:
        """Load the host triage and endpoints a campaign plans from."""

        scan = conn.execute(
            "SELECT id, workflow_id, scope_policy FROM public.scans WHERE id = %s",
            (scan_id,),
        ).fetchone()
        if not scan:
            return {
                "targets": [],
                "endpoints": [],
                "scope_policy": {},
                "workflow_id": None,
                "target_profile": {},
            }
        targets = conn.execute(
            """
            SELECT id, value, state, source, tech, observations
            FROM public.scan_targets
            WHERE scan_id = %s
            ORDER BY value
            """,
            (scan_id,),
        ).fetchall()
        endpoints = conn.execute(
            """
            SELECT e.id, e.target_id, e.method, e.url, e.path, e.params, e.body_params, e.auth_required,
                   e.auth_profiles, e.source, e.response_status, e.observations, e.content_type
            FROM public.http_endpoints e
            JOIN public.scan_targets t ON t.id = e.target_id
            WHERE e.scan_id = %s AND t.state = 'attackable'
            ORDER BY e.id
            """,
            (scan_id,),
        ).fetchall()
        scope_policy = scan.get("scope_policy") or {}
        if isinstance(scope_policy, str):
            try:
                scope_policy = json.loads(scope_policy)
            except json.JSONDecodeError:
                scope_policy = {}
        campaign = conn.execute(
            "SELECT target_profile FROM public.web_campaigns WHERE scan_id = %s",
            (scan_id,),
        ).fetchone()
        target_profile = campaign.get("target_profile") if campaign else {}
        if isinstance(target_profile, str):
            try:
                target_profile = json.loads(target_profile)
            except json.JSONDecodeError:
                target_profile = {}
        return {
            "targets": [dict(row) for row in targets],
            "endpoints": [dict(row) for row in endpoints],
            "scope_policy": scope_policy if isinstance(scope_policy, dict) else {},
            "workflow_id": _to_int(scan.get("workflow_id")),
            "target_profile": target_profile if isinstance(target_profile, dict) else {},
        }

    def ensure_web_campaign(self, conn, scan_id: int) -> dict[str, Any]:
        conn.execute(
            "INSERT INTO public.web_campaigns (scan_id) VALUES (%s) ON CONFLICT (scan_id) DO NOTHING",
            (scan_id,),
        )
        row = conn.execute("SELECT * FROM public.web_campaigns WHERE scan_id = %s", (scan_id,)).fetchone()
        return dict(row) if row else {}

    def update_web_campaign(self, conn, scan_id: int, **fields: Any) -> None:
        allowed = {
            "phase",
            "state",
            "stop_reason",
            "budget",
            "counters",
            "target_profile",
            "agent_state",
            "started_at",
            "finished_at",
        }
        updates = {key: value for key, value in fields.items() if key in allowed}
        if not updates:
            return
        if updates.get("state") == "running":
            scan = conn.execute(
                "SELECT status FROM public.scans WHERE id = %s FOR SHARE",
                (int(scan_id),),
            ).fetchone()
            if not scan or str(scan.get("status") or "") != "running":
                return
        columns = []
        values: list[Any] = []
        for key, value in updates.items():
            columns.append(f"{key} = %s")
            values.append(_json(value) if key in {"budget", "counters", "target_profile", "agent_state"} else value)
        values.append(scan_id)
        conn.execute(
            f"UPDATE public.web_campaigns SET {', '.join(columns)}, updated_at = now() WHERE scan_id = %s",
            tuple(values),
        )

    def acquire_web_scan_lease(
        self,
        conn,
        *,
        scan_id: int,
        lease_id: str,
        worker_kind: str,
        metadata_id: int | None = None,
    ) -> bool:
        """Acquire live-Web2 work only while the parent scan is runnable."""

        scan = conn.execute(
            "SELECT status FROM public.scans WHERE id = %s FOR UPDATE",
            (int(scan_id),),
        ).fetchone()
        if not scan or str(scan.get("status") or "") not in {"running", "post_processing"}:
            return False
        conn.execute(
            """
            INSERT INTO public.web_scan_execution_leases
                (lease_id, scan_id, worker_kind, metadata_id, heartbeat_at)
            VALUES (%s, %s, %s, %s, now())
            ON CONFLICT (lease_id) DO NOTHING
            """,
            (str(lease_id), int(scan_id), str(worker_kind)[:80], metadata_id),
        )
        return True

    def heartbeat_web_scan_lease(self, conn, lease_id: str) -> bool:
        row = conn.execute(
            """
            UPDATE public.web_scan_execution_leases AS lease
            SET heartbeat_at = now()
            WHERE lease.lease_id = %s
            RETURNING lease.lease_id
            """,
            (str(lease_id),),
        ).fetchone()
        return row is not None

    def cancel_web_scan_leases(self, conn, scan_id: int) -> int:
        rows = conn.execute(
            """
            UPDATE public.web_scan_execution_leases
            SET cancel_requested_at = coalesce(cancel_requested_at, now())
            WHERE scan_id = %s AND cancel_requested_at IS NULL
            RETURNING lease_id
            """,
            (int(scan_id),),
        ).fetchall()
        return len(rows)

    def active_web_scan_lease_count(self, conn, scan_id: int, *, stale_after_seconds: int = 30) -> int:
        row = conn.execute(
            """
            SELECT count(*) AS count
            FROM public.web_scan_execution_leases
            WHERE scan_id = %s
              AND heartbeat_at > now() - (%s * interval '1 second')
            """,
            (int(scan_id), max(1, int(stale_after_seconds))),
        ).fetchone()
        return int((row or {}).get("count") or 0)

    def release_web_scan_lease(self, conn, lease_id: str) -> None:
        conn.execute(
            "DELETE FROM public.web_scan_execution_leases WHERE lease_id = %s",
            (str(lease_id),),
        )

    def migrate_pending_web_tasks_to_agent(self, conn, scan_id: int) -> int:
        """Preserve completed outcomes and archive unfinished matrix rows on agent migration."""

        row = conn.execute(
            """
            UPDATE public.web_tasks
            SET state = 'migrated',
                summary = 'Unstarted route/class task archived when the scan moved to lead-agent control.',
                updated_at = now()
            WHERE scan_id = %s AND state IN ('pending', 'grouped', 'running')
            RETURNING id
            """,
            (int(scan_id),),
        ).fetchall()
        return len(row)

    def append_web_agent_event(
        self,
        conn,
        *,
        scan_id: int,
        event_type: str,
        summary: str,
        state: str = "recorded",
        branch_id: str = "lead",
        payload: dict[str, Any] | None = None,
    ) -> int | None:
        row = conn.execute(
            """
            INSERT INTO public.web_agent_events
                (scan_id, branch_id, event_type, state, summary, payload)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                int(scan_id),
                str(branch_id or "lead")[:120],
                str(event_type or "activity")[:80],
                str(state or "recorded")[:80],
                str(summary or "")[:2_000],
                _json(payload or {}),
            ),
        ).fetchone()
        return int(row["id"]) if row else None

    def load_web_agent_events(
        self, conn, scan_id: int, *, after_id: int = 0, limit: int = 200, latest: bool = False
    ) -> list[dict[str, Any]]:
        order = "DESC" if latest else "ASC"
        rows = conn.execute(
            f"""
            SELECT id, branch_id, event_type, state, summary, payload, inserted_at
            FROM public.web_agent_events
            WHERE scan_id = %s AND id > %s
            ORDER BY id {order}
            LIMIT %s
            """,
            (int(scan_id), max(0, int(after_id)), max(1, min(int(limit), 500))),
        ).fetchall()
        values = [dict(row) for row in rows]
        return list(reversed(values)) if latest else values

    def insert_web_tasks(
        self,
        conn,
        *,
        scan_id: int,
        campaign_id: int | None,
        tasks: list[dict[str, Any]],
    ) -> int:
        inserted = 0
        for task in tasks:
            row = conn.execute(
                """
                INSERT INTO public.web_tasks
                    (scan_id, campaign_id, target_id, endpoint_id, vuln_class, auth_profile, priority, input)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT DO NOTHING
                RETURNING id
                """,
                (
                    scan_id,
                    campaign_id,
                    task.get("target_id"),
                    task.get("endpoint_id"),
                    task["vuln_class"],
                    task.get("auth_profile") or "none",
                    int(task.get("priority") or 0),
                    _json(task.get("input") or {}),
                ),
            ).fetchone()
            if row:
                inserted += 1
        return inserted

    def reconcile_web_tasks(
        self,
        conn,
        *,
        scan_id: int,
        campaign_id: int | None,
        tasks: list[dict[str, Any]],
    ) -> int:
        """Persist one solver task for each route, vulnerability class, and identity."""

        inserted = 0
        for task in tasks:
            task_input = dict(task.get("input") or {})
            routes = task_input.get("candidate_routes")
            if not isinstance(routes, list) or not routes:
                routes = [
                    {
                        "endpoint_id": task.get("endpoint_id"),
                        "url": task_input.get("url"),
                        "method": task_input.get("method") or "GET",
                        "path": task_input.get("path") or "/",
                        "params": task_input.get("params") or [],
                    }
                ]
            valid_routes = [
                route for route in routes if isinstance(route, dict) and route.get("endpoint_id") is not None
            ]
            if not valid_routes:
                continue
            endpoint_id = int(valid_routes[0]["endpoint_id"])
            batch_input = {
                **task_input,
                "candidate_routes": valid_routes,
                "route_count": len(valid_routes),
            }
            row = conn.execute(
                """
                INSERT INTO public.web_tasks
                    (scan_id, campaign_id, target_id, endpoint_id, vuln_class, auth_profile, priority, input)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (scan_id, (COALESCE(endpoint_id, 0)), vuln_class, auth_profile) DO UPDATE
                SET state = 'pending', input = EXCLUDED.input,
                    priority = GREATEST(public.web_tasks.priority, EXCLUDED.priority),
                    summary = CASE WHEN public.web_tasks.state = 'grouped' THEN NULL ELSE public.web_tasks.summary END,
                    result = CASE WHEN public.web_tasks.state = 'grouped' THEN NULL ELSE public.web_tasks.result END,
                    updated_at = now()
                WHERE public.web_tasks.state IN ('grouped', 'pending')
                RETURNING id
                """,
                (
                    scan_id,
                    campaign_id,
                    task.get("target_id"),
                    endpoint_id,
                    task["vuln_class"],
                    task.get("auth_profile") or "none",
                    int(task.get("priority") or 0),
                    _json(batch_input),
                ),
            ).fetchone()
            if row:
                inserted += 1
        return inserted

    def requeue_grouped_web_tasks(self, conn, scan_id: int) -> int:
        """Turn legacy grouped aliases into individual auditable route tasks."""

        rows = conn.execute(
            """
            SELECT id, endpoint_id, vuln_class, auth_profile, input, result, summary
            FROM public.web_tasks
            WHERE scan_id = %s AND state = 'grouped'
            ORDER BY priority DESC, id
            FOR UPDATE SKIP LOCKED
            """,
            (scan_id,),
        ).fetchall()
        requeued = 0
        for row in rows:
            task_input = row.get("input") if isinstance(row.get("input"), dict) else {}
            task_input = dict(task_input)
            old_result = row.get("result") if isinstance(row.get("result"), dict) else {}
            history = task_input.get("_autonomous_history")
            history = list(history) if isinstance(history, list) else []
            routes = task_input.get("candidate_routes")
            routes = [route for route in routes if isinstance(route, dict)] if isinstance(routes, list) else []
            endpoint_id = int(row["endpoint_id"]) if row.get("endpoint_id") is not None else None
            route = next(
                (
                    item
                    for item in routes
                    if endpoint_id is not None and str(item.get("endpoint_id")) == str(endpoint_id)
                ),
                routes[0] if routes else None,
            )
            history.append(
                {
                    "kind": "legacy_group_split",
                    "prior_state": "grouped",
                    "summary": str(row.get("summary") or "")[:300],
                    "representative_task": old_result.get("grouped_into"),
                    "prior_route_count": len(routes),
                }
            )
            task_input["_autonomous_history"] = history
            task_input["legacy_group_replay"] = True
            if route is not None:
                task_input["candidate_routes"] = [route]
                task_input["route_count"] = 1
                task_input["url"] = route.get("url") or task_input.get("url")
                task_input["method"] = route.get("method") or task_input.get("method") or "GET"
                task_input["path"] = route.get("path") or task_input.get("path") or "/"
                task_input["params"] = route.get("params") or task_input.get("params") or []
            updated = conn.execute(
                """
                UPDATE public.web_tasks
                SET state = 'pending', input = %s, result = NULL, vulnerability_id = NULL,
                    summary = 'requeued as an individual route task; prior grouping retained in history',
                    updated_at = now()
                WHERE id = %s AND state = 'grouped'
                RETURNING id
                """,
                (_json(task_input), int(row["id"])),
            ).fetchone()
            requeued += int(updated is not None)
        return requeued

    def lock_web_campaign(self, conn, scan_id: int) -> dict[str, Any]:
        """Serialize campaign counter and finding-key updates across solver workers."""

        conn.execute("SELECT id FROM public.scans WHERE id = %s FOR SHARE", (int(scan_id),)).fetchone()
        self.ensure_web_campaign(conn, scan_id)
        row = conn.execute(
            "SELECT * FROM public.web_campaigns WHERE scan_id = %s FOR UPDATE",
            (scan_id,),
        ).fetchone()
        return dict(row) if row else {}

    def claim_web_tasks(self, conn, scan_id: int, limit: int = 1) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            WITH claimed AS (
                SELECT id FROM public.web_tasks
                WHERE scan_id = %s AND state = 'pending'
                ORDER BY priority DESC, id
                LIMIT %s
                FOR UPDATE SKIP LOCKED
            )
            UPDATE public.web_tasks t
            SET state = 'running', attempts = attempts + 1, updated_at = now()
            FROM claimed
            WHERE t.id = claimed.id
            RETURNING t.*
            """,
            (scan_id, max(1, int(limit))),
        ).fetchall()
        return [dict(row) for row in rows]

    def requeue_web_tasks_for_deeper_pass(
        self,
        conn,
        scan_id: int,
        *,
        pass_guidance: list[str] | None = None,
        limit: int | None = None,
    ) -> int:
        """Queue model-proposed, evidence-backed follow-ups without a pass ceiling."""

        del pass_guidance, limit  # legacy arguments are ignored; follow-up work is data-driven.
        rows = conn.execute(
            """
            SELECT id, vuln_class, state, input, result, summary
            FROM public.web_tasks
            WHERE scan_id = %s AND state IN ('no_signal', 'done')
              AND COALESCE(
                    result->'follow_up',
                    result->'execution'->'follow_up'
                  )->>'continue_review' = 'true'
            ORDER BY
              CASE
                WHEN input->'autonomous_deepening'->>'pass' ~ '^[0-9]+$'
                THEN (input->'autonomous_deepening'->>'pass')::integer
                ELSE 0
              END ASC,
              priority DESC, id
            FOR UPDATE SKIP LOCKED
            """,
            (scan_id,),
        ).fetchall()
        requeued = 0
        for row in rows:
            task_input = row.get("input") if isinstance(row.get("input"), dict) else {}
            old_result = row.get("result") if isinstance(row.get("result"), dict) else {}
            follow_up = old_result.get("follow_up") if isinstance(old_result.get("follow_up"), dict) else {}
            if not follow_up and isinstance(old_result.get("execution"), dict):
                execution_follow_up = old_result["execution"].get("follow_up")
                follow_up = execution_follow_up if isinstance(execution_follow_up, dict) else {}
            focus = " ".join(str(follow_up.get("next_focus") or "").split())
            evidence_basis = " ".join(str(follow_up.get("evidence_basis") or "").split())
            stop_condition = " ".join(str(follow_up.get("stop_condition") or "").split())
            if not focus or not evidence_basis or not stop_condition:
                follow_up = {
                    **follow_up,
                    "continue_review": False,
                    "queue_reason": "follow_up_missing_basis_or_stop_condition",
                }
                old_result["follow_up"] = follow_up
                conn.execute(
                    "UPDATE public.web_tasks SET result = %s, summary = %s, updated_at = now() WHERE id = %s",
                    (
                        _json(old_result),
                        "No follow-up queued: proposal lacked an evidence basis or stop condition.",
                        int(row["id"]),
                    ),
                )
                continue

            focus_key = hashlib.sha256(focus.casefold().encode("utf-8")).hexdigest()
            deepening = task_input.get("autonomous_deepening")
            prior_pass = 0
            if isinstance(deepening, dict):
                try:
                    prior_pass = max(0, int(deepening.get("pass") or 0))
                except (TypeError, ValueError):
                    prior_pass = 0
            history = task_input.get("_autonomous_history")
            history = list(history) if isinstance(history, list) else []
            prior_focus_keys = {
                str(item.get("focus_key")) for item in history if isinstance(item, dict) and item.get("focus_key")
            }
            if focus_key in prior_focus_keys:
                old_result["follow_up"] = {
                    **follow_up,
                    "continue_review": False,
                    "queue_reason": "duplicate_follow_up_focus",
                }
                conn.execute(
                    "UPDATE public.web_tasks SET result = %s, summary = %s, updated_at = now() WHERE id = %s",
                    (
                        _json(old_result),
                        "No follow-up queued: the proposed focus duplicates a prior pass.",
                        int(row["id"]),
                    ),
                )
                continue

            if old_result:
                history.append(
                    {
                        "kind": "deeper_pass_result",
                        "pass": prior_pass,
                        "summary": str(row.get("summary") or "")[:300],
                        "focus_key": focus_key,
                        "focus": focus,
                        "evidence_basis": evidence_basis,
                        "findings": int(old_result.get("findings") or 0),
                        "endpoints": int(old_result.get("endpoints") or 0),
                        "leads": int(old_result.get("leads") or 0),
                        "diagnostic_code": str((old_result.get("diagnostic") or {}).get("code") or "")[:96],
                    }
                )
            task_input = dict(task_input)
            task_input["_autonomous_history"] = history
            task_input["autonomous_deepening"] = {
                "pass": prior_pass + 1,
                "focus": focus,
                "evidence_basis": evidence_basis,
                "stop_condition": stop_condition,
                "focus_key": focus_key,
            }
            conn.execute(
                """
                UPDATE public.web_tasks
                SET state = 'pending', input = %s, summary = %s, updated_at = now()
                WHERE id = %s AND state IN ('no_signal', 'done')
                """,
                (
                    _json(task_input),
                    f"Queued evidence-backed autonomous follow-up pass {prior_pass + 1}.",
                    int(row["id"]),
                ),
            )
            requeued += 1
        return requeued

    def requeue_web_tasks_missing_trace(self, conn, scan_id: int) -> int:
        """Replay legacy terminal tasks once when they have no execution trace."""

        rows = conn.execute(
            """
            SELECT id, state, input, result, summary
            FROM public.web_tasks
            WHERE scan_id = %s
              AND COALESCE(input->>'_audit_replay_requested', 'false') <> 'true'
              AND (
                  state = 'skipped'
                  OR (state IN ('done', 'no_signal') AND result->'execution'->'trace_artifact' IS NULL)
              )
            ORDER BY priority DESC, id
            FOR UPDATE SKIP LOCKED
            """,
            (scan_id,),
        ).fetchall()
        for row in rows:
            task_input = row.get("input") if isinstance(row.get("input"), dict) else {}
            history = task_input.get("_autonomous_history")
            history = list(history) if isinstance(history, list) else []
            old_result = row.get("result") if isinstance(row.get("result"), dict) else {}
            history.append(
                {
                    "kind": "legacy_task_replay",
                    "prior_state": str(row.get("state") or "unknown"),
                    "summary": str(row.get("summary") or "")[:300],
                    "findings": int(old_result.get("findings") or 0),
                    "endpoints": int(old_result.get("endpoints") or 0),
                    "route_outcomes": len(old_result.get("route_outcomes") or []),
                }
            )
            task_input = dict(task_input)
            task_input["_autonomous_history"] = history
            task_input["_audit_replay_requested"] = True
            conn.execute(
                """
                UPDATE public.web_tasks
                SET state = 'pending', input = %s,
                    summary = 'queued once to record request-level execution evidence', updated_at = now()
                WHERE id = %s AND state IN ('done', 'no_signal', 'skipped')
                """,
                (_json(task_input), int(row["id"])),
            )
        return len(rows)

    def queue_finding_escalation_case(
        self,
        conn,
        *,
        scan: dict[str, Any],
        vulnerability_id: int,
        finding: dict[str, Any],
        scope_policy: dict[str, Any],
        model_snapshot: dict[str, Any],
    ) -> int | None:
        """Automatically queue a pinned Super Triager case for each new web finding."""

        if str(scan.get("target_kind") or scan.get("targetKind") or "") not in {"web_app", "domain", "domain_list"}:
            return None
        url = str(finding.get("url") or finding.get("location") or "").strip()
        try:
            parsed = urlsplit(url)
        except ValueError:
            return None
        host = (parsed.hostname or "").lower()
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or scope_state(scope_policy, host) != "attackable"
            or is_protected_url(scope_policy, url)
        ):
            return None

        existing = conn.execute(
            "SELECT id FROM public.finding_escalation_cases WHERE vulnerability_id = %s ORDER BY id DESC LIMIT 1",
            (int(vulnerability_id),),
        ).fetchone()
        if existing:
            return int(existing["id"])

        scan_id = int(scan.get("id") or scan.get("scan_id") or 0)
        scope_json = json.dumps(scope_policy, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        finding_shape = {
            "title": str(finding.get("title") or ""),
            "vulnClass": str(
                finding.get("vuln_class") or finding.get("vulnerability_type") or finding.get("type") or ""
            )
            .strip()
            .lower(),
            "method": str(finding.get("method") or "GET").upper(),
            "parameter": str(finding.get("parameter") or ""),
            "severity": finding.get("severity") or finding.get("impact") or None,
        }
        shape_json = json.dumps(finding_shape, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        campaign_row = conn.execute(
            "SELECT target_profile FROM public.web_campaigns WHERE scan_id = %s",
            (scan_id,),
        ).fetchone()
        target_profile = campaign_row.get("target_profile") if isinstance(campaign_row, dict) else {}
        if isinstance(target_profile, str):
            try:
                target_profile = json.loads(target_profile)
            except json.JSONDecodeError:
                target_profile = {}
        target_profile = target_profile if isinstance(target_profile, dict) else {}
        auth_results = (
            target_profile.get("auth_results") if isinstance(target_profile.get("auth_results"), list) else []
        )
        authenticated_labels = {
            str(item.get("label") or "")
            for item in auth_results
            if isinstance(item, dict) and item.get("status") == "authenticated"
        }
        profiles = [
            row
            for row in self.load_scan_auth_profiles(conn, scan_id)
            if str(row.get("status") or "") == "ready"
            and (str(row.get("kind") or "") != "form" or str(row.get("label") or "") in authenticated_labels)
        ]
        identity_labels = list(
            dict.fromkeys(["none", *[str(row.get("label") or "") for row in profiles if row.get("label")]])
        )
        identity_snapshot = [
            {
                "label": str(row.get("label") or ""),
                "role": row.get("role") or None,
                "kind": row.get("kind") or None,
            }
            for row in profiles
            if row.get("label")
        ]
        identity_snapshot.insert(0, {"label": "none", "role": "Unauthenticated", "kind": "anonymous"})
        artifact_rows = conn.execute(
            "SELECT id FROM public.pah_artifacts WHERE scan_id = %s AND vulnerability_id = %s ORDER BY inserted_at",
            (scan_id, int(vulnerability_id)),
        ).fetchall()
        evidence_ids = [str(row["id"]) for row in artifact_rows]
        evidence_artifact = (
            finding.get("evidence_artifact") if isinstance(finding.get("evidence_artifact"), dict) else {}
        )
        scan_artifact_id = evidence_artifact.get("scan_artifact_id")
        if scan_artifact_id is not None and str(scan_artifact_id).isdigit():
            evidence_ids.append(f"scan-artifact:{scan_artifact_id}")
        vuln_class = finding_shape["vulnClass"]
        method = finding_shape["method"]
        parameter = finding_shape["parameter"]
        auth_profile = str(finding.get("auth_profile") or "none")
        controlled_object_classes = {
            "idor",
            "access_control",
            "broken_function_authorization",
            "broken_object_property_authorization",
        }
        safe_validator_classes = {
            "open_redirect",
            "xss",
            "sqli",
            "ssrf",
            *controlled_object_classes,
        }
        can_replay = (
            vuln_class in safe_validator_classes
            and method == "GET"
            and bool(parameter)
            and vuln_class not in controlled_object_classes
        )
        can_read_only_follow_up = not can_replay and vuln_class not in controlled_object_classes
        step_status = "planned" if can_replay or can_read_only_follow_up else "not_tested"
        step_reason = (
            None
            if can_replay or can_read_only_follow_up
            else (
                "Access-control escalation needs an operator-provided test-owned object and synthetic marker before "
                "another identity can be tested."
            )
        )
        operation = (
            {
                "type": "deterministic_web_replay",
                "vulnClass": vuln_class,
                "method": method,
                "requiresScopeProxy": True,
            }
            if can_replay
            else (
                {
                    "type": "main_agent_followup",
                    "execution": "scan_main_agent",
                    "readOnly": True,
                    "evidenceBasis": "Original candidate evidence and validator outcome",
                }
                if can_read_only_follow_up
                else {"type": "operator_review", "recommendationOnly": True, "safeOperation": "operator_only"}
            )
        )
        created_at = datetime.now(timezone.utc).isoformat()
        case_row = conn.execute(
            """
            INSERT INTO public.finding_escalation_cases (
                scan_id, vulnerability_id, status, phase, frozen_scope, scope_sha256,
                target_snapshot, identity_labels, identity_snapshot, original_evidence_ids,
                model_snapshot, budget, counters, technical_severity, program_eligibility,
                submission_readiness, stop_reason, inserted_at, updated_at
            ) VALUES (%s, %s, 'pending', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                'unknown', 'not_ready', NULL, now(), now())
            RETURNING id
            """,
            (
                scan_id,
                int(vulnerability_id),
                "reproduce" if can_replay else ("main_agent" if can_read_only_follow_up else "review"),
                _json(scope_policy),
                hashlib.sha256(scope_json.encode("utf-8")).hexdigest(),
                _json(
                    {
                        "targetKind": scan.get("target_kind") or scan.get("targetKind"),
                        "host": host,
                        "route": parsed.path or "/",
                        "method": method,
                        "urlSha256": hashlib.sha256(url.encode("utf-8")).hexdigest(),
                        "findingSha256": hashlib.sha256(shape_json.encode("utf-8")).hexdigest(),
                        "capturedAt": created_at,
                    }
                ),
                _json(identity_labels),
                _json(identity_snapshot),
                _json(evidence_ids),
                _json(model_snapshot),
                _json({"policy": "evidence-driven; no request-count or wall-clock campaign ceiling"}),
                _json(
                    {"requests": 0, "branchesAttempted": 0, "agentFollowups": 0, "modelCalls": 0, "activeSeconds": 0}
                ),
                str(finding.get("severity") or finding.get("impact") or "")[:80] or None,
            ),
        ).fetchone()
        if not case_row:
            return None
        case_id = int(case_row["id"])
        conn.execute(
            """
            INSERT INTO public.finding_escalation_steps (
                case_id, ordinal, slug, title, question, evidence_basis, expected_impact,
                required_identity, safe_operation, stop_condition, status, reason, evidence_ids,
                finished_at, inserted_at, updated_at
            ) VALUES (%s, 0, 'reproduce', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                CASE WHEN %s = 'planned' THEN NULL ELSE now() END, now(), now())
            ON CONFLICT (case_id, slug) DO NOTHING
            """,
            (
                case_id,
                "Reproduce the reported behavior"
                if can_replay
                else (
                    "Investigate the candidate with a read-only main-agent follow-up"
                    if can_read_only_follow_up
                    else "Prepare controlled access-control evidence"
                ),
                "Does the reported behavior reproduce, and what scoped, evidence-backed follow-up can safely establish impact?"
                if can_replay
                else (
                    "Inspect the same in-scope workflow using only read-only requests. Do not submit the original form or change target state."
                    if can_read_only_follow_up
                    else "What operator-owned test object and synthetic marker are needed to compare access safely?"
                ),
                _json(
                    [
                        {
                            "source": "finding",
                            "fields": ["title", "url", "method", "parameter", "validation", "validation_detail"],
                        }
                    ]
                ),
                str(
                    finding.get("impact")
                    or finding.get("severity")
                    or "Unrated; assess only after reproduced evidence."
                )[:500],
                auth_profile if can_replay and auth_profile in identity_labels else "none",
                _json(operation),
                "Stop when the finding is refuted, the frozen scope or test identity is unavailable, an operator stops the case, or the next action would cross a safety boundary.",
                step_status,
                step_reason,
                _json(evidence_ids),
                step_status,
            ),
        )
        return case_id

    def recover_finding_escalation_cases(self, conn) -> int:
        """Resume interrupted cases without losing the step's attempt history."""

        conn.execute(
            """
            UPDATE public.finding_escalation_steps
            SET status = 'planned', reason = 'resuming after engine interruption',
                finished_at = NULL, updated_at = now()
            WHERE status = 'attempted' AND finished_at IS NULL
              AND case_id IN (
                  SELECT id FROM public.finding_escalation_cases WHERE status = 'running'
              )
            """
        )
        rows = conn.execute(
            """
            UPDATE public.finding_escalation_cases
            SET status = 'pending', stop_reason = 'worker_interrupted',
                counters = jsonb_set(
                    coalesce(counters, '{}'::jsonb), '{activeSeconds}',
                    to_jsonb(coalesce((counters->>'activeSeconds')::numeric, 0)
                        + coalesce(extract(epoch from now() - last_resumed_at), 0)), true
                ),
                last_resumed_at = NULL, updated_at = now()
            WHERE status = 'running'
            RETURNING id
            """
        ).fetchall()
        return len(rows)

    def claim_finding_escalation_case(self, conn) -> dict[str, Any] | None:
        row = conn.execute(
            """
            WITH next_case AS (
                SELECT c.id
                FROM public.finding_escalation_cases c
                JOIN public.scans s ON s.id = c.scan_id
                WHERE c.status = 'pending'
                  AND s.status NOT IN ('cancelled', 'failed')
                  AND (
                      NOT EXISTS (
                          SELECT 1 FROM public.finding_escalation_steps planned
                          WHERE planned.case_id = c.id AND planned.status = 'planned'
                      )
                      OR EXISTS (
                          SELECT 1 FROM public.finding_escalation_steps ready
                          WHERE ready.case_id = c.id AND ready.status = 'planned'
                            AND (
                                ready.result->'diagnostic'->>'retryAfterAt' IS NULL
                                OR (ready.result->'diagnostic'->>'retryAfterAt')::timestamptz <= now()
                            )
                      )
                  )
                  AND pg_try_advisory_xact_lock(c.scan_id)
                  AND NOT EXISTS (
                      SELECT 1 FROM public.finding_escalation_cases active
                      WHERE active.scan_id = c.scan_id AND active.status = 'running'
                  )
                ORDER BY c.inserted_at, c.id
                FOR UPDATE OF c SKIP LOCKED
                LIMIT 1
            )
            UPDATE public.finding_escalation_cases c
            SET status = 'running', phase = CASE WHEN EXISTS (
                    SELECT 1 FROM public.finding_escalation_steps s
                    WHERE s.case_id = c.id AND s.status = 'planned'
                      AND s.safe_operation->>'type' = 'main_agent_followup'
                ) THEN 'main_agent' ELSE 'reproduce' END,
                started_at = coalesce(c.started_at, now()), last_resumed_at = now(), stop_reason = NULL,
                updated_at = now()
            FROM next_case n
            WHERE c.id = n.id
            RETURNING c.*
            """
        ).fetchone()
        return dict(row) if row else None

    def load_finding_escalation_context(self, conn, case_id: int) -> dict[str, Any] | None:
        case = conn.execute(
            "SELECT * FROM public.finding_escalation_cases WHERE id = %s",
            (case_id,),
        ).fetchone()
        if not case:
            return None
        scan = self.load_scan(conn, int(case["scan_id"]))
        vulnerability = conn.execute(
            """
            SELECT id, scan_id, scan_metadata_id, json_answer, pah_state,
                   pah_state_history, pah_state_artifact_id
            FROM workflows.vulnerabilities WHERE id = %s
            """,
            (int(case["vulnerability_id"]),),
        ).fetchone()
        return {
            "case": dict(case),
            "scan": dict(scan) if scan else None,
            "vulnerability": dict(vulnerability) if vulnerability else None,
        }

    def claim_finding_escalation_step(self, conn, case_id: int) -> dict[str, Any] | None:
        row = conn.execute(
            """
            WITH next_step AS (
                SELECT id FROM public.finding_escalation_steps
                WHERE case_id = %s AND status = 'planned'
                  AND (
                      result->'diagnostic'->>'retryAfterAt' IS NULL
                      OR (result->'diagnostic'->>'retryAfterAt')::timestamptz <= now()
                  )
                ORDER BY ordinal, id
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE public.finding_escalation_steps s
            SET status = 'attempted', attempt_count = s.attempt_count + 1,
                started_at = now(), finished_at = NULL, updated_at = now()
            FROM next_step n
            WHERE s.id = n.id
            RETURNING s.*
            """,
            (case_id,),
        ).fetchone()
        return dict(row) if row else None

    def update_finding_escalation_step(
        self,
        conn,
        step_id: int,
        *,
        status: str,
        reason: str,
        result: dict[str, Any] | None = None,
        evidence_ids: list[int] | None = None,
    ) -> None:
        conn.execute(
            """
            UPDATE public.finding_escalation_steps
            SET status = %s, reason = %s, result = %s, evidence_ids = %s,
                finished_at = now(), updated_at = now()
            WHERE id = %s
              AND EXISTS (
                  SELECT 1 FROM public.finding_escalation_cases c
                  WHERE c.id = finding_escalation_steps.case_id AND c.status = 'running'
              )
            """,
            (
                status,
                reason[:2_000],
                _json(result) if result is not None else None,
                _json([str(item) for item in (evidence_ids or [])]),
                step_id,
            ),
        )

    def finish_finding_escalation_case(
        self,
        conn,
        case_id: int,
        *,
        status: str,
        phase: str,
        stop_reason: str | None,
        counters: dict[str, Any],
    ) -> None:
        conn.execute(
            """
            UPDATE public.finding_escalation_cases
            SET status = %s, phase = %s, stop_reason = %s,
                counters = jsonb_set(
                    coalesce(%s::jsonb, '{}'::jsonb), '{activeSeconds}',
                    to_jsonb(coalesce((coalesce(%s::jsonb, '{}'::jsonb)->>'activeSeconds')::numeric, 0)
                        + coalesce(extract(epoch from now() - last_resumed_at), 0)), true
                ),
                last_resumed_at = NULL,
                finished_at = CASE WHEN %s IN ('completed', 'blocked', 'failed', 'cancelled') THEN now() ELSE NULL END,
                updated_at = now()
            WHERE id = %s AND status = 'running'
            """,
            (status, phase, stop_reason, _json(counters), _json(counters), status, case_id),
        )

    def update_finding_escalation_counters(self, conn, case_id: int, counters: dict[str, Any]) -> None:
        conn.execute(
            "UPDATE public.finding_escalation_cases SET counters = %s, updated_at = now() WHERE id = %s AND status = 'running'",
            (_json(counters), case_id),
        )

    def save_finding_escalation_assessment(self, conn, case_id: int, assessment: dict[str, Any]) -> bool:
        case = conn.execute(
            """
            SELECT identity_labels, budget, counters
            FROM public.finding_escalation_cases
            WHERE id = %s AND status = 'running'
            FOR UPDATE
            """,
            (case_id,),
        ).fetchone()
        if not case:
            return False
        probe = assessment.get("next_safe_probe") if isinstance(assessment.get("next_safe_probe"), dict) else {}
        if probe.get("safe_operation") == "main_agent":
            labels = case.get("identity_labels") if isinstance(case.get("identity_labels"), list) else []
            if not probe.get("required_identity") or probe["required_identity"] not in labels:
                probe["safe_operation"] = "operator_only"
                probe["required_identity"] = "A configured ready test identity must be selected."

        row = conn.execute(
            """
            UPDATE public.finding_escalation_cases
            SET reviewer_assessment = %s, updated_at = now()
            WHERE id = %s AND status = 'running' AND reviewer_assessment IS NULL
            RETURNING id
            """,
            (_json(assessment), case_id),
        ).fetchone()
        if not row:
            return False
        if assessment.get("status") in {"available", "fallback"} and probe.get("safe_operation") in {
            "main_agent",
            "operator_only",
        }:
            counters = case.get("counters") if isinstance(case.get("counters"), dict) else {}
            agent_count = int(counters.get("agentFollowups") or 0)
            agent_dispatch = probe.get("safe_operation") == "main_agent"
            ordinal = conn.execute(
                "SELECT coalesce(max(ordinal), -1) + 1 AS next_ordinal FROM public.finding_escalation_steps WHERE case_id = %s",
                (case_id,),
            ).fetchone()
            next_ordinal = int((ordinal or {}).get("next_ordinal") or 0)
            slug = f"main-agent-followup-{agent_count + 1}" if agent_dispatch else f"operator-followup-{next_ordinal}"
            title = "Main agent follow-up" if agent_dispatch else "Reviewer recommended follow-up"
            operation = (
                {
                    "type": "main_agent_followup",
                    "execution": "scan_main_agent",
                    "readOnly": True,
                    "evidenceBasis": str(probe.get("evidence_basis") or "")[:600],
                }
                if agent_dispatch
                else {
                    "type": "operator_review",
                    "recommendationOnly": True,
                    "evidenceBasis": str(probe.get("evidence_basis") or "")[:600],
                    "safeOperation": "operator_only",
                }
            )
            branch_status = "planned" if agent_dispatch else "not_tested"
            branch_reason = None if agent_dispatch else "Requires operator-supplied setup, identity, or policy review."
            conn.execute(
                """
                INSERT INTO public.finding_escalation_steps (
                    case_id, ordinal, slug, title, question, evidence_basis, expected_impact,
                    required_identity, safe_operation, stop_condition, status, reason, result,
                    evidence_ids, finished_at, inserted_at, updated_at
                ) VALUES (%s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, '[]'::jsonb,
                    CASE WHEN %s = 'planned' THEN NULL ELSE now() END, now(), now())
                ON CONFLICT (case_id, slug) DO NOTHING
                """,
                (
                    case_id,
                    next_ordinal,
                    slug,
                    title,
                    str(probe.get("question") or "")[:600],
                    _json([{"source": "reviewer_assessment", "fields": ["captured branch outcomes"]}]),
                    str(probe.get("expected_impact") or "")[:500],
                    str(probe.get("required_identity") or "")[:200],
                    _json(operation),
                    str(probe.get("stop_condition") or "")[:500],
                    branch_status,
                    branch_reason,
                    _json(
                        {
                            "advisoryOnly": not agent_dispatch,
                            "model": assessment.get("model"),
                            "provider": assessment.get("provider"),
                        }
                    ),
                    branch_status,
                ),
            )
        return True

    def retry_failed_web_tasks(self, conn, scan_id: int) -> int:
        """Retry transient harness failures with backoff and no attempt ceiling.

        The delay is bounded to avoid hammering a failed provider or local
        runner, while the work itself stays eligible until it produces an
        outcome or an operator stops the scan.
        """

        rows = conn.execute(
            """
            UPDATE public.web_tasks
            SET state = 'pending', summary = 'retrying a retryable harness failure', updated_at = now()
            WHERE scan_id = %s AND state = 'failed'
              AND updated_at <= now() - make_interval(
                    secs => LEAST(300, 5 * power(2, LEAST(GREATEST(attempts, 0), 6)))::integer
                  )
              AND (
                  result->'diagnostic'->>'retryable' = 'true'
                  OR result->'diagnostic'->>'code' = 'start_failed'
              )
            RETURNING id
            """,
            (scan_id,),
        ).fetchall()
        return len(rows)

    def count_retryable_failed_web_tasks(self, conn, scan_id: int) -> int:
        row = conn.execute(
            """
            SELECT count(*) AS count
            FROM public.web_tasks
            WHERE scan_id = %s AND state = 'failed'
              AND (
                  result->'diagnostic'->>'retryable' = 'true'
                  OR result->'diagnostic'->>'code' = 'start_failed'
              )
            """,
            (scan_id,),
        ).fetchone()
        return int(row.get("count") or 0) if row else 0

    def recover_running_web_tasks(self, conn) -> int:
        """Return in-flight campaign work to the queue after an engine restart."""

        rows = conn.execute(
            """
            UPDATE public.web_tasks
            SET state = 'pending', summary = 'resuming after engine restart', updated_at = now()
            WHERE state = 'running'
            RETURNING id
            """
        ).fetchall()
        return len(rows)

    def release_running_web_tasks(self, conn, task_ids: list[int], *, summary: str) -> int:
        """Return only still-running work to the queue without resetting completed tasks."""

        if not task_ids:
            return 0
        rows = conn.execute(
            """
            UPDATE public.web_tasks
            SET state = 'pending', summary = %s, updated_at = now()
            WHERE id = ANY(%s::bigint[]) AND state = 'running'
            RETURNING id
            """,
            (summary, task_ids),
        ).fetchall()
        return len(rows)

    def finish_web_task(
        self,
        conn,
        task_id: int,
        *,
        state: str,
        summary: str | None = None,
        result: dict[str, Any] | None = None,
        vulnerability_id: int | None = None,
    ) -> None:
        previous = conn.execute(
            "SELECT input, result, summary FROM public.web_tasks WHERE id = %s FOR UPDATE",
            (task_id,),
        ).fetchone()
        if isinstance(result, dict) and previous:
            result = dict(result)
            old_result = previous.get("result") if isinstance(previous.get("result"), dict) else {}
            task_input = previous.get("input") if isinstance(previous.get("input"), dict) else {}
            autonomous_history = task_input.get("_autonomous_history")
            history = (
                list(autonomous_history)
                if isinstance(autonomous_history, list)
                else list(old_result.get("attempt_history") or [])
            )
            old_diagnostic = old_result.get("diagnostic")
            if isinstance(old_diagnostic, dict):
                history.append(
                    {
                        "kind": "harness_failure",
                        "summary": str(previous.get("summary") or "")[:300],
                        "diagnostic": old_diagnostic,
                    }
                )
            if history:
                result["attempt_history"] = history
        conn.execute(
            """
            UPDATE public.web_tasks
            SET state = %s, summary = %s, result = %s, vulnerability_id = %s, updated_at = now()
            WHERE id = %s
            """,
            (state, summary, _json(result) if result is not None else None, vulnerability_id, task_id),
        )
        if state not in {"done", "no_signal"}:
            # Route-family aliases are only covered when the representative
            # actually ran to a recorded result. A failed, skipped, or blocked
            # representative must return its aliases to the queue.
            conn.execute(
                """
                UPDATE public.web_tasks
                SET state = 'pending',
                    summary = 'representative did not complete; route returned to the campaign queue',
                    result = NULL,
                    updated_at = now()
                WHERE scan_id = (SELECT scan_id FROM public.web_tasks WHERE id = %s)
                  AND state = 'grouped'
                  AND result->>'grouped_into' = %s
                """,
                (task_id, str(task_id)),
            )

    def web_task_counts(self, conn, scan_id: int) -> dict[str, int]:
        rows = conn.execute(
            "SELECT state, count(*) AS count FROM public.web_tasks WHERE scan_id = %s GROUP BY state",
            (scan_id,),
        ).fetchall()
        return {str(row["state"]): int(row["count"]) for row in rows}

    def web_security_task_success_count(self, conn, scan_id: int) -> int:
        """Count successful security checks, excluding route-inventory work."""

        row = conn.execute(
            """
            SELECT count(*) AS count
            FROM public.web_tasks
            WHERE scan_id = %s
              AND vuln_class <> 'surface_discovery'
              AND state IN ('done', 'no_signal')
            """,
            (scan_id,),
        ).fetchone()
        return int(row["count"] or 0) if row else 0

    def load_scan_auth_profiles(self, conn, scan_id: int) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT p.id, p.label, p.kind, p.role, p.secret_ref, p.status,
                   p.mailbox_connection_id,
                   m.provider AS mailbox_provider,
                   m.address AS mailbox_address,
                   m.secret_ref AS mailbox_secret_ref,
                   m.status AS mailbox_status
            FROM public.scan_auth_profiles p
            LEFT JOIN public.web_mailbox_connections m ON m.id = p.mailbox_connection_id
            WHERE p.scan_id = %s
            ORDER BY p.label
            """,
            (scan_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def update_scan_auth_profile_status(self, conn, profile_id: int, *, status: str, error: str | None) -> None:
        conn.execute(
            """
            UPDATE public.scan_auth_profiles
            SET status = %s, last_error = %s, updated_at = now()
            WHERE id = %s
            """,
            (status, error, profile_id),
        )

    def update_mailbox_connection_status(self, conn, mailbox_id: int, *, status: str, error: str | None) -> None:
        conn.execute(
            """
            UPDATE public.web_mailbox_connections
            SET status = %s, last_error = %s, updated_at = now()
            WHERE id = %s
            """,
            (status, error, mailbox_id),
        )

    def latest_metadata_id(self, conn, scan_id: int) -> int | None:
        row = conn.execute(
            "SELECT id FROM workflows.step_metadata WHERE scan_id = %s ORDER BY id DESC LIMIT 1",
            (scan_id,),
        ).fetchone()
        return _to_int(row["id"]) if row else None

    def ensure_web_recon_metadata(
        self,
        conn,
        *,
        scan: dict[str, Any],
        model: str | None,
        harness: str | None,
        thinking_effort: str | None,
        model_provider: str | None,
    ) -> int:
        """Create a durable workflow anchor for target-first web scans.

        Web scans bypass generic model workflow steps. Their deterministic recon
        and campaign still need a real metadata row for workspace ownership and
        vulnerability provenance, so attach that work to the workflow's map step.
        """

        scan_id = int(scan["id"])
        workflow_id = int(scan["workflow_id"])
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"web-recon-metadata:{scan_id}",))
        workflow = conn.execute(
            "SELECT step_ids FROM public.llm_workflows WHERE id = %s",
            (workflow_id,),
        ).fetchone()
        if not workflow or not workflow["step_ids"]:
            raise ValueError(f"web scan {scan_id} workflow {workflow_id} has no steps for metadata")

        step_rows = conn.execute(
            "SELECT id, name FROM public.steps WHERE id = ANY(%s::bigint[])",
            (workflow["step_ids"],),
        ).fetchall()
        by_id = {_to_int(row["id"]): row for row in step_rows}
        ordered_steps = [by_id.get(_to_int(step_id)) for step_id in workflow["step_ids"]]
        ordered_steps = [row for row in ordered_steps if row]
        map_step = next(
            (row for row in ordered_steps if "map the live surface" in str(row["name"] or "").lower()),
            ordered_steps[0] if ordered_steps else None,
        )
        if not map_step:
            raise ValueError(f"web scan {scan_id} workflow {workflow_id} references no available steps")
        step_id = _to_int(map_step["id"])

        existing = conn.execute(
            """
            SELECT id
            FROM workflows.step_metadata
            WHERE scan_id = %s AND workflow_id = %s AND step_id = %s
              AND coalesce(prev_id, 0) = 0 AND prev_table IS NULL
              AND coalesce(repeat_run, 1) = 1 AND kind = 'step'
            ORDER BY id DESC
            LIMIT 1
            """,
            (scan_id, workflow_id, step_id),
        ).fetchone()
        if existing:
            return _to_int(existing["id"])

        prompt = "Target-first web recon and campaign execution; model workflow steps are not run for live targets."
        return self.insert_metadata(
            conn,
            scan_id=scan_id,
            workflow_id=workflow_id,
            step_id=step_id,
            prev_id=0,
            prev_table=None,
            repeat_run=1,
            status="running",
            error=None,
            prompt_template=prompt,
            prompt_filled=prompt,
            checked_out_commit=None,
            run_started_at=datetime.now(timezone.utc),
            run_time_ms=0,
            raw_token_usage=None,
            model=model,
            harness=harness,
            thinking_effort=thinking_effort,
            model_provider=model_provider,
            phase="recon",
        )

    def upsert_web_surface(
        self,
        conn,
        *,
        scan_id: int,
        targets: list[dict[str, Any]],
        endpoints: list[dict[str, Any]],
    ) -> dict[str, int]:
        """Upsert recon results into scan_targets/http_endpoints.

        Discovery never widens the scope. A discovered name can be promoted to
        attackable only when the frozen operator policy (including an explicit
        wildcard) authorizes it.
        """

        target_ids: dict[str, int] = {}
        for target in targets:
            value = str(target.get("value") or "").strip().lower()
            if not value:
                continue
            row = conn.execute(
                """
                INSERT INTO public.scan_targets (scan_id, value, state, source, tech, observations)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (scan_id, value) DO UPDATE
                SET last_seen = now(),
                    state = CASE
                        WHEN public.scan_targets.state = 'attackable' THEN 'attackable'
                        ELSE EXCLUDED.state
                    END,
                    source = CASE
                        WHEN public.scan_targets.state = 'attackable' AND EXCLUDED.state <> 'attackable'
                            THEN public.scan_targets.source
                        ELSE EXCLUDED.source
                    END,
                    tech = COALESCE(EXCLUDED.tech, public.scan_targets.tech),
                    observations = (
                        SELECT COALESCE(jsonb_agg(observation), '[]'::jsonb)
                        FROM (
                            SELECT DISTINCT ON (
                                observation->>'source',
                                observation->>'scope_decision',
                                COALESCE(observation->>'response_status', ''),
                                COALESCE(observation->>'content_type', ''),
                                COALESCE(observation->>'confidence', '')
                            ) observation
                            FROM jsonb_array_elements(public.scan_targets.observations || EXCLUDED.observations) AS observation
                            ORDER BY
                                observation->>'source',
                                observation->>'scope_decision',
                                COALESCE(observation->>'response_status', ''),
                                COALESCE(observation->>'content_type', ''),
                                COALESCE(observation->>'confidence', ''),
                                observation->>'observed_at' DESC
                        ) AS latest_observations
                    )
                RETURNING id
                """,
                (
                    scan_id,
                    value,
                    str(target.get("state") or "candidate"),
                    str(target.get("source") or "discovered"),
                    _json(target.get("tech") or None),
                    _json(_surface_observations(target, scope_decision=str(target.get("state") or "candidate"))),
                ),
            ).fetchone()
            if row:
                target_ids[value] = _to_int(row["id"])

        inserted = 0
        for endpoint in endpoints:
            host = str(endpoint.get("host") or "").strip().lower()
            target_id = target_ids.get(host)
            if target_id is None:
                continue
            conn.execute(
                """
                INSERT INTO public.http_endpoints
                    (scan_id, target_id, method, url, path, params, body_params, content_type, source, auth_profiles,
                     response_status, observations)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (scan_id, target_id, method, url) DO UPDATE
                SET last_seen = now(),
                    params = (
                        SELECT COALESCE(jsonb_agg(DISTINCT value), '[]'::jsonb)
                        FROM jsonb_array_elements(public.http_endpoints.params || EXCLUDED.params) AS value
                    ),
                    body_params = (
                        SELECT COALESCE(jsonb_agg(DISTINCT value), '[]'::jsonb)
                        FROM jsonb_array_elements(public.http_endpoints.body_params || EXCLUDED.body_params) AS value
                    ),
                    auth_profiles = (
                        SELECT COALESCE(jsonb_agg(DISTINCT value), '[]'::jsonb)
                        FROM jsonb_array_elements(public.http_endpoints.auth_profiles || EXCLUDED.auth_profiles) AS value
                    ),
                    source = (
                        SELECT COALESCE(string_agg(DISTINCT btrim(source_name), ',' ORDER BY btrim(source_name)), 'recon')
                        FROM unnest(
                            string_to_array(COALESCE(public.http_endpoints.source, ''), ',')
                            || string_to_array(COALESCE(EXCLUDED.source, ''), ',')
                        ) AS sources(source_name)
                        WHERE btrim(source_name) <> ''
                    ),
                    content_type = COALESCE(EXCLUDED.content_type, public.http_endpoints.content_type),
                    response_status = COALESCE(EXCLUDED.response_status, public.http_endpoints.response_status),
                    observations = (
                        SELECT COALESCE(jsonb_agg(observation), '[]'::jsonb)
                        FROM (
                            SELECT DISTINCT ON (
                                observation->>'source',
                                observation->>'scope_decision',
                                COALESCE(observation->>'response_status', ''),
                                COALESCE(observation->>'content_type', ''),
                                COALESCE(observation->>'confidence', '')
                            ) observation
                            FROM jsonb_array_elements(public.http_endpoints.observations || EXCLUDED.observations) AS observation
                            ORDER BY
                                observation->>'source',
                                observation->>'scope_decision',
                                COALESCE(observation->>'response_status', ''),
                                COALESCE(observation->>'content_type', ''),
                                COALESCE(observation->>'confidence', ''),
                                observation->>'observed_at' DESC
                        ) AS latest_observations
                    )
                """,
                (
                    scan_id,
                    target_id,
                    str(endpoint.get("method") or "GET").upper(),
                    str(endpoint.get("url") or ""),
                    str(endpoint.get("path") or "/"),
                    _json(endpoint.get("params") or []),
                    _json(endpoint.get("body_params") or []),
                    endpoint.get("content_type"),
                    str(endpoint.get("source") or "recon"),
                    _json(
                        endpoint.get("auth_profiles")
                        or ([endpoint.get("auth_profile")] if endpoint.get("auth_profile") else [])
                    ),
                    _surface_http_status(endpoint.get("response_status", endpoint.get("status"))),
                    _json(_surface_observations(endpoint, scope_decision="attackable")),
                ),
            )
            inserted += 1
        return {"targets": len(target_ids), "endpoints": inserted}


def now_utc():
    return datetime.now(timezone.utc)


def _usage_part(raw_token_usage: dict[str, Any] | None, key: str):
    if not raw_token_usage:
        return None
    if key in raw_token_usage:
        return raw_token_usage[key]
    usage = raw_token_usage.get("usage") if isinstance(raw_token_usage.get("usage"), dict) else None
    if usage and key in usage:
        return usage[key]
    return None


def _usage_subagent_count(raw_token_usage: dict[str, Any] | None) -> int:
    if not raw_token_usage:
        return 0
    subagents = raw_token_usage.get("subagents")
    if not isinstance(subagents, dict):
        usage = raw_token_usage.get("usage") if isinstance(raw_token_usage.get("usage"), dict) else None
        subagents = (
            usage.get("subagents") if isinstance(usage, dict) and isinstance(usage.get("subagents"), dict) else None
        )
    if isinstance(subagents, dict):
        value = subagents.get("count")
        try:
            return max(0, int(value or 0))
        except (TypeError, ValueError):
            return 0
    return 0
