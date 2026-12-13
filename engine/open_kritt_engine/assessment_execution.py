"""Persist independent verification while its generated test workspace still exists."""

import json

from .pah_verifier import verify_runtime_claim


def verify_assessment_rows(db, rows, *, data_dir, scan_id, workflow_id, step_id, metadata_id, repo_dir, revision, env):
    for row in rows:
        diagnostics = {}
        capture = verify_runtime_claim(
            data_dir=data_dir,
            scan_id=scan_id,
            workflow_id=workflow_id,
            step_id=step_id,
            metadata_id=metadata_id,
            vulnerability_id=None,
            row=row,
            repo_dir=repo_dir,
            repo_commit=revision,
            env=env,
            diagnostics=diagnostics,
        )
        row["trusted_runtime_artifact_id"] = None
        row["verification_outcome"] = diagnostics.get("outcome", "inconclusive")
        row["verification_reason"] = diagnostics.get("reason", "Independent verification is incomplete.")
        if capture is None:
            row["pah_current_state"] = "static_signal"
            row["blockers"] = [*row.get("blockers", []), row["verification_reason"]]
            continue
        payload = {
            "replayCommand": capture["replayCommand"],
            "assertion": capture["assertion"],
            "hypothesisId": row["hypothesis_id"],
            "verificationOutcome": row["verification_outcome"],
        }
        with db.connect() as conn:
            artifact_id = db.insert_pah_artifact(
                conn,
                scan_id=scan_id,
                metadata_id=metadata_id,
                kind="counter_proof" if row["verification_outcome"] == "contradicted" else "runtime_execution",
                producer="independent_verifier",
                status="verified",
                repo_commit=revision,
                command=capture["command"],
                exit_code=capture["harness_returncode"],
                stdout_sha256=capture["stdout_sha256"],
                stderr_sha256=capture["stderr_sha256"],
                manifest_sha256=capture["manifest_sha256"],
                payload=payload,
                artifact_path=capture["path"],
            )
            conn.commit()
        row["trusted_runtime_artifact_id"] = str(artifact_id)


def carry_verification(row, context):
    """Only the preceding engine-written result supplies trusted handoff fields."""
    for key in (
        "trusted_runtime_artifact_id",
        "verification_outcome",
        "verification_reason",
        "poc_command",
        "poc_preconditions",
        "verification_assertion",
        "runtime_artifact",
    ):
        if key in context:
            row[key] = context[key]
    row["pah_final_state"] = (
        "runtime_confirmed"
        if context.get("verification_outcome") == "supported"
        else "rejected"
        if context.get("verification_outcome") == "contradicted"
        else "static_signal"
    )


def attach_verification(conn, *, scan_id, vulnerability_id, row, revision):
    artifact_id = row.get("trusted_runtime_artifact_id")
    if not artifact_id:
        return
    artifact = conn.execute(
        """
        UPDATE public.pah_artifacts
        SET vulnerability_id = %s
        WHERE id = %s AND scan_id = %s AND repo_commit = %s
          AND vulnerability_id IS NULL AND status = 'verified'
          AND producer = 'independent_verifier'
          AND kind IN ('runtime_execution', 'counter_proof')
          AND payload->>'hypothesisId' = %s
        RETURNING *
        """,
        (vulnerability_id, int(artifact_id), scan_id, revision, row["hypothesis_id"]),
    ).fetchone()
    if artifact is None:
        raise ValueError("Independent verification artifact does not match the finding.")
    state = "rejected" if artifact["kind"] == "counter_proof" else "runtime_confirmed"
    history = [
        {
            "from": "candidate",
            "to": state,
            "artifactId": str(artifact["id"]),
            "independentlyVerified": True,
            "producer": "independent_verifier",
        }
    ]
    conn.execute(
        """
        UPDATE workflows.vulnerabilities
        SET pah_state = %s, pah_state_artifact_id = %s,
            pah_runtime_result = %s::jsonb, pah_state_history = %s::jsonb,
            updated_at = now()
        WHERE id = %s AND scan_id = %s AND pah_state = 'candidate'
        """,
        (state, artifact["id"], json.dumps(artifact["payload"]), json.dumps(history), vulnerability_id, scan_id),
    )


EVALUATION_GATES = {
    "pah-gate25-production-exploitability v2 evaluation": "production_path",
    "pah-gate3-reportability v2 evaluation": "reportability",
    "pah-gate4-payability v2 evaluation": "payability",
}


def record_gate_evaluation(conn, *, scan_id, vulnerability_id, script_name, result):
    gate = EVALUATION_GATES.get(script_name)
    if gate is None:
        return
    evaluation = {
        "status": result.get("evaluation_status", "inconclusive"),
        "reason": result.get("evaluation_reason", "The evaluator returned no complete result."),
        "evidence_refs": result.get("evidence_refs", []),
        "source": "model_evaluation",
    }
    conn.execute(
        """
        UPDATE workflows.vulnerabilities
        SET json_answer = jsonb_set(
            json_answer, '{gate_evaluations}',
            coalesce(json_answer->'gate_evaluations', '{}'::jsonb) || jsonb_build_object(%s::text, %s::jsonb)
        ), updated_at = now()
        WHERE id = %s AND scan_id = %s AND json_answer->>'assessment_version' = '2'
        """,
        (gate, json.dumps(evaluation), vulnerability_id, scan_id),
    )


def record_blocked_gates(conn, *, scan_id, scripts, prerequisites):
    for script in scripts:
        gate = EVALUATION_GATES.get(script["name"])
        allowed = prerequisites.get(script["name"].removesuffix(" v2 evaluation"))
        if gate is None or allowed is None:
            continue
        result = {
            "status": "not_evaluated",
            "evidence_refs": [],
            "reason": "Awaiting verified prerequisite state: " + ", ".join(allowed),
            "source": "engine",
        }
        conn.execute(
            """
            UPDATE workflows.vulnerabilities v
            SET json_answer = jsonb_set(
                v.json_answer, '{gate_evaluations}',
                coalesce(v.json_answer->'gate_evaluations', '{}'::jsonb) || jsonb_build_object(%s::text, %s::jsonb)
            ), updated_at = now()
            WHERE v.scan_id = %s AND v.json_answer->>'assessment_version' = '2'
              AND v.dedupe_is_canonical = true
              AND NOT (coalesce(v.pah_state, 'candidate') = ANY(%s::text[]))
              AND NOT EXISTS (
                  SELECT 1 FROM workflows.vulnerability_enrichments e
                  WHERE e.vulnerability_id = v.id AND e.post_script_id = %s
              )
            """,
            (gate, json.dumps(result), scan_id, list(allowed), int(script["id"])),
        )
