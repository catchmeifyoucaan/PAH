"""Run with OPEN_KRITT_TEST_DATABASE_URL against a disposable migrated PostgreSQL."""

import json
import os
import subprocess
from pathlib import Path

import pytest
from psycopg.types.json import Jsonb

from open_kritt_engine.assessment import resource_snapshot, snapshot_workflow
from open_kritt_engine.assessment_execution import attach_verification, carry_verification, record_gate_evaluation
from open_kritt_engine.db import Database

DATABASE_URL = os.getenv("OPEN_KRITT_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="Disposable PostgreSQL URL is required")


def test_snapshot_to_verified_finding_and_gate_persistence():
    db = Database(DATABASE_URL)
    root = Path(__file__).resolve().parents[2]
    # Exercise the real JavaScript producer and Python consumer contract.
    script = """
    import { snapshotAssessmentResources } from './backend/src/lib/pahAssessment.js';
    const workflow = { id: 1n, name: 'evaluation', stepIds: [2n] };
    const steps = [{ id: 2n, name: 'Verify', depth: 3, content: 'fixture', outputFormat: '{}',
      multiOutput: true, isLastStep: false, outputTable: 'workflows.step_results' }];
    console.log(JSON.stringify(snapshotAssessmentResources({
      workflow, steps, skills: [], postScripts: [], rankers: [], settings: {}
    })));
    """
    snapshot = json.loads(subprocess.check_output(["node", "--input-type=module", "-e", script], cwd=root))
    with db.connect() as conn:
        scan = conn.execute(
            """
            INSERT INTO public.scans
                (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies,
                 configuration, model, harness, config, scopes, status)
            VALUES (0, 0, 'fixture/repository', %s, 'fixture', '{}', %s, 'fixture', 'codex', '{}', '{}', 'running')
            RETURNING *
            """,
            ("a" * 40, Jsonb({"assessment_snapshot": snapshot})),
        ).fetchone()
        resources = resource_snapshot(scan)
        workflow = snapshot_workflow(resources)
        assert workflow.steps[0].id == 2
        artifact_id = db.insert_pah_artifact(
            conn,
            scan_id=scan["id"],
            metadata_id=2,
            kind="runtime_execution",
            producer="independent_verifier",
            status="verified",
            repo_commit="a" * 40,
            payload={"hypothesisId": "h1", "assertion": {"decisive": True}},
        )
        prior = {
            "trusted_runtime_artifact_id": str(artifact_id),
            "verification_outcome": "supported",
            "verification_reason": "Fixture replay",
            "poc_command": "forge test",
        }
        row = {"assessment_version": 2, "hypothesis_id": "h1", "gate_evaluations": {}}
        carry_verification(row, prior)
        finding = conn.execute(
            """
            INSERT INTO workflows.vulnerabilities
                (scan_id, workflow_id, scan_metadata_id, prev_id, json_answer)
            VALUES (%s, 0, 2, 0, %s) RETURNING id
            """,
            (scan["id"], Jsonb(row)),
        ).fetchone()
        attach_verification(conn, scan_id=scan["id"], vulnerability_id=finding["id"], row=row, revision="a" * 40)
        record_gate_evaluation(
            conn,
            scan_id=scan["id"],
            vulnerability_id=finding["id"],
            script_name="pah-gate25-production-exploitability v2 evaluation",
            result={
                "evaluation_status": "inconclusive",
                "evaluation_reason": "Deployment unknown",
                "evidence_refs": [],
            },
        )
        stored = conn.execute("SELECT * FROM workflows.vulnerabilities WHERE id = %s", (finding["id"],)).fetchone()
        assert stored["pah_state"] == "runtime_confirmed"
        assert stored["pah_state_artifact_id"] == artifact_id
        assert stored["json_answer"]["gate_evaluations"]["production_path"]["status"] == "inconclusive"
        # A second finding cannot reuse the first finding's artifact.
        with pytest.raises(ValueError, match="does not match"):
            attach_verification(conn, scan_id=scan["id"], vulnerability_id=finding["id"], row=row, revision="a" * 40)
        conn.rollback()
