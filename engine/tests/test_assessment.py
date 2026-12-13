import pytest

from open_kritt_engine.assessment import snapshot_workflow, validate_assessment_result


def test_snapshot_preserves_step_order_and_batch_contract():
    snapshot = {
        "workflow": {"id": "1", "name": "evaluation", "stepIds": ["8", "7"]},
        "steps": [
            {
                "id": str(i),
                "content": str(i),
                "outputFormat": "{}",
                "depth": i,
                "multiOutput": True,
                "isLastStep": False,
                "outputTable": "workflows.step_results",
                "consumesAll": True,
            }
            for i in (7, 8)
        ],
    }
    workflow = snapshot_workflow(snapshot)
    assert [step.id for step in workflow.steps] == [8, 7]
    assert all(step.consumes_all for step in workflow.steps)


def test_invalid_outcome_is_rejected_and_legacy_payload_is_accepted():
    validate_assessment_result({"summary": "legacy"})
    with pytest.raises(ValueError, match="verification_outcome"):
        validate_assessment_result({"assessment_version": 2, "verification_outcome": "probably"})


def test_incomplete_gate_map_is_rejected():
    with pytest.raises(ValueError, match="production_path"):
        validate_assessment_result({"assessment_version": 2, "gate_evaluations": {}})


def test_stage_skill_routing_matches_language_and_task():
    from types import SimpleNamespace

    from open_kritt_engine.assessment import stage_skills

    skills = [
        {"slug": name + "-v2-evaluation"}
        for name in ("pah-exploit-foundry", "pah-exploit-quality", "pah-context-engine")
    ]
    selected = stage_skills(skills, SimpleNamespace(depth=3, name="Verify"), {"language": "Rust"})
    assert [item["slug"] for item in selected] == ["pah-exploit-quality-v2-evaluation"]


def test_all_seeded_pah_skills_have_stage_mapping():
    import re
    from pathlib import Path

    from open_kritt_engine.assessment import SKILL_DEPTHS

    seed = Path(__file__).resolve().parents[2] / "database/init/026_seed_pah_agent_skills.sql"
    slugs = set(re.findall(r"^        '(pah-[^']+)'", seed.read_text(), re.MULTILINE))
    assert slugs == set(SKILL_DEPTHS)


def test_snapshot_rejects_modified_contents():
    import hashlib
    import json

    from open_kritt_engine.assessment import resource_snapshot

    resources = {"version": 2, "workflow": {"name": "first"}}
    canonical = json.dumps(resources)
    snapshot = {**resources, "canonicalJson": canonical, "sha256": hashlib.sha256(canonical.encode()).hexdigest()}
    assert resource_snapshot({"configuration": {"assessment_snapshot": snapshot}}) == resources
    snapshot["workflow"] = {"name": "modified"}
    with pytest.raises(ValueError, match="differs"):
        resource_snapshot({"configuration": {"assessment_snapshot": snapshot}})


def test_selected_skill_bundle_is_installed_for_both_harness_homes(tmp_path):
    from open_kritt_engine.workspace import _install_agent_skills

    skill = {"slug": "pah-context-engine-v2-evaluation", "name": "Context", "content": "Return JSON evidence."}
    for harness_home in (tmp_path / "codex", tmp_path / "claude"):
        _install_agent_skills(harness_home, [skill])
        assert (harness_home / "skills" / skill["slug"] / "SKILL.md").is_file()
        bundle = harness_home / "skills/open-kritt-selected-skills/SKILL.md"
        assert skill["slug"] in bundle.read_text()
