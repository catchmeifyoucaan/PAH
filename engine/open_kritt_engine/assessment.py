"""Versioned assessment resources and semantic output validation."""

import hashlib
import json
import re

from .models import Step, Workflow

VERIFICATION_OUTCOMES = {"supported", "contradicted", "inconclusive", "execution_failed"}
GATE_STATUSES = {"passed", "failed", "inconclusive", "not_evaluated", "not_applicable"}


def resource_snapshot(scan):
    configuration = scan.get("configuration") or {}
    snapshot = configuration.get("assessment_snapshot")
    if not isinstance(snapshot, dict) or snapshot.get("version") != 2:
        return None
    canonical = snapshot.get("canonicalJson")
    if not isinstance(canonical, str) or hashlib.sha256(canonical.encode()).hexdigest() != snapshot.get("sha256"):
        raise ValueError("Assessment resource snapshot checksum is invalid")
    resources = json.loads(canonical)
    if resources != {key: value for key, value in snapshot.items() if key not in {"canonicalJson", "sha256"}}:
        raise ValueError("Assessment resource snapshot content differs from its checksum")
    return resources


def database_fields(row):
    return {re.sub(r"(?<!^)(?=[A-Z])", "_", key).lower(): value for key, value in row.items()}


def snapshot_workflow(snapshot):
    workflow = snapshot["workflow"]
    rows = {str(row["id"]): row for row in snapshot["steps"]}
    steps = []
    for order, step_id in enumerate(workflow["stepIds"]):
        row = rows[str(step_id)]
        steps.append(
            Step(
                id=int(step_id),
                name=row.get("name"),
                content=row["content"],
                output_format=row["outputFormat"],
                depth=row["depth"],
                multi_output=row["multiOutput"],
                is_last_step=row["isLastStep"],
                output_table=row["outputTable"],
                order=order,
                consumes_all=bool(row.get("consumesAll", False)),
            )
        )
    return Workflow(id=int(workflow["id"]), name=workflow["name"], steps=tuple(steps))


def validate_assessment_result(row):
    if "evaluation_status" in row:
        if row["evaluation_status"] not in GATE_STATUSES:
            raise ValueError("Invalid evaluation_status")
        for key in ("confidence", "pah_state_confidence"):
            if key in row and (
                isinstance(row[key], bool) or not isinstance(row[key], (int, float)) or not 0 <= row[key] <= 1
            ):
                raise ValueError("Model confidence must be between 0 and 1")
    if row.get("assessment_version") != 2:
        return
    if "verification_outcome" in row and row["verification_outcome"] not in VERIFICATION_OUTCOMES:
        raise ValueError("Invalid assessment verification_outcome")
    gates = row.get("gate_evaluations")
    if gates is not None:
        if not isinstance(gates, dict):
            raise ValueError("gate_evaluations must be an object")
        for name in ("production_path", "reportability", "payability", "submission_readiness"):
            gate = gates.get(name)
            if not isinstance(gate, dict) or gate.get("status") not in GATE_STATUSES:
                raise ValueError(f"Invalid assessment gate {name}")
            if not isinstance(gate.get("reason"), str) or not isinstance(gate.get("evidence_refs"), list):
                raise ValueError(f"Missing assessment gate evidence or reason for {name}")


SKILL_DEPTHS = {
    "pah-context-engine": {0},
    "pah-surface-mapper": {1},
    "pah-economics-governance": {0, 2},
    "pah-invariant-agent": {0, 2},
    "pah-domain-trust": {0, 1, 2},
    "pah-flow-numerics": {1, 2},
    "pah-numerical-seams": {2},
    "pah-exploit-agent": {3},
    "pah-exploit-foundry": {3},
    "pah-exploit-quality": {3},
    "pah-math-bug-engine": {2},
    "pah-math-formula": {2},
    "pah-mev-adversary": {2},
    "pah-chain-composer": {4},
    "pah-gate25-validator": {4},
    "pah-gate3-validator": {4},
    "pah-gate4-validator": {4},
    "pah-coverage-tracker": {0, 1, 4},
}

PASHOV_SKILL_DEPTHS = {
    "pashov-xray": {0},
    "pashov-solidity-auditor": {2},
    "pashov-fizz": {2, 3},
}


def _pashov_skill_family(slug):
    for family in PASHOV_SKILL_DEPTHS:
        if slug == family or slug.startswith(f"{family}-v") or slug.startswith(f"{family}-official-"):
            return family
    return None


def stage_skills(skills, step, context):
    selected = []
    language = str(context.get("language") or "").lower()
    economic = "math" in str(step.name or "").lower() or "economic" in str(step.name or "").lower()
    hypothesis_class = str(context.get("hypothesis_class") or "").lower()
    if any(term in hypothesis_class for term in ("math", "round", "precision", "oracle", "economic", "mev")):
        economic = True
    for skill in skills:
        slug = str(skill.get("slug") or "").removesuffix("-v2-evaluation")
        pashov_family = _pashov_skill_family(slug)
        if pashov_family and step.depth not in PASHOV_SKILL_DEPTHS[pashov_family]:
            continue
        if pashov_family:
            solidity_family = any(tag in language for tag in ("solidity", "evm", "vyper"))
            # X-Ray runs in intake to identify the repository language. Every
            # later Pashov pack requires that intake to have identified EVM code.
            if not solidity_family and (language or step.depth > 0):
                continue
        if slug in SKILL_DEPTHS and step.depth not in SKILL_DEPTHS[slug]:
            continue
        if slug == "pah-exploit-foundry" and not any(tag in language for tag in ("solidity", "evm", "vyper")):
            continue
        if slug in {"pah-math-bug-engine", "pah-math-formula", "pah-mev-adversary"} and not economic:
            continue
        if (
            slug == "pah-mev-adversary"
            and hypothesis_class
            and not any(term in hypothesis_class for term in ("mev", "ordering", "front-run", "sandwich"))
        ):
            continue
        selected.append(skill)
    return selected


def bind_assessment_identity(row, context, revision):
    if row.get("assessment_version") != 2:
        return row
    result = dict(row)
    result["source_revision"] = revision
    if isinstance(context.get("pah_loop_pass"), int):
        result["pah_discovery_pass"] = context["pah_loop_pass"]
    if (
        context.get("pah_loop_stop_reason") != "pending"
        and isinstance(context.get("pah_loop_passes_completed"), int)
    ):
        result["pah_loop_passes_completed"] = context["pah_loop_passes_completed"]
    if isinstance(context.get("pah_loop_stop_reason"), str) and context["pah_loop_stop_reason"] != "pending":
        result["pah_loop_stop_reason"] = context["pah_loop_stop_reason"]
    if "entrypoint_file" in row and "entrypoint_name" in row:
        material = [revision, row["entrypoint_file"], row["entrypoint_name"]]
        result["surface_id"] = hashlib.sha256(json.dumps(material).encode()).hexdigest()
    elif context.get("surface_id"):
        result["surface_id"] = context["surface_id"]
    if "hypothesis_summary" in row:
        material = [result.get("surface_id"), row.get("hypothesis_class"), row.get("violated_invariant")]
        result["hypothesis_id"] = hashlib.sha256(json.dumps(material).encode()).hexdigest()
    elif context.get("hypothesis_id"):
        result["hypothesis_id"] = context["hypothesis_id"]
    return result
