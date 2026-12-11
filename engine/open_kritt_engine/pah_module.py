"""
PAH Integration Module for open-kritt.

Implements the Perfect Audit Harness finding state machine, promotion validators,
chain composition detection, coverage backlog tracking, and target decomposition
as a first-class citizen within Kritt's engine.

PAH State Machine:
  candidate -> static_signal -> runtime_confirmed -> production_exploitable
  -> reportable -> payable -> submission_ready
  Terminal demotions: research_lead, rejected, by_design, parked_advisory

Every promotion requires an artifact. No prose promotions.
"""

import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .db import Database

LOGGER = logging.getLogger("open_kritt_engine.pah")

PAH_STATES = [
    "candidate",
    "static_signal",
    "runtime_confirmed",
    "production_exploitable",
    "reportable",
    "payable",
    "submission_ready",
]
PAH_TERMINAL_STATES = {"research_lead", "rejected", "by_design", "parked_advisory"}
PAH_VALID_TRANSITIONS = {
    None: {"candidate", "research_lead"},  # initial assignment
    "candidate": {"static_signal", "rejected", "research_lead"},
    "static_signal": {"runtime_confirmed", "rejected", "research_lead"},
    "runtime_confirmed": {"production_exploitable", "rejected", "research_lead"},
    "production_exploitable": {"reportable", "rejected", "research_lead"},
    "reportable": {"payable", "rejected", "research_lead"},
    "payable": {"submission_ready", "rejected", "research_lead"},
    "submission_ready": {"rejected"},  # can be retroactively rejected
}
# Forbidden static-to-production direct promotion
FORBIDDEN_SKIP_TRANSITIONS = {
    ("static_signal", "production_exploitable"),
    ("static_signal", "reportable"),
    ("static_signal", "payable"),
    ("static_signal", "submission_ready"),
    ("runtime_confirmed", "reportable"),
    ("runtime_confirmed", "payable"),
    ("runtime_confirmed", "submission_ready"),
    ("reportable", "submission_ready"),
}

# Impact levels matching PAH schema
IMPACT_LEVELS = {"critical", "high", "medium", "low", "informational"}

# Precondition classifications for Gate 2.5
PRECONDITION_CLASSES = [
    "REAL_CALL",
    "BALANCE_FORCED",
    "STORAGE_FORCED",
    "EXTERNAL_MOCKED",
    "PRIVILEGED_CALL",
    "TIME_FORCED",
]

# Forbidden cheatcodes that indicate artificial preconditions
FORBIDDEN_CHEATCODES = {"vm.store", "vm.mockCall", "deal", "hoax", "vm.prank(governance)", "vm.etch"}


@dataclass
class PahPromotionResult:
    success: bool
    new_state: str | None = None
    errors: list[str] | None = None
    warnings: list[str] | None = None
    artifact: dict[str, Any] | None = None


class PahStateMachine:
    """Validates and executes PAH finding state transitions."""

    @staticmethod
    def validate_transition(current_state: str | None, target_state: str) -> list[str]:
        """Check if a state transition is valid per PAH rules."""
        errors = []
        if target_state not in PAH_STATES and target_state not in PAH_TERMINAL_STATES:
            errors.append(f"Invalid target state: {target_state}")
            return errors

        allowed = PAH_VALID_TRANSITIONS.get(current_state, set())
        if target_state not in allowed:
            errors.append(f"Invalid transition: '{current_state}' -> '{target_state}'. Allowed: {sorted(allowed)}")
            return errors

        # Check forbidden skip transitions
        if current_state and (current_state, target_state) in FORBIDDEN_SKIP_TRANSITIONS:
            errors.append(
                f"Forbidden direct promotion: '{current_state}' -> '{target_state}'. "
                f"This transition skips required intermediate states."
            )
        return errors

    @staticmethod
    def validate_artifact(state: str, artifact: dict[str, Any] | None) -> list[str]:
        """Validate that an artifact meets PAH requirements for the target state."""
        errors = []
        if not artifact:
            errors.append(f"No artifact provided. State '{state}' requires an artifact.")
            return errors

        state_requirements = {
            "candidate": ["hypothesis"],
            "static_signal": ["static", "source"],
            "runtime_confirmed": ["runtime", "command", "exit_code"],
            "production_exploitable": ["preconditions", "verdict", "production_chain"],
            "reportable": ["program", "checklist", "reportability_verdict"],
            "payable": ["program", "severity_grid", "payout_verdict", "estimated_value_usd"],
            "submission_ready": ["validated", "all_prior_artifacts"],
        }

        required = state_requirements.get(state, [])
        for key in required:
            if key not in artifact and key not in artifact.get("_fields", {}):
                errors.append(f"Missing required artifact field for '{state}': {key}")

        # Gate 2.5 specific: check for forbidden cheatcodes
        if state == "production_exploitable":
            production_chain = artifact.get("production_chain", "")
            for cheatcode in FORBIDDEN_CHEATCODES:
                if cheatcode in str(production_chain):
                    errors.append(
                        f"Forbidden cheatcode '{cheatcode}' in production path. "
                        f"Must be replaced with a real call before Gate 2.5."
                    )
            # Check precondition classifications
            for pc in artifact.get("preconditions", []):
                if isinstance(pc, dict) and pc.get("class") not in PRECONDITION_CLASSES:
                    errors.append(
                        f"Unknown precondition class '{pc.get('class')}'. Must be one of: {PRECONDITION_CLASSES}"
                    )

        # Gate 3 specific: checklist completeness
        if state == "reportable":
            checklist = artifact.get("checklist", {})
            required_checks = [f"R-{i:03d}" for i in range(1, 10)]
            for check_id in required_checks:
                if check_id not in checklist:
                    errors.append(f"Missing Gate 3 checklist item: {check_id}")
                elif not isinstance(checklist[check_id], dict):
                    errors.append(f"Gate 3 checklist item '{check_id}' must be an object")
                else:
                    for field in ["status", "reasoning", "citation"]:
                        if field not in checklist[check_id]:
                            errors.append(f"Gate 3 checklist '{check_id}' missing field: {field}")

        # Gate 4 specific: payout validation
        if state == "payable":
            verdict = artifact.get("payout_verdict", "")
            if verdict in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                if "estimated_value_usd" not in artifact:
                    errors.append("Gate 4 requires estimated_value_usd for paid severities")
                if verdict in {"CRITICAL", "HIGH"}:
                    if not artifact.get("attacker_net_profit_possible"):
                        errors.append("Critical/High findings require attacker_net_profit_possible to be true")

        return errors

    @staticmethod
    def promote(
        vulnerability_id: int,
        current_state: str | None,
        target_state: str,
        artifact: dict[str, Any] | None,
        db: Database,
    ) -> PahPromotionResult:
        """Attempt to promote a finding to a new state."""
        errors = PahStateMachine.validate_transition(current_state, target_state)
        if errors:
            return PahPromotionResult(success=False, errors=errors)

        artifact_errors = PahStateMachine.validate_artifact(target_state, artifact)
        if artifact_errors:
            return PahPromotionResult(success=False, errors=artifact_errors)

        # Build the state transition record
        transition_record = {
            "from": current_state,
            "to": target_state,
            "promoted_at": datetime.now(timezone.utc).isoformat(),
            "artifact": artifact,
        }

        # Build the state artifact record
        state_artifact = {
            "state": target_state,
            "artifact_type": artifact.get("_type", "manual") if artifact else "manual",
            "promoted_at": datetime.now(timezone.utc).isoformat(),
        }

        return PahPromotionResult(
            success=True,
            new_state=target_state,
            warnings=[],
            artifact={
                "state_artifact": state_artifact,
                "transition_record": transition_record,
            },
        )


class PahChainComposer:
    """Detects composable vulnerabilities and builds exploit chains."""

    @staticmethod
    def find_composable_pairs(
        vulnerabilities: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Analyze vulnerabilities for composable attack chains."""
        chains = []
        if len(vulnerabilities) < 2:
            return chains

        # Group by file to find nearby issues
        by_file: dict[str, list[dict[str, Any]]] = {}
        for v in vulnerabilities:
            json_answer = v.get("json_answer") or {}
            file_path = json_answer.get("file_path", "")
            if file_path not in by_file:
                by_file[file_path] = []
            by_file[file_path].append(v)

        # Check for sequential precondition chains
        for i, v1 in enumerate(vulnerabilities):
            j1 = v1.get("json_answer") or {}
            for v2 in vulnerabilities[i + 1 :]:
                j2 = v2.get("json_answer") or {}

                # Heuristic: check if v2's trigger flow references v1's vulnerability type
                trigger_flow = (j2.get("trigger_flow") or "").lower()
                vuln_type = (j1.get("vulnerability_type") or "").lower()
                summary = (j1.get("summary") or "").lower()

                composable_keywords = [
                    "approval",
                    "allowance",
                    "permit",
                    "delegate",
                    "access control",
                    "authorization",
                    "role",
                    "price",
                    "oracle",
                    "exchange rate",
                    "withdraw",
                    "transfer",
                    "claim",
                    "deposit",
                    "stake",
                    "lend",
                    "borrow",
                ]

                score = 0
                for kw in composable_keywords:
                    if kw in trigger_flow and (kw in vuln_type or kw in summary):
                        score += 1

                if score >= 1:
                    chains.append(
                        {
                            "vulnerability_ids": [v1["id"], v2["id"]],
                            "composition_score": score,
                            "description": (
                                f"Potential chain: {j1.get('vulnerability_type', '?')} "
                                f"+ {j2.get('vulnerability_type', '?')}"
                            ),
                            "rationale": (
                                f"vulnerability {v2['id']}'s trigger flow references "
                                f"themes overlapping with vulnerability {v1['id']}"
                            ),
                        }
                    )

        return chains

    @staticmethod
    def build_chain_artifact(
        chain_data: dict[str, Any],
        vulnerabilities: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Build a PAH chain composition artifact."""
        return {
            "_type": "pah_chain",
            "name": chain_data.get("name", "Composed Exploit Chain"),
            "description": chain_data.get("description", ""),
            "vulnerability_ids": chain_data.get("vulnerability_ids", []),
            "composition_score": chain_data.get("composition_score", 0),
            "severity": chain_data.get("severity", "medium"),
            "preconditions": chain_data.get("preconditions", []),
            "exploit_flow": chain_data.get("exploit_flow", ""),
            "chain_type": chain_data.get("chain_type", "sequential"),
            "state": "candidate",
        }


class PahCoverageTracker:
    """Tracks and validates human-edge coverage decomposition."""

    @staticmethod
    def validate_decomposition(targets: list[dict[str, Any]]) -> list[str]:
        """Validate target decomposition for honesty and completeness."""
        errors = []
        for target in targets:
            depth = target.get("depth", "").lower()
            if depth not in {"untouched", "shallow", "medium", "deep", "skipped"}:
                errors.append(
                    f"Component '{target.get('component', '?')}' has invalid depth '{depth}'. "
                    f"Must be: untouched, shallow, medium, deep, skipped"
                )

            if depth == "deep":
                invariants = target.get("invariants", "").strip()
                if not invariants:
                    errors.append(
                        f"Component '{target.get('component', '?')}' marked 'deep' but has no invariants stated"
                    )

            if target.get("deep_pct") is not None:
                try:
                    pct = float(target["deep_pct"])
                    if pct > 100 or pct < 0:
                        errors.append(f"Component '{target.get('component', '?')}' has invalid deep_pct: {pct}")
                except (ValueError, TypeError):
                    errors.append(f"Component '{target.get('component', '?')}' has non-numeric deep_pct")

        return errors

    @staticmethod
    def compute_coverage_summary(targets: list[dict[str, Any]]) -> dict[str, Any]:
        """Compute coverage summary statistics."""
        total = len(targets)
        if total == 0:
            return {
                "total_components": 0,
                "deep": 0,
                "medium": 0,
                "shallow": 0,
                "untouched": 0,
                "skipped": 0,
                "deep_pct": 0.0,
                "honest_coverage_pct": 0.0,
            }

        counts = {"deep": 0, "medium": 0, "shallow": 0, "untouched": 0, "skipped": 0}
        for t in targets:
            d = t.get("depth", "untouched").lower()
            if d in counts:
                counts[d] += 1

        deep_pct = (counts["deep"] / total) * 100 if total > 0 else 0
        # Honest coverage: only count deep as truly covered
        honest = deep_pct

        return {
            "total_components": total,
            **counts,
            "deep_pct": round(deep_pct, 1),
            "honest_coverage_pct": round(honest, 1),
        }


class PahGateValidator:
    """Validates PAH Gate 2.5 (production exploitability), Gate 3 (reportability), Gate 4 (payability)."""

    @staticmethod
    def validate_gate25(artifact: dict[str, Any]) -> list[str]:
        """Validate Gate 2.5 production exploitability artifact."""
        errors = []
        if artifact.get("runtime_state") != "runtime_confirmed":
            errors.append("Gate 2.5 requires runtime_state = 'runtime_confirmed'")

        verdict = artifact.get("verdict", "")
        promotable_verdicts = {
            "PRODUCTION_EXPLOITABLE",
            "CONDITIONALLY_EXPLOITABLE",
        }
        if verdict not in promotable_verdicts:
            errors.append(
                f"Gate 2.5 verdict must be PRODUCTION_EXPLOITABLE or CONDITIONALLY_EXPLOITABLE, got '{verdict}'"
            )

        if not artifact.get("fork_context"):
            errors.append("Gate 2.5 requires fork_context with chain/block/RPC details")

        preconditions = artifact.get("preconditions", [])
        if not preconditions:
            errors.append("Gate 2.5 requires at least one precondition entry")

        for i, pc in enumerate(preconditions):
            if isinstance(pc, dict):
                if pc.get("class") not in PRECONDITION_CLASSES:
                    errors.append(f"Precondition {i}: invalid class '{pc.get('class')}'")
                if not pc.get("description"):
                    errors.append(f"Precondition {i}: missing description")
                if not pc.get("is_reachable") and pc.get("is_reachable") is not None:
                    errors.append(f"Precondition {i}: is_reachable not determined")

        production_chain = artifact.get("production_chain", "")
        if production_chain:
            for cheatcode in FORBIDDEN_CHEATCODES:
                pattern = cheatcode.replace("(", r"\(").replace(")", r"\)")
                if re.search(pattern, production_chain, re.IGNORECASE):
                    errors.append(
                        f"Forbidden cheatcode '{cheatcode}' found in production_chain. "
                        f"Must be replaced with real calls."
                    )

        return errors

    @staticmethod
    def validate_gate3(artifact: dict[str, Any]) -> list[str]:
        """Validate Gate 3 reportability artifact."""
        errors = []
        if artifact.get("gate25_state") != "production_exploitable":
            errors.append("Gate 3 requires prior gate25_state = 'production_exploitable'")
            return errors  # early exit, can't proceed

        if not artifact.get("program"):
            errors.append("Gate 3 requires program (target program name)")
        if not artifact.get("program_source"):
            errors.append("Gate 3 requires program_source (URL or file path)")

        reportability_verdict = artifact.get("reportability_verdict", "")
        reportable_verdicts = {
            "IN_SCOPE_REPORTABLE",
            "OUT_OF_SCOPE",
            "EXPLICITLY_EXCLUDED",
            "DUPLICATE",
            "INVALID",
        }
        if reportability_verdict not in reportable_verdicts:
            errors.append(f"Invalid reportability_verdict: '{reportability_verdict}'")

        checklist = artifact.get("checklist", {})
        required_checks = [f"R-{i:03d}" for i in range(1, 10)]
        for check_id in required_checks:
            if check_id not in checklist:
                errors.append(f"Missing checklist item: {check_id}")
                continue
            item = checklist[check_id]
            if not isinstance(item, dict):
                errors.append(f"Checklist item {check_id} must be an object")
                continue
            for field in ["status", "reasoning", "citation"]:
                if field not in item:
                    errors.append(f"Checklist {check_id} missing field: {field}")

        # Adversarial review required
        adv = artifact.get("adversarial_review", {})
        if not adv:
            errors.append("Gate 3 requires adversarial_review section")
        else:
            for attack in [
                "exploitability_attack",
                "scope_attack",
                "impact_attack",
                "design_attack",
                "duplication_attack",
            ]:
                if attack not in adv:
                    errors.append(f"Gate 3 adversarial_review missing: {attack}")

        # Conflict detection: if checklist failures but verdict is IN_SCOPE_REPORTABLE
        if reportability_verdict == "IN_SCOPE_REPORTABLE":
            for check_id in required_checks:
                item = checklist.get(check_id, {})
                if isinstance(item, dict) and item.get("status") == "FAIL":
                    errors.append(
                        f"Conflict: reportability_verdict=IN_SCOPE_REPORTABLE but checklist {check_id} status=FAIL"
                    )

        return errors

    @staticmethod
    def validate_gate4(artifact: dict[str, Any]) -> list[str]:
        """Validate Gate 4 payability artifact."""
        errors = []
        if artifact.get("gate3_verdict") != "IN_SCOPE_REPORTABLE":
            errors.append("Gate 4 requires gate3_verdict = 'IN_SCOPE_REPORTABLE'")

        verdict = artifact.get("payout_verdict", "")
        payout_verdicts = {
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "INFORMATIONAL",
            "NOT_PAYABLE",
            "ALREADY_PAID",
        }
        if verdict not in payout_verdicts:
            errors.append(f"Invalid payout_verdict: '{verdict}'")
            return errors

        if not artifact.get("program"):
            errors.append("Gate 4 requires program name")
        if not artifact.get("severity_grid_source"):
            errors.append("Gate 4 requires severity_grid_source")

        actual_impact = artifact.get("actual_impact", "")
        if not actual_impact:
            errors.append("Gate 4 requires actual_impact description")

        if verdict in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            estimated = artifact.get("estimated_value_usd")
            if estimated is None:
                errors.append(f"Gate 4 requires estimated_value_usd for verdict '{verdict}'")
            if verdict in {"CRITICAL", "HIGH"}:
                if not artifact.get("attacker_net_profit_possible"):
                    errors.append("Critical/High findings must have attacker_net_profit_possible = true")

        return errors


class PahOrchestrator:
    """Orchestrates PAH campaign lifecycle within Kritt's engine."""

    def __init__(self, db: Database, config: dict[str, Any] | None = None):
        self.db = db
        self.config = config or {}
        self.state_machine = PahStateMachine()
        self.chain_composer = PahChainComposer()
        self.coverage_tracker = PahCoverageTracker()
        self.gate_validator = PahGateValidator()

    def create_campaign(self, scan_id: int, mode: str = "discovery") -> dict[str, Any]:
        """Create a new PAH campaign for a scan."""
        mode = mode if mode in ("discovery", "submission") else "discovery"
        config = self.config.get("pah", {})
        if mode == "discovery":
            campaign_config = {
                "mode": "discovery",
                "hypothesis_limit": config.get("hypothesis_limit", 30),
                "exploit_agent_limit": config.get("exploit_agent_limit", 12),
                "max_runtime_minutes": config.get("max_runtime_minutes", 180),
                "slither_full": config.get("slither_full", True),
                "certora": config.get("certora", True),
                "medusa_echidna": config.get("medusa_echidna", True),
                "hunt_mode": config.get("hunt_mode", True),
                "max_hunt_cycles": config.get("max_hunt_cycles", 5),
                "plateau_threshold": config.get("plateau_threshold", 2),
            }
        else:
            campaign_config = {
                "mode": "submission",
                "hypothesis_limit": config.get("submission_hypothesis_limit", 10),
                "exploit_agent_limit": config.get("submission_exploit_agent_limit", 4),
                "require_program_for_reportable": True,
                "require_program_for_payable": True,
                "hunt_mode": False,
            }

        # Insert campaign into DB via raw SQL (no Prisma dependency in engine)
        with self.db.connect() as conn:
            cursor = conn.execute(
                """INSERT INTO public.pah_campaigns (scan_id, mode, status, config)
                   VALUES (%s, %s, 'active', %s)
                   RETURNING id""",
                (scan_id, mode, json.dumps(campaign_config)),
            )
            campaign_id = cursor.fetchone()[0]
            conn.commit()

        return {"id": campaign_id, "scan_id": scan_id, "mode": mode, "config": campaign_config}

    def promote_finding(
        self, vulnerability_id: int, target_state: str, artifact: dict[str, Any] | None
    ) -> PahPromotionResult:
        """Promote a vulnerability through the PAH state machine."""
        with self.db.connect() as conn:
            cursor = conn.execute(
                "SELECT pah_state FROM workflows.vulnerabilities WHERE id = %s",
                (vulnerability_id,),
            )
            row = cursor.fetchone()
            if not row:
                return PahPromotionResult(success=False, errors=["Vulnerability not found"])

            current_state = row[0]

        result = self.state_machine.promote(vulnerability_id, current_state, target_state, artifact, self.db)
        if result.success:
            transition_record = result.artifact["transition_record"]
            state_artifact = result.artifact["state_artifact"]

            with self.db.connect() as conn:
                # Append to state history
                conn.execute(
                    """UPDATE workflows.vulnerabilities
                       SET pah_state = %s,
                           pah_state_artifact = %s,
                           pah_state_history = COALESCE(pah_state_history, '[]'::jsonb) || %s::jsonb
                       WHERE id = %s""",
                    (target_state, json.dumps(state_artifact), json.dumps([transition_record]), vulnerability_id),
                )
                conn.commit()

        return result

    def run_chain_analysis(self, campaign_id: int) -> list[dict[str, Any]]:
        """Run chain composition analysis on all runtime_confirmed findings in a campaign."""
        with self.db.connect() as conn:
            cursor = conn.execute(
                """SELECT v.id, v.json_answer, v.pah_state
                   FROM workflows.vulnerabilities v
                   JOIN public.pah_campaigns c ON c.scan_id = v.scan_id
                   WHERE c.id = %s AND v.pah_state IN ('runtime_confirmed', 'production_exploitable')
                   ORDER BY v.id""",
                (campaign_id,),
            )
            rows = cursor.fetchall()

        vulnerabilities = []
        for row in rows:
            vulnerabilities.append(
                {
                    "id": row[0],
                    "json_answer": row[1],
                    "pah_state": row[2],
                }
            )

        composable_pairs = self.chain_composer.find_composable_pairs(vulnerabilities)

        created_chains = []
        for pair in composable_pairs:
            with self.db.connect() as conn:
                cursor = conn.execute(
                    """INSERT INTO public.pah_chains (campaign_id, name, description, severity, preconditions, state)
                       VALUES (%s, %s, %s, 'high', %s, 'candidate')
                       RETURNING id""",
                    (
                        campaign_id,
                        f"Chain: {pair.get('description', 'Exploit Chain')}",
                        pair.get("rationale", ""),
                        json.dumps(
                            [
                                {
                                    "step": 1,
                                    "vulnerability_id": pair["vulnerability_ids"][0],
                                    "action": "trigger first vulnerability",
                                },
                                {
                                    "step": 2,
                                    "vulnerability_id": pair["vulnerability_ids"][1],
                                    "action": "leverage first to amplify second",
                                },
                            ]
                        ),
                    ),
                )
                chain_id = cursor.fetchone()[0]

                # Link vulnerabilities to chain
                for vid in pair["vulnerability_ids"]:
                    conn.execute(
                        "UPDATE workflows.vulnerabilities SET pah_chain_id = %s WHERE id = %s",
                        (chain_id, vid),
                    )
                conn.commit()

                created_chains.append(
                    {
                        "id": chain_id,
                        "name": pair.get("description", ""),
                        "composition_score": pair.get("composition_score", 0),
                        "vulnerability_ids": pair.get("vulnerability_ids", []),
                    }
                )

        return created_chains

    def validate_gate(self, gate: str, vulnerability_id: int, artifact: dict[str, Any]) -> list[str]:
        """Validate a PAH gate artifact for a specific vulnerability."""
        if gate == "gate25":
            return self.gate_validator.validate_gate25(artifact)
        elif gate == "gate3":
            return self.gate_validator.validate_gate3(artifact)
        elif gate == "gate4":
            return self.gate_validator.validate_gate4(artifact)
        return [f"Unknown gate: {gate}"]

    def update_coverage(self, campaign_id: int, targets: list[dict[str, Any]]) -> dict[str, Any]:
        """Update target decomposition coverage for a campaign."""
        errors = self.coverage_tracker.validate_decomposition(targets)
        if errors:
            return {"success": False, "errors": errors}

        summary = self.coverage_tracker.compute_coverage_summary(targets)

        with self.db.connect() as conn:
            # Clear existing and re-insert
            conn.execute("DELETE FROM public.pah_targets WHERE campaign_id = %s", (campaign_id,))
            for target in targets:
                conn.execute(
                    """INSERT INTO public.pah_targets
                       (campaign_id, component, files_observations, est_loc, depth, deep_pct, invariants, findings, notes)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (
                        campaign_id,
                        target.get("component", ""),
                        target.get("files_observations", ""),
                        target.get("est_loc"),
                        target.get("depth", "untouched"),
                        target.get("deep_pct", 0),
                        target.get("invariants", ""),
                        target.get("findings", ""),
                        target.get("notes", ""),
                    ),
                )
            conn.commit()

        return {"success": True, "summary": summary}
