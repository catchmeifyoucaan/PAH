import re
from typing import Any

from .models import Job, State, StepResultRow, Workflow
from .prompting import scan_context


def repeat_runs(scan: dict[str, Any]) -> int:
    configuration = scan.get("configuration") or {}
    raw = configuration.get("repeat_runs", 1) if isinstance(configuration, dict) else 1
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 1
    return max(1, value)


def metadata_key(step_id: int, state: State):
    return (step_id, state.prev_id, state.prev_table, state.repeat_run)


MULTI_OUTPUT_DEPTH_RE = re.compile(r"^multi_output_depth_\d+$")


def _depth_consumes_all(steps, depth: int) -> bool:
    """A valid workflow applies one consume-all setting to every depth sibling."""

    return depth > 0 and bool(steps) and all(step.consumes_all for step in steps)


def _output_payload(row: StepResultRow) -> dict[str, Any]:
    return row.json_answer if isinstance(row.json_answer, dict) else {}


def _next_states(step, state: State, step_results) -> list[State]:
    if step.is_last_step:
        return []
    next_states = []
    for row in step_results.get(metadata_key(step.id, state), []):
        output = _output_payload(row)
        next_states.append(
            State(
                prev_id=row.id,
                prev_table="workflows.step_results",
                repeat_run=1,
                context={**state.context, **output},
                output=output,
            )
        )
    return next_states


def _batch_state(scan: dict[str, Any], states: list[State], previous_depth: int) -> State:
    """Collapse one repeat run into the context documented as multi_output_depth_N."""

    context = scan_context(scan)
    # Preserve any older batch arrays. Individual output keys from the immediate
    # previous depth intentionally disappear when this depth consumes all.
    for key, value in states[0].context.items():
        if MULTI_OUTPUT_DEPTH_RE.fullmatch(key):
            context[key] = value
    context[f"multi_output_depth_{previous_depth}"] = [state.output or {} for state in states]
    return State(prev_id=0, prev_table=None, repeat_run=1, context=context)


def _state_for_repeat(state: State, repeat_run: int) -> State:
    return State(
        prev_id=state.prev_id,
        prev_table=state.prev_table,
        repeat_run=repeat_run,
        context=state.context,
        output=state.output,
    )


def _pah_loop_depth(workflow: Workflow) -> int | None:
    if workflow.name != "pah-full-audit":
        return None
    for depth in workflow.depths:
        if any("vulnerability hunting" in str(step.name or "").lower() for step in workflow.steps_at_depth(depth)):
            return depth
    return None


def _hypothesis_signature(row: dict[str, Any]) -> tuple[str, str, str, str] | None:
    summary = " ".join(str(row.get("hypothesis_summary") or "").lower().split())
    file_path = str(row.get("hypothesis_file_path") or "").strip().lower()
    vulnerability = " ".join(str(row.get("hypothesis_vulnerability_type") or "").lower().split())
    line = str(row.get("hypothesis_line") or "").strip()
    if not summary or not file_path:
        return None
    return file_path, line, vulnerability, summary


def _pah_loop_rows(steps, states, repeat_run, step_results):
    rows = []
    seen = set()
    for state in states:
        repeated_state = _state_for_repeat(state, repeat_run)
        for step in steps:
            for result in step_results.get(metadata_key(step.id, repeated_state), []):
                output = _output_payload(result)
                signature = _hypothesis_signature(output)
                if signature and signature not in seen:
                    seen.add(signature)
                    rows.append(output)
    return rows


def _compact_pah_hypotheses(rows, limit=100):
    compact = []
    for row in rows[:limit]:
        item = {
            key: row[key]
            for key in (
                "hypothesis_id",
                "surface_id",
                "hypothesis_summary",
                "hypothesis_vulnerability_type",
                "hypothesis_class",
                "violated_invariant",
                "hypothesis_file_path",
                "hypothesis_line",
            )
            if row.get(key) is not None
        }
        if isinstance(item.get("hypothesis_summary"), str):
            item["hypothesis_summary"] = item["hypothesis_summary"][:500]
        compact.append(item)
    return compact, len(rows) > limit


def _dedupe_pah_states(states: list[State]) -> list[State]:
    """Keep the newest discovery-pass version of each hypothesis downstream."""

    by_signature = {}
    unkeyed = []
    for state in states:
        signature = _hypothesis_signature(state.output or {})
        if signature is None:
            unkeyed.append(state)
        else:
            # Later passes may add evidence to a prior claim. Keep that latest
            # record so verification sees one candidate per root cause.
            by_signature[signature] = state
    return [*unkeyed, *by_signature.values()]


def build_pending_jobs(
    *,
    scan: dict[str, Any],
    workflow: Workflow,
    completed: set[tuple[int, int, str | None, int]],
    step_results: dict[tuple[int, int, str | None, int], list[StepResultRow]],
    claimed: set[tuple[int, int, str | None, int]] | None = None,
) -> list[Job]:
    pending: list[Job] = []
    if claimed is None:
        claimed = completed
    runs = repeat_runs(scan)
    pah_loop_depth = _pah_loop_depth(workflow)
    configuration = scan.get("configuration") or {}
    raw_loop_passes = configuration.get("pah_loop_passes", 1) if isinstance(configuration, dict) else 1
    try:
        pah_loop_passes = max(1, min(3, int(raw_loop_passes)))
    except (TypeError, ValueError):
        pah_loop_passes = 1
    if pah_loop_depth is None:
        pah_loop_passes = 1
    if pah_loop_passes > 1:
        # PAH repeats discovery as a whole. Generic per-task repeats would
        # multiply every branch and defeat the pass budget.
        runs = 1
    root_context = scan_context(scan)
    if pah_loop_depth is not None:
        root_context.setdefault("pah_prior_pass_hypotheses", [])
        root_context.setdefault("pah_prior_pass_hypotheses_truncated", False)
        root_context.setdefault("pah_loop_pass", 1)
        root_context.setdefault("pah_loop_passes_completed", pah_loop_passes)
        root_context.setdefault("pah_loop_stop_reason", "single_pass" if pah_loop_passes == 1 else "pending")
    states = [State(prev_id=0, prev_table=None, repeat_run=1, context=root_context)]
    previous_depth_complete = True

    for depth in workflow.depths:
        steps = workflow.steps_at_depth(depth)
        next_states: list[State] = []
        depth_complete = previous_depth_complete

        if _depth_consumes_all(steps, depth):
            # Do not start a batch until every branch in the previous depth has
            # completed. Otherwise a concurrent worker could run it over a
            # partial result set.
            input_states = [_batch_state(scan, states, depth - 1)] if previous_depth_complete and states else []
        else:
            input_states = states

        if depth == pah_loop_depth and pah_loop_passes > 1 and input_states:
            next_states = []
            previous_hypotheses = []
            prior_hypotheses_truncated = False
            previous_signatures = set()
            loop_complete = True
            stopped_early = False
            for pass_number in range(1, pah_loop_passes + 1):
                pass_complete = True
                pass_next_states = []
                pass_pending = []
                for state in input_states:
                    context = dict(state.context)
                    context["pah_prior_pass_hypotheses"] = previous_hypotheses
                    context["pah_prior_pass_hypotheses_truncated"] = prior_hypotheses_truncated
                    context["pah_loop_pass"] = pass_number
                    repeated_state = State(
                        prev_id=state.prev_id,
                        prev_table=state.prev_table,
                        repeat_run=pass_number,
                        context=context,
                        output=state.output,
                    )
                    for step in steps:
                        key = metadata_key(step.id, repeated_state)
                        if key not in completed:
                            pass_complete = False
                            if key not in claimed:
                                pass_pending.append(Job(step=step, state=repeated_state))
                        else:
                            pass_next_states.extend(_next_states(step, repeated_state, step_results))
                if not pass_complete:
                    pending.extend(pass_pending)
                    loop_complete = False
                    break

                current_hypotheses = _pah_loop_rows(steps, input_states, pass_number, step_results)
                current_signatures = {
                    signature
                    for row in current_hypotheses
                    if (signature := _hypothesis_signature(row)) is not None
                }
                next_states.extend(pass_next_states)
                compact, truncated = _compact_pah_hypotheses(
                    current_hypotheses, limit=max(0, 100 - len(previous_hypotheses))
                )
                previous_hypotheses.extend(compact)
                prior_hypotheses_truncated = prior_hypotheses_truncated or truncated
                if pass_number >= 2 and not (current_signatures - previous_signatures):
                    stopped_early = True
                    break
                previous_signatures.update(current_signatures)
            if loop_complete:
                stop_reason = "no_new_hypotheses" if stopped_early else "max_passes_reached"
                next_states = _dedupe_pah_states(next_states)
                next_states = [
                    State(
                        prev_id=state.prev_id,
                        prev_table=state.prev_table,
                        repeat_run=state.repeat_run,
                        context={
                            **state.context,
                            "pah_loop_passes_completed": pass_number,
                            "pah_loop_stop_reason": stop_reason,
                        },
                        output=state.output,
                    )
                    for state in next_states
                ]
            states = next_states
            previous_depth_complete = loop_complete
            continue

        for state in input_states:
            for step in steps:
                task_complete = True
                task_next_states: list[State] = []
                for repeat_run in range(1, runs + 1):
                    repeated_state = _state_for_repeat(state, repeat_run)
                    key = metadata_key(step.id, repeated_state)
                    if key not in completed:
                        task_complete = False
                        depth_complete = False
                        if key not in claimed:
                            pending.append(Job(step=step, state=repeated_state))
                        # The next repeat needs the output from this one, and the
                        # next depth needs the complete accumulated task output.
                        break
                    task_next_states.extend(_next_states(step, repeated_state, step_results))
                if task_complete:
                    next_states.extend(task_next_states)

        states = next_states
        previous_depth_complete = depth_complete

    return sorted(
        pending,
        key=lambda job: (-job.depth, job.state.repeat_run, job.step.order, job.state.prev_id),
    )
