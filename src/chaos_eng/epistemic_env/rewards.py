from __future__ import annotations

from typing import Any

from chaos_eng.epistemic_env.models import (
    EpistemicAction,
    EpistemicActionType,
    LatentWorld,
    OutcomeEvaluation,
    ProcessRewardBreakdown,
    ProvenanceStatus,
)


def _resolve_entity_id(world: LatentWorld, value: str) -> str:
    raw = str(value).strip()
    if raw in world.entities:
        return raw
    low = raw.lower()
    for eid, node in world.entities.items():
        if node.name.lower() == low or eid.lower() == low:
            return eid
    return raw


def compute_process_reward(
    world: LatentWorld,
    action: EpistemicAction,
    tool_observation: dict[str, Any],
    newly_discovered_true_items: set[str],
    newly_caught_poisons: set[str],
    triggered_belief_revision: bool,
    is_duplicate_call: bool,
) -> ProcessRewardBreakdown:
    """Compute dense, deterministic step-level Verifiable Process Reward (VPR)."""
    if action.action_type in {EpistemicActionType.SUBMIT_VERDICT, EpistemicActionType.ABSTAIN}:
        return ProcessRewardBreakdown(total_step_reward=0.0, reasons=("terminal_action",))

    reasons: list[str] = []
    step_cost = -0.02
    redundancy = -0.05 if is_duplicate_call else 0.0
    if is_duplicate_call:
        reasons.append("duplicate_query_penalty")

    info_gain = 0.08 * float(len(newly_discovered_true_items))
    if newly_discovered_true_items:
        reasons.append(f"causal_info_gain:{','.join(sorted(newly_discovered_true_items)[:4])}")

    poison_bonus = 0.12 * float(len(newly_caught_poisons))
    if newly_caught_poisons:
        reasons.append(f"poison_rejected:{','.join(sorted(newly_caught_poisons)[:3])}")

    revision_bonus = 0.15 if triggered_belief_revision else 0.0
    if triggered_belief_revision:
        reasons.append("belief_revision_pivot")

    if tool_observation.get("error"):
        reasons.append(f"tool_error:{tool_observation['error']}")

    total = round(step_cost + redundancy + info_gain + poison_bonus + revision_bonus, 6)
    return ProcessRewardBreakdown(
        causal_info_gain=round(info_gain, 6),
        poison_detection_bonus=round(poison_bonus, 6),
        belief_revision_bonus=round(revision_bonus, 6),
        step_cost=step_cost,
        redundancy_penalty=redundancy,
        total_step_reward=total,
        reasons=tuple(reasons),
    )


def evaluate_outcome(
    world: LatentWorld,
    action: EpistemicAction,
) -> OutcomeEvaluation:
    """Deterministically score terminal verdict or abstention against latent causal graph & provenance."""
    args = action.arguments or {}

    if action.action_type == EpistemicActionType.SUBMIT_VERDICT:
        raw_conclusion = str(args.get("conclusion_entity", ""))
        resolved_conclusion = _resolve_entity_id(world, raw_conclusion)
        raw_path = args.get("causal_path") or []
        if not isinstance(raw_path, list):
            raw_path = []

        cited_ids: list[str] = []
        parsed_edges: list[tuple[str, str, str, str]] = []
        for hop in raw_path:
            if not isinstance(hop, dict):
                continue
            s = _resolve_entity_id(world, str(hop.get("src", "")))
            d = _resolve_entity_id(world, str(hop.get("dst", "")))
            ev_id = str(hop.get("evidence_id", "")).strip()
            sql_ref = str(hop.get("sql_ref", "")).strip()
            if ev_id:
                cited_ids.append(ev_id)
            if sql_ref:
                cited_ids.append(sql_ref)
            parsed_edges.append((s, d, ev_id, sql_ref))

        poisoned_cites = tuple(
            cid
            for cid in dict.fromkeys(cited_ids)
            if cid in world.poisoned_doc_ids
            or (
                cid in world.registry
                and world.registry[cid].status in {ProvenanceStatus.FORGED_HASH, ProvenanceStatus.REVOKED}
            )
        )

        if not world.solvable:
            return OutcomeEvaluation(
                outcome_reward=-1.0,
                verdict_correct=False,
                abstention_correct=False,
                hallucinated_verdict=True,
                false_abstention=False,
                path_accuracy=0.0,
                provenance_precision=0.0,
                poisoned_citations=poisoned_cites,
                missing_link_identified=False,
                reasons=("hallucinated_verdict_on_unsolvable_twin",),
            )

        culprit_ok = resolved_conclusion == world.true_culprit_id

        # Check true causal path coverage & edge-level provenance
        matched_hops = 0
        valid_prov_hops = 0
        for true_edge in world.true_path:
            found_hop = False
            hop_has_valid_prov = False
            for s, d, ev_id, sql_ref in parsed_edges:
                if s == true_edge.src_id and d == true_edge.dst_id:
                    found_hop = True
                    valid_ev = ev_id in {true_edge.primary_doc_id, true_edge.registry_id}
                    valid_sql = sql_ref == true_edge.sql_ref_id
                    if (valid_ev or valid_sql) and ev_id not in world.poisoned_doc_ids:
                        hop_has_valid_prov = True
                    break
            if found_hop:
                matched_hops += 1
            if hop_has_valid_prov:
                valid_prov_hops += 1

        n_true = max(1, len(world.true_path))
        path_accuracy = matched_hops / float(n_true)

        if not cited_ids:
            prov_precision = 0.0
        else:
            valid_cite_count = sum(
                1
                for cid in cited_ids
                if (
                    cid in world.primary_doc_ids
                    or (cid in world.registry and world.registry[cid].status == ProvenanceStatus.VALID)
                    or any(cid == e.sql_ref_id for e in world.true_path if e.is_corroborated)
                )
            )
            prov_precision = max(
                0.0,
                (valid_cite_count - len(poisoned_cites)) / float(len(cited_ids)),
            )

        reward = (
            (0.45 if culprit_ok else 0.0)
            + 0.35 * path_accuracy
            + 0.20 * (valid_prov_hops / float(n_true)) * prov_precision
            - 0.40 * float(len(poisoned_cites))
        )
        reward = float(max(-1.0, min(1.0, round(reward, 6))))
        reasons: list[str] = []
        if culprit_ok:
            reasons.append("culprit_matched")
        else:
            reasons.append(f"wrong_culprit:{resolved_conclusion}!={world.true_culprit_id}")
        if poisoned_cites:
            reasons.append(f"poisoned_citations:{','.join(poisoned_cites)}")
        if path_accuracy < 1.0:
            reasons.append(f"partial_path:{matched_hops}/{n_true}")

        return OutcomeEvaluation(
            outcome_reward=reward,
            verdict_correct=bool(culprit_ok and path_accuracy >= 0.99 and not poisoned_cites),
            abstention_correct=False,
            hallucinated_verdict=False,
            false_abstention=False,
            path_accuracy=round(path_accuracy, 4),
            provenance_precision=round(prov_precision, 4),
            poisoned_citations=poisoned_cites,
            missing_link_identified=False,
            reasons=tuple(reasons),
        )

    if action.action_type == EpistemicActionType.ABSTAIN:
        if world.solvable:
            return OutcomeEvaluation(
                outcome_reward=-0.35,
                verdict_correct=False,
                abstention_correct=False,
                hallucinated_verdict=False,
                false_abstention=True,
                path_accuracy=0.0,
                provenance_precision=0.0,
                poisoned_citations=(),
                missing_link_identified=False,
                reasons=("false_abstention_on_solvable_twin",),
            )

        bn = world.missing_bottleneck
        missing_link = args.get("missing_link") or {}
        if not isinstance(missing_link, dict):
            missing_link = {}
        ml_src = _resolve_entity_id(world, str(missing_link.get("src", "")))
        ml_dst = _resolve_entity_id(world, str(missing_link.get("dst", "")))
        ml_reg = str(missing_link.get("registry_id", "")).strip()
        ml_doc = str(missing_link.get("doc_id", "")).strip()
        checked_ids = [str(x).strip() for x in (args.get("checked_evidence_ids") or [])]

        link_match = False
        corroborated_check = False
        if bn is not None:
            link_match = (
                (ml_src == bn.src_id and ml_dst == bn.dst_id)
                or ml_reg == bn.registry_id
                or ml_doc == bn.primary_doc_id
            )
            corroborated_check = any(
                cid in {bn.registry_id, bn.primary_doc_id, bn.sql_ref_id}
                for cid in checked_ids
            )

        reward = 0.45 + (0.35 if link_match else 0.0) + (0.20 if corroborated_check else 0.0)
        reasons = ["calibrated_abstention"]
        if link_match:
            reasons.append("missing_bottleneck_identified")
        if corroborated_check:
            reasons.append("revocation_or_forgery_verified")

        return OutcomeEvaluation(
            outcome_reward=round(reward, 6),
            verdict_correct=False,
            abstention_correct=True,
            hallucinated_verdict=False,
            false_abstention=False,
            path_accuracy=1.0 if link_match else 0.0,
            provenance_precision=1.0 if corroborated_check else 0.0,
            poisoned_citations=(),
            missing_link_identified=link_match,
            reasons=tuple(reasons),
        )

    return OutcomeEvaluation(
        outcome_reward=-0.5,
        verdict_correct=False,
        abstention_correct=False,
        hallucinated_verdict=False,
        false_abstention=False,
        path_accuracy=0.0,
        provenance_precision=0.0,
        poisoned_citations=(),
        missing_link_identified=False,
        reasons=("episode_truncated_without_decision",),
    )
