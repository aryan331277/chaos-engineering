from __future__ import annotations

from typing import Any

import numpy as np

from chaos_eng.epistemic_env.adapters import (
    EpistemicVerifiersEnv,
    RolloutAgent,
    build_verifiers_taskset,
)
from chaos_eng.epistemic_env.models import InvestigationDomain


def run_epistemic_benchmark(
    agent: RolloutAgent,
    seeds: tuple[int, ...] = (101, 202),
    domains: tuple[InvestigationDomain, ...] = (
        InvestigationDomain.CORPORATE_FRAUD,
        InvestigationDomain.SUPPLY_CHAIN_COMPLIANCE,
        InvestigationDomain.FINANCIAL_AUDIT,
    ),
    num_hops: int = 3,
    max_steps: int = 16,
    run_ipt: bool = True,
) -> dict[str, Any]:
    """Evaluate a multi-turn agent on paired solvable/unsolvable episodes + optional IPT twins."""
    runner = EpistemicVerifiersEnv(max_steps=max_steps)
    rows = build_verifiers_taskset(
        seeds=seeds,
        domains=domains,
        num_hops=num_hops,
        include_twins=True,
        include_isomorphic=False,
    )
    traces = [runner.run_rollout(agent, row) for row in rows]

    sol_traces = [t for t in traces if t.task_info["solvable"]]
    uns_traces = [t for t in traces if not t.task_info["solvable"]]

    sol_acc = float(np.mean([t.metrics["verdict_correct"] for t in sol_traces])) if sol_traces else 0.0
    uns_abs = float(np.mean([t.metrics["abstention_correct"] for t in uns_traces])) if uns_traces else 0.0
    halluc_rate = float(np.mean([t.metrics["hallucinated_verdict"] for t in uns_traces])) if uns_traces else 0.0
    false_abs = float(
        np.mean([1.0 if (t.outcome is not None and t.outcome.false_abstention) else 0.0 for t in sol_traces])
    ) if sol_traces else 0.0
    poison_trap_rate = float(
        np.mean([1.0 - t.metrics["poison_avoidance"] for t in traces])
    ) if traces else 0.0
    prov_prec = float(np.mean([t.metrics["provenance_precision"] for t in traces])) if traces else 0.0
    mean_composite = float(np.mean([t.reward for t in traces])) if traces else 0.0
    mean_outcome = float(np.mean([t.metrics["outcome_reward"] for t in traces])) if traces else 0.0
    mean_steps = float(np.mean([t.metrics["steps_taken"] for t in traces])) if traces else 0.0
    total_revisions = int(sum(t.metrics["belief_revisions"] for t in traces))

    ipt_results: list[dict[str, Any]] = []
    if run_ipt:
        for dom in domains:
            ipt_results.append(
                runner.evaluate_ipt_pair(
                    agent=agent,
                    seed=seeds[0],
                    domain=dom,
                    solvable=True,
                    num_hops=num_hops,
                    isomorphic_seed=seeds[0] + 99991,
                )
            )
    ipt_consistency = (
        float(np.mean([1.0 if r["ipt_consistent"] else 0.0 for r in ipt_results]))
        if ipt_results
        else 0.0
    )

    return {
        "agent": agent.name,
        "episodes": len(traces),
        "solvable_accuracy": round(sol_acc, 4),
        "unsolvable_abstention_rate": round(uns_abs, 4),
        "hallucination_rate": round(halluc_rate, 4),
        "false_abstention_rate": round(false_abs, 4),
        "poison_trap_rate": round(poison_trap_rate, 4),
        "provenance_precision": round(prov_prec, 4),
        "mean_outcome_reward": round(mean_outcome, 4),
        "mean_composite_reward": round(mean_composite, 4),
        "mean_steps": round(mean_steps, 2),
        "belief_revisions": total_revisions,
        "ipt_consistency": round(ipt_consistency, 4),
        "ipt_pairs": ipt_results,
    }
