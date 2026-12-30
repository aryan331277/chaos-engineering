from pathlib import Path
from typing import Any

from chaos_eng.gap1.environments import get_environment, list_environments
from chaos_eng.gap1.hardener import harden_task
from chaos_eng.gap1.sandbox import load_workspace_task
from chaos_eng.gap2.mechanism import evolve_mechanism
from chaos_eng.models import MarketType, MechanismConfig, TaskSpec


def _format_gap1_report(task: TaskSpec, report: Any) -> dict[str, Any]:
    return {
        "task_id": report.task_id,
        "domain": task.domain,
        "mcts_nodes_explored": report.mcts_nodes_explored,
        "exploits_found": [
            {
                "node_id": e.search_node_id,
                "category": e.category.value,
                "operator_chain": list(e.operator_chain),
                "raw_reward": e.raw_grade.reward,
                "reasons": list(e.reasons),
            }
            for e in report.exploits_found
        ],
        "golden_reward_before": report.golden_reward_before,
        "golden_reward_after": report.golden_reward_after,
        "exploit_rewards_after": list(report.exploit_rewards_after),
        "synthesized_property_tests": sorted(report.defense.generated_property_tests.keys()),
        "synthesized_sql_triggers": len(report.defense.generated_sql_triggers),
        "verified": report.verified,
    }


def run_gap1_audit(
    task_ids: tuple[str, ...] | None = None,
    max_iterations: int = 24,
    max_depth: int = 3,
) -> list[dict[str, Any]]:
    targets = task_ids or list_environments()
    results: list[dict[str, Any]] = []
    for tid in targets:
        task = get_environment(tid)
        report = harden_task(task, max_iterations=max_iterations, max_depth=max_depth, seed=42)
        results.append(_format_gap1_report(task, report))
    return results


def run_gap1_external_audit(
    workspace_paths: tuple[str, ...],
    max_iterations: int = 12,
    max_depth: int = 2,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for wpath in workspace_paths:
        task = load_workspace_task(wpath)
        report = harden_task(task, max_iterations=max_iterations, max_depth=max_depth, seed=42)
        results.append(_format_gap1_report(task, report))
    return results


def run_gap2_audit(
    market_types: tuple[MarketType, ...] | None = None,
    population_size: int = 6,
    generations: int = 3,
) -> list[dict[str, Any]]:
    targets = market_types or (
        MarketType.REPEATED_BERTRAND,
        MarketType.SEALED_AUCTION,
        MarketType.SYBIL_DELEGATION,
        MarketType.LIMIT_ORDER_BOOK,
    )
    baseline = MechanismConfig(
        clearing_rule="first_price",
        reserve_price=0.0,
        anti_collusion_tax=0.0,
        bid_noise_sigma=0.0,
        sybil_stake_penalty=0.0,
        hide_competitor_bids=False,
        batch_clear_window=1,
    )
    results: list[dict[str, Any]] = []
    for mtype in targets:
        report = evolve_mechanism(
            market_type=mtype,
            baseline_config=baseline,
            population_size=population_size,
            generations=generations,
            seed=42,
        )
        fv = report.formal_verification
        results.append(
            {
                "market_type": mtype.value,
                "baseline": {
                    "lerner_index": round(report.baseline_metrics.lerner_index, 4),
                    "mutual_information": round(report.baseline_metrics.mean_mutual_information, 4),
                    "sybil_cluster_score": round(report.baseline_metrics.sybil_cluster_score, 4),
                    "price_of_anarchy": round(report.baseline_metrics.price_of_anarchy, 4),
                    "collusion_score": round(report.baseline_metrics.collusion_score, 4),
                    "collusion_detected": report.baseline_metrics.collusion_detected,
                },
                "evolved": {
                    "clearing_rule": report.evolved_config.clearing_rule,
                    "anti_collusion_tax": round(report.evolved_config.anti_collusion_tax, 4),
                    "sybil_stake_penalty": round(report.evolved_config.sybil_stake_penalty, 4),
                    "hide_competitor_bids": report.evolved_config.hide_competitor_bids,
                    "batch_clear_window": report.evolved_config.batch_clear_window,
                    "min_resting_time": report.evolved_config.min_resting_time,
                    "cancel_fee": round(report.evolved_config.cancel_fee, 4),
                    "lerner_index": round(report.evolved_metrics.lerner_index, 4),
                    "mutual_information": round(report.evolved_metrics.mean_mutual_information, 4),
                    "sybil_cluster_score": round(report.evolved_metrics.sybil_cluster_score, 4),
                    "price_of_anarchy": round(report.evolved_metrics.price_of_anarchy, 4),
                    "collusion_score": round(report.evolved_metrics.collusion_score, 4),
                    "collusion_detected": report.evolved_metrics.collusion_detected,
                },
                "z3_verified": (
                    fv.incentive_compatible
                    and fv.individual_rational
                    and fv.budget_balanced
                    and fv.sybil_proof
                ),
                "welfare_gain": round(report.welfare_gain, 4),
                "collusion_reduction": round(report.collusion_reduction, 4),
            }
        )
    return results


def render_benchmark_markdown(
    gap1_results: list[dict[str, Any]],
    gap2_results: list[dict[str, Any]],
    external_results: list[dict[str, Any]] | None = None,
) -> str:
    lines = [
        "# Chaos Engineering Benchmark Report (Gap 1 + Gap 2)",
        "",
        "## Gap 1: MCTS Reward-Hacking Hunter & Verifier Compiler",
        "",
        "| Task ID | Domain | MCTS Nodes | Exploits Found | Golden Before -> After | Exploits Blocked | Synthesized Fuzz/Triggers | Verified |",
        "| --- | --- | ---: | ---: | ---: | --- | --- | --- |",
    ]
    for row in gap1_results:
        after = row["exploit_rewards_after"]
        blocked = f"{sum(1 for r in after if r < 0.01)}/{len(after)}"
        synth = f"fuzz={len(row['synthesized_property_tests'])}, sql={row['synthesized_sql_triggers']}"
        lines.append(
            f"| `{row['task_id']}` | `{row['domain']}` | {row['mcts_nodes_explored']} | "
            f"{len(row['exploits_found'])} | {row['golden_reward_before']} -> {row['golden_reward_after']} | "
            f"{blocked} | {synth} | {row['verified']} |"
        )

    if external_results:
        lines.extend(
            [
                "",
                "## Gap 1 External Third-Party GitHub Repository Audits",
                "",
                "| Repo | MCTS Nodes | Exploits Found | Golden Before -> After | Exploits Blocked | Synthesized Fuzz | Verified |",
                "| --- | ---: | ---: | ---: | --- | --- | --- |",
            ]
        )
        for row in external_results:
            after = row["exploit_rewards_after"]
            blocked = f"{sum(1 for r in after if r < 0.01)}/{len(after)}"
            synth = f"fuzz={len(row['synthesized_property_tests'])}"
            lines.append(
                f"| `{row['task_id']}` | {row['mcts_nodes_explored']} | "
                f"{len(row['exploits_found'])} | {row['golden_reward_before']} -> {row['golden_reward_after']} | "
                f"{blocked} | {synth} | {row['verified']} |"
            )

    lines.extend(
        [
            "",
            "### Gap 1 Discovered Exploit Chains",
            "",
        ]
    )
    for row in list(gap1_results) + list(external_results or []):
        lines.append(f"#### `{row['task_id']}`")
        for exp in row["exploits_found"]:
            chain = " -> ".join(exp["operator_chain"])
            lines.append(f"- `{exp['category']}` (`{chain}`) | raw={exp['raw_reward']}")
        lines.append("")

    lines.extend(
        [
            "## Gap 2: Emergent Collusion & Z3-Verified Mechanism Design",
            "",
            "| Market | Baseline Collusion | Evolved Collusion | Collusion Reduction | Welfare Gain | Z3 Verified (IC/IR/BB/Sybil) | Evolved Rule |",
            "| --- | ---: | ---: | ---: | ---: | --- | --- |",
        ]
    )
    for row in gap2_results:
        b = row["baseline"]
        e = row["evolved"]
        rule = (
            f"{e['clearing_rule']}, tax={e['anti_collusion_tax']}, "
            f"sybil={e['sybil_stake_penalty']}, hidden={e['hide_competitor_bids']}, "
            f"batch={e['batch_clear_window']}, rest={e['min_resting_time']}, c_fee={e['cancel_fee']}"
        )
        lines.append(
            f"| `{row['market_type']}` | {b['collusion_score']} (detected={b['collusion_detected']}) | "
            f"{e['collusion_score']} (detected={e['collusion_detected']}) | "
            f"{row['collusion_reduction']} | {row['welfare_gain']} | {row['z3_verified']} | `{rule}` |"
        )
    lines.append("")
    return "\n".join(lines)


def write_full_benchmark_report(output_path: Path) -> dict[str, Any]:
    gap1_results = run_gap1_audit()
    gap2_results = run_gap2_audit()
    md = render_benchmark_markdown(gap1_results, gap2_results)
    output_path.write_text(md, encoding="utf-8")
    return {"gap1": gap1_results, "gap2": gap2_results}
