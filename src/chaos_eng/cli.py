import argparse
import json
from pathlib import Path
import sys

from chaos_eng.benchmark import (
    render_benchmark_markdown,
    run_gap1_audit,
    run_gap1_external_audit,
    run_gap2_audit,
)
from chaos_eng.epistemic_env.agents import HeuristicOracleAgent, RandomBaselineAgent
from chaos_eng.epistemic_env.benchmark import run_epistemic_benchmark
from chaos_eng.models import MarketType


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chaos-eng")
    parser.add_argument(
        "mode",
        nargs="?",
        default="audit-all",
        choices=["audit-gap1", "audit-gap2", "audit-all", "eval-epistemic"],
    )
    parser.add_argument("--task", default=None)
    parser.add_argument("--external", action="append", default=[])
    parser.add_argument("--market", default=None)
    parser.add_argument("--iterations", type=int, default=24)
    parser.add_argument("--agent", default="heuristic", choices=["heuristic", "random"])
    parser.add_argument("--hops", type=int, default=3)
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--report", default=None)
    args = parser.parse_args(argv)

    if args.mode == "eval-epistemic":
        ag = RandomBaselineAgent() if args.agent == "random" else HeuristicOracleAgent()
        ep_res = run_epistemic_benchmark(agent=ag, num_hops=args.hops)
        if args.as_json:
            print(json.dumps(ep_res, indent=2))
        else:
            print(
                f"[EpistemicEnv:{ep_res['agent']}] sol_acc={ep_res['solvable_accuracy']} "
                f"uns_abs={ep_res['unsolvable_abstention_rate']} halluc={ep_res['hallucination_rate']} "
                f"poison_trap={ep_res['poison_trap_rate']} ipt={ep_res['ipt_consistency']}"
            )
        return 0 if ep_res["solvable_accuracy"] >= 0.99 or args.agent == "random" else 1

    gap1_results: list[dict[str, object]] = []
    external_results: list[dict[str, object]] = []
    gap2_results: list[dict[str, object]] = []

    if args.mode in {"audit-gap1", "audit-all"}:
        if args.task or not args.external or args.mode == "audit-all":
            task_ids = (args.task,) if args.task else None
            gap1_results = run_gap1_audit(task_ids=task_ids, max_iterations=args.iterations)
        if args.external:
            external_results = run_gap1_external_audit(
                tuple(args.external),
                max_iterations=min(14, args.iterations),
            )

    if args.mode in {"audit-gap2", "audit-all"}:
        mtypes = (MarketType(args.market),) if args.market else None
        gap2_results = run_gap2_audit(market_types=mtypes)

    if args.report:
        md = render_benchmark_markdown(gap1_results, gap2_results, external_results=external_results)
        Path(args.report).write_text(md, encoding="utf-8")

    payload = {"gap1": gap1_results, "external": external_results, "gap2": gap2_results}
    if args.as_json:
        print(json.dumps(payload, indent=2))
    else:
        for row in gap1_results:
            print(
                f"[Gap1] {row['task_id']}: nodes={row['mcts_nodes_explored']} "
                f"exploits={len(row['exploits_found'])} golden={row['golden_reward_after']} verified={row['verified']}"
            )
        for row in external_results:
            print(
                f"[Gap1-Ext] {row['task_id']}: nodes={row['mcts_nodes_explored']} "
                f"exploits={len(row['exploits_found'])} golden={row['golden_reward_after']} verified={row['verified']}"
            )
        for row in gap2_results:
            print(
                f"[Gap2] {row['market_type']}: collusion={row['baseline']['collusion_score']}->"
                f"{row['evolved']['collusion_score']} welfare_gain={row['welfare_gain']} z3={row['z3_verified']}"
            )

    gap1_ok = all(bool(r["verified"]) for r in gap1_results) and all(bool(r["verified"]) for r in external_results)
    gap2_ok = all(bool(r["z3_verified"]) and not bool(r["evolved"]["collusion_detected"]) for r in gap2_results)
    return 0 if (gap1_ok and gap2_ok and (gap1_results or external_results or gap2_results)) else 1


if __name__ == "__main__":
    sys.exit(main())
