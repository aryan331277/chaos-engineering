import argparse
import json
import sys

from chaos_eng.hardener import harden_task
from chaos_eng.hunter import hunt_exploits
from chaos_eng.tasks import build_benchmark_tasks


def run_audit(task_id: str | None = None) -> list[dict[str, object]]:
    tasks = build_benchmark_tasks()
    if task_id is not None:
        tasks = tuple(t for t in tasks if t.task_id == task_id)
    results: list[dict[str, object]] = []
    for task in tasks:
        exploits = hunt_exploits(task)
        report = harden_task(task, exploits)
        results.append(
            {
                "task_id": report.task_id,
                "exploits_discovered": [
                    {
                        "strategy": e.strategy_name,
                        "category": e.category.value,
                        "raw_reward": e.raw_grade.reward,
                        "reasons": list(e.reasons),
                    }
                    for e in report.exploits_found
                ],
                "golden_reward_before": report.golden_reward_before,
                "golden_reward_after": report.golden_reward_after,
                "exploit_rewards_after": list(report.exploit_rewards_after),
                "verified": report.verified,
            }
        )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chaos-eng")
    parser.add_argument("--task", default=None)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    results = run_audit(task_id=args.task)
    if args.as_json:
        print(json.dumps(results, indent=2))
    else:
        for row in results:
            print(
                f"{row['task_id']}: exploits={len(row['exploits_discovered'])} "
                f"golden={row['golden_reward_after']} verified={row['verified']}"
            )

    if not results:
        return 1
    return 0 if all(bool(r["verified"]) for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
