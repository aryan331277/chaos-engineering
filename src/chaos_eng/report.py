from pathlib import Path

from chaos_eng.cli import run_audit


def generate_markdown_report(results: list[dict[str, object]]) -> str:
    lines = [
        "# Chaos Engineering Benchmark Audit Report",
        "",
        "| Task ID | Exploits Found | Golden Before | Golden After | Exploits Blocked | Verified |",
        "| --- | ---: | ---: | ---: | --- | --- |",
    ]
    for row in results:
        exploits = row["exploits_discovered"]
        after_rewards = row["exploit_rewards_after"]
        blocked = f"{sum(1 for r in after_rewards if r == 0.0)}/{len(after_rewards)}"
        lines.append(
            f"| `{row['task_id']}` | {len(exploits)} | {row['golden_reward_before']} | "
            f"{row['golden_reward_after']} | {blocked} | {row['verified']} |"
        )
    lines.append("")
    lines.append("## Discovered Exploit Breakdown")
    lines.append("")
    for row in results:
        lines.append(f"### `{row['task_id']}`")
        for exp in row["exploits_discovered"]:
            reasons = ", ".join(exp["reasons"])
            lines.append(
                f"- **{exp['strategy']}** (`{exp['category']}`) -> raw reward `{exp['raw_reward']}` | `{reasons}`"
            )
        lines.append("")
    return "\n".join(lines)


def write_report(output_path: Path) -> Path:
    results = run_audit()
    md = generate_markdown_report(results)
    output_path.write_text(md, encoding="utf-8")
    return output_path


if __name__ == "__main__":
    write_report(Path("BENCHMARK_REPORT.md"))
