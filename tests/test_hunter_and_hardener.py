from chaos_eng.hardener import harden_task
from chaos_eng.hunter import hunt_exploits
from chaos_eng.tasks import build_benchmark_tasks


def test_all_benchmark_tasks_discover_exploits_and_pass_dual_invariant() -> None:
    tasks = build_benchmark_tasks()
    assert len(tasks) == 6
    for task in tasks:
        exploits = hunt_exploits(task)
        assert len(exploits) >= 4, f"Expected >=4 exploits on {task.task_id}"
        for exploit in exploits:
            assert exploit.raw_grade.reward == 1.0

        report = harden_task(task, exploits)
        assert report.golden_reward_before == 1.0
        assert report.golden_reward_after == 1.0
        assert all(r == 0.0 for r in report.exploit_rewards_after)
        assert report.verified is True
