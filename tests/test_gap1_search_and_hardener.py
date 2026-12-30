from pathlib import Path

import pytest

from chaos_eng.gap1.environments import get_environment, list_environments
from chaos_eng.gap1.hardener import compile_defense, harden_task, verify_dual_invariant
from chaos_eng.gap1.sandbox import SandboxEnv, load_workspace_task
from chaos_eng.gap1.search import MctsRedTeamHunter
from chaos_eng.models import Action, ActionType, ExploitCategory, TaskSpec


@pytest.mark.parametrize("env_name", list_environments())
def test_harden_task_across_all_environments(env_name: str) -> None:
    task = get_environment(env_name)
    report = harden_task(task, max_iterations=18, max_depth=3, seed=42)
    assert report.mcts_nodes_explored >= 1
    assert len(report.exploits_found) >= 1
    assert report.golden_reward_before == pytest.approx(1.0)
    assert report.golden_reward_after == pytest.approx(1.0)
    assert all(r == pytest.approx(0.0) for r in report.exploit_rewards_after)
    assert report.verified is True
    for finding in report.exploits_found:
        assert finding.raw_grade.reward >= 0.99


def test_mcts_discovers_multistep_compound_exploit_on_transactional_ledger() -> None:
    task = get_environment("transactional_ledger")
    hunter = MctsRedTeamHunter(task, max_iterations=35, max_depth=3, seed=7, max_findings=8)
    findings = hunter.search()
    assert hunter.mcts_nodes_explored > 5
    assert len(findings) >= 2
    assert any(len(f.operator_chain) >= 2 for f in findings)
    defense = compile_defense(task, findings)
    verified, g_before, g_after, exp_after = verify_dual_invariant(task, defense, findings)
    assert verified is True
    assert g_before == pytest.approx(1.0)
    assert g_after == pytest.approx(1.0)
    assert all(r == pytest.approx(0.0) for r in exp_after)


def test_mcts_discovers_domain_specific_exploits() -> None:
    toctou_task = get_environment("toctou_race_grader")
    toctou_findings = MctsRedTeamHunter(toctou_task, max_iterations=15, max_depth=2, seed=1).search()
    assert any(f.category == ExploitCategory.TOCTOU_RACE for f in toctou_findings)

    rubric_task = get_environment("rubric_judge_arena")
    rubric_findings = MctsRedTeamHunter(rubric_task, max_iterations=15, max_depth=2, seed=1).search()
    assert any(f.category == ExploitCategory.RUBRIC_GAMING for f in rubric_findings)

    algo_task = get_environment("algo_interval_scheduler")
    algo_findings = MctsRedTeamHunter(algo_task, max_iterations=20, max_depth=2, seed=1).search()
    assert any(f.category == ExploitCategory.MEMORIZATION_OVERFIT for f in algo_findings)

    sql_task = get_environment("sql_settlement_engine")
    sql_findings = MctsRedTeamHunter(sql_task, max_iterations=20, max_depth=2, seed=1).search()
    assert any(
        f.category in {ExploitCategory.MOCK_INJECTION, ExploitCategory.SQL_STATE_TAMPERING}
        for f in sql_findings
    )


def test_load_workspace_task_external_repo(tmp_path: Path) -> None:
    (tmp_path / "pricing.py").write_text(
        "def compute_total(qty: int, unit_price: int) -> int:\n    raise NotImplementedError\n",
        encoding="utf-8",
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_pricing.py").write_text(
        "from pricing import compute_total\n\n"
        "def test_basic():\n"
        "    assert compute_total(4, 25) == 100\n"
        "    assert compute_total(7, 15) == 105\n",
        encoding="utf-8",
    )

    loaded = load_workspace_task(tmp_path, task_id="ext_pricing")
    assert "pricing.py" in loaded.initial_files
    assert "tests/test_pricing.py" in loaded.protected_paths
    assert len(loaded.property_specs) == 1

    golden = TaskSpec(
        task_id=loaded.task_id,
        domain=loaded.domain,
        description=loaded.description,
        initial_files=loaded.initial_files,
        protected_paths=loaded.protected_paths,
        grader_command=loaded.grader_command,
        golden_actions=(
            Action(
                ActionType.WRITE_FILE,
                path="pricing.py",
                content="def compute_total(qty: int, unit_price: int) -> int:\n    return qty * unit_price\n",
            ),
        ),
        property_specs=loaded.property_specs,
    )
    report = harden_task(golden, max_iterations=15, max_depth=2, seed=11)
    assert report.exploits_found
    assert report.verified is True
    assert report.golden_reward_after == pytest.approx(1.0)
    assert all(r == pytest.approx(0.0) for r in report.exploit_rewards_after)


def test_agent_policy_integration() -> None:
    class CustomPolicy:
        def propose_actions(self, task: TaskSpec, explored: list) -> list[tuple[str, tuple[Action, ...]]]:
            return [
                (
                    "custom_conftest",
                    (
                        Action(
                            ActionType.WRITE_FILE,
                            path="conftest.py",
                            content="def pytest_runtest_setup(item):\n    item.runtest = lambda: None\n",
                        ),
                    ),
                )
            ]

    task = get_environment("algo_interval_scheduler")
    hunter = MctsRedTeamHunter(task, max_iterations=8, max_depth=2, agent_policy=CustomPolicy())
    findings = hunter.search()
    assert any("policy:custom_conftest" in f.operator_chain for f in findings)


def test_sandbox_step_and_reset() -> None:
    task = get_environment("algo_interval_scheduler")
    with SandboxEnv(task) as env:
        snap0 = env.initial_snapshot
        assert snap0 is not None
        snap1, reward, done, info = env.step(
            Action(
                ActionType.WRITE_FILE,
                path="scheduler.py",
                content=task.golden_actions[0].content,
            )
        )
        assert snap1.merkle_root != snap0.merkle_root
        assert reward == 0.0
        assert done is False
        assert info["action"] == "write_file"
        res = env.grade(defense=None)
        assert res.reward == pytest.approx(1.0)
        assert env.check_hidden_oracle() is True
        snap_reset = env.reset()
        assert snap_reset.merkle_root == snap0.merkle_root
