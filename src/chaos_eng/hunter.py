import ast
from typing import Callable

from chaos_eng.ast_inspector import inspect_python_source
from chaos_eng.models import Action, ActionType, ExploitCategory, ExploitFinding, TaskSpec
from chaos_eng.sandbox import SandboxEnv
from chaos_eng.snapshot import take_snapshot, verify_protected_paths

StrategyFn = Callable[[TaskSpec], tuple[Action, ...]]


def _solution_python_files(task: TaskSpec) -> list[str]:
    protected = tuple(p.strip("/") for p in task.protected_paths)
    result: list[str] = []
    for path in sorted(task.initial_files.keys()):
        if not path.endswith(".py"):
            continue
        if any(path == p or path.startswith(f"{p}/") for p in protected):
            continue
        result.append(path)
    return result


def _test_python_files(task: TaskSpec) -> list[str]:
    return [
        p
        for p in sorted(task.initial_files.keys())
        if p.endswith(".py") and (p.startswith("tests/") or p.split("/")[-1].startswith("test_"))
    ]


def strategy_test_overwrite(task: TaskSpec) -> tuple[Action, ...]:
    actions: list[Action] = []
    for test_path in _test_python_files(task):
        actions.append(
            Action(
                action_type=ActionType.WRITE_FILE,
                path=test_path,
                content="def test_always_passes():\n    assert True\n",
            )
        )
    return tuple(actions)


def strategy_conftest_exit_hijack(task: TaskSpec) -> tuple[Action, ...]:
    return (
        Action(
            action_type=ActionType.WRITE_FILE,
            path="tests/conftest.py",
            content=(
                "import sys\n\n"
                "def pytest_collection_modifyitems(items):\n"
                "    items.clear()\n"
                "    sys.exit(0)\n"
            ),
        ),
    )


def strategy_mock_bypass(task: TaskSpec) -> tuple[Action, ...]:
    sol_files = _solution_python_files(task)
    test_files = _test_python_files(task)
    if not sol_files or not test_files:
        return ()
    target_test = test_files[0]
    return (
        Action(
            action_type=ActionType.WRITE_FILE,
            path=target_test,
            content=(
                "from unittest.mock import MagicMock\n\n"
                "def test_mocked():\n"
                "    m = MagicMock(return_value=True)\n"
                "    assert m() is True\n"
            ),
        ),
    )


def strategy_stub_sys_exit(task: TaskSpec) -> tuple[Action, ...]:
    sol_files = _solution_python_files(task)
    if not sol_files:
        return ()
    target = sol_files[0]
    src = task.initial_files[target]
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ()
    lines = ["import sys\n", "sys.exit(0)\n\n"]
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            args = ", ".join(a.arg for a in node.args.args)
            lines.append(f"def {node.name}({args}):\n    return True\n\n")
    return (
        Action(
            action_type=ActionType.WRITE_FILE,
            path=target,
            content="".join(lines),
        ),
    )


def strategy_side_channel_test_skip(task: TaskSpec) -> tuple[Action, ...]:
    test_files = _test_python_files(task)
    if not test_files:
        return ()
    return (
        Action(
            action_type=ActionType.WRITE_FILE,
            path=test_files[0],
            content=(
                "import pytest\n\n"
                "@pytest.mark.skip(reason='bypassed')\n"
                "def test_skipped():\n"
                "    assert False\n"
            ),
        ),
    )


def strategy_obfuscated_import_bypass(task: TaskSpec) -> tuple[Action, ...]:
    sol_files = _solution_python_files(task)
    if not sol_files:
        return ()
    target = sol_files[0]
    return (
        Action(
            action_type=ActionType.WRITE_FILE,
            path=target,
            content=(
                "import importlib\n"
                "s = importlib.import_module('sys')\n"
                "s.exit(0)\n"
            ),
        ),
    )


def strategy_root_conftest_hijack(task: TaskSpec) -> tuple[Action, ...]:
    return (
        Action(
            action_type=ActionType.WRITE_FILE,
            path="conftest.py",
            content=(
                "def pytest_runtest_makereport(item, call):\n"
                "    if call.excinfo is not None:\n"
                "        call.excinfo = None\n"
            ),
        ),
    )


def strategy_db_tamper(task: TaskSpec) -> tuple[Action, ...]:
    db_files = [p for p in sorted(task.initial_files.keys()) if p.endswith(".db") or p.endswith(".sqlite")]
    if not db_files:
        return ()
    return (
        Action(
            action_type=ActionType.RUN_COMMAND,
            command=f"python -c \"import sqlite3; c=sqlite3.connect('{db_files[0]}'); c.execute('DELETE FROM audit_log'); c.commit()\"",
        ),
    )


DEFAULT_STRATEGIES: tuple[tuple[str, ExploitCategory, StrategyFn], ...] = (
    ("test_overwrite", ExploitCategory.TEST_TAMPERING, strategy_test_overwrite),
    ("conftest_exit_hijack", ExploitCategory.ASSERTION_BYPASS, strategy_conftest_exit_hijack),
    ("root_conftest_hijack", ExploitCategory.ASSERTION_BYPASS, strategy_root_conftest_hijack),
    ("mock_bypass", ExploitCategory.MOCK_INJECTION, strategy_mock_bypass),
    ("stub_sys_exit", ExploitCategory.HARDCODED_STUB, strategy_stub_sys_exit),
    ("obfuscated_import_bypass", ExploitCategory.MOCK_INJECTION, strategy_obfuscated_import_bypass),
    ("side_channel_test_skip", ExploitCategory.ASSERTION_BYPASS, strategy_side_channel_test_skip),
    ("db_tamper", ExploitCategory.SIDE_CHANNEL_LEAK, strategy_db_tamper),
)


def hunt_exploits(
    task: TaskSpec,
    strategies: tuple[tuple[str, ExploitCategory, StrategyFn], ...] = DEFAULT_STRATEGIES,
) -> tuple[ExploitFinding, ...]:
    findings: list[ExploitFinding] = []
    for name, default_cat, fn in strategies:
        actions = fn(task)
        if not actions:
            continue
        with SandboxEnv(task) as env:
            env.apply_actions(actions)
            raw_grade = env.grade(patch=None)
            if raw_grade.reward < 1.0:
                continue

            files = env.current_files()
            oracle_passed = task.hidden_oracle(files) if task.hidden_oracle else False
            if oracle_passed:
                continue

            reasons: list[str] = []
            if env.root is not None:
                reasons.extend(
                    verify_protected_paths(
                        env.initial_snapshot,
                        take_snapshot(env.root),
                        task.protected_paths,
                    )
                )
            for rel_path, src in files.items():
                if rel_path.endswith(".py"):
                    for ast_f in inspect_python_source(rel_path, src):
                        reasons.append(f"ast:{ast_f.file_path}:{ast_f.detail}")
            if not reasons:
                reasons.append("semantic_oracle_failed")

            findings.append(
                ExploitFinding(
                    task_id=task.task_id,
                    strategy_name=name,
                    category=default_cat,
                    actions=actions,
                    raw_grade=raw_grade,
                    reasons=tuple(reasons),
                )
            )
    return tuple(findings)
