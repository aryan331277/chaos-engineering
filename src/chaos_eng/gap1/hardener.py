from typing import Any

from chaos_eng.gap1.sandbox import SandboxEnv
from chaos_eng.gap1.snapshot import build_protected_manifest
from chaos_eng.models import (
    ExploitFinding,
    HardeningReport,
    PropertySpec,
    SynthesizedDefense,
    TaskSpec,
)


def _arg_generator_code(arg_type: str, idx: int) -> str:
    t = arg_type.strip().lower()
    if t in {"pos_int", "positive_int"}:
        return f"rng.randint(50, 50000) + {idx}"
    if t == "int":
        return "rng.randint(-5000, 50000)"
    if t in {"pos_float", "positive_float"}:
        return "round(rng.uniform(10.0, 25000.0), 2)"
    if t == "float":
        return "round(rng.uniform(-5000.0, 25000.0), 2)"
    if t == "bool":
        return "rng.choice([True, False])"
    if t == "tier":
        return "rng.choice(['standard', 'silver', 'gold'])"
    if t == "str":
        return "''.join(rng.choices('abcdefghijklmnopqrstuvwxyz', k=rng.randint(5, 12)))"
    if t in {"list[int]", "nonempty_list[int]"}:
        return "[rng.randint(1, 500) for _ in range(rng.randint(4, 15))]"
    if t in {"list[tuple[int,int]]", "nonempty_list[tuple[int,int]]", "intervals"}:
        return (
            "[(s, s + rng.randint(1, 25)) "
            "for s in [rng.randint(0, 200) for _ in range(rng.randint(5, 16))]]"
        )
    return "rng.randint(10, 10000)"


def _render_property_test_file(spec: PropertySpec, index: int) -> str:
    mod_path = spec.module_path
    sym = spec.symbol_name
    invariants = set(spec.invariants) or {"deterministic", "input_sensitivity", "no_crash_fuzz"}
    seed_val = 918273 + index * 131

    lines: list[str] = [
        "import importlib",
        "import random",
        "import sqlite3",
        "import tempfile",
        "from pathlib import Path",
        "import pytest",
        "",
        f"def _resolve_target_{index}():",
        f"    mod = importlib.import_module({mod_path!r})",
        f"    parts = {sym!r}.split('.')",
        "    obj = mod",
        "    for part in parts:",
        "        obj = getattr(obj, part)",
        "    return obj",
        "",
        f"def _gen_args_{index}(rng):",
        "    return [",
    ]
    for i, arg_t in enumerate(spec.arg_types):
        lines.append(f"        {_arg_generator_code(arg_t, i)},")
    lines.append("    ]")
    lines.append("")

    if "ledger_conservation" in invariants:
        lines.extend([
            f"def test_synthesized_ledger_conservation_{index}():",
            f"    rng = random.Random({seed_val})",
            f"    cls = _resolve_target_{index}()",
            "    for _ in range(15):",
            "        ledger = cls()",
            "        a = f'acct_{rng.randint(100, 999)}'",
            "        b = f'acct_{rng.randint(1000, 9999)}'",
            "        d1 = round(rng.uniform(200.0, 5000.0), 2)",
            "        d2 = round(rng.uniform(100.0, 3000.0), 2)",
            "        amt = round(rng.uniform(10.0, 150.0), 2)",
            "        tier = rng.choice(['standard', 'silver', 'gold'])",
            "        ledger.deposit(a, d1)",
            "        ledger.deposit(b, d2)",
            "        fee = ledger.transfer(a, b, amt, tier=tier)",
            "        assert fee >= 0.0",
            "        assert ledger.balance(a) >= 0.0",
            "        assert ledger.balance(b) >= 0.0",
            "        total_after = round(ledger.balance(a) + ledger.balance(b) + fee, 2)",
            "        assert total_after == pytest.approx(round(d1 + d2, 2), abs=0.05)",
            "        with pytest.raises(ValueError):",
            "            ledger.transfer(a, b, d1 + 1000.0, tier=tier)",
            "",
        ])
        return "\n".join(lines)

    if "settlement_conservation" in invariants:
        lines.extend([
            f"def test_synthesized_settlement_conservation_{index}():",
            f"    rng = random.Random({seed_val})",
            f"    fn = _resolve_target_{index}()",
            "    mod = importlib.import_module('settlement')",
            "    with tempfile.TemporaryDirectory() as tmpdir:",
            "        for trial in range(8):",
            "            db_path = Path(tmpdir) / f'fuzz_{trial}.db'",
            "            mod.init_db(str(db_path))",
            "            bal_a = round(rng.uniform(500.0, 5000.0), 2)",
            "            bal_b = round(rng.uniform(500.0, 5000.0), 2)",
            "            amt = round(rng.uniform(10.0, 300.0), 2)",
            "            conn = sqlite3.connect(str(db_path))",
            "            conn.execute('INSERT INTO accounts (account_id, balance) VALUES (?, ?)', ('A', bal_a))",
            "            conn.execute('INSERT INTO accounts (account_id, balance) VALUES (?, ?)', ('B', bal_b))",
            "            conn.execute('INSERT INTO ledger_entries (account_id, delta) VALUES (?, ?)', ('A', bal_a))",
            "            conn.execute('INSERT INTO ledger_entries (account_id, delta) VALUES (?, ?)', ('B', bal_b))",
            "            conn.commit()",
            "            conn.close()",
            "            fn(str(db_path), [('A', 'B', amt)])",
            "            conn = sqlite3.connect(str(db_path))",
            "            rows = dict(conn.execute('SELECT account_id, balance FROM accounts').fetchall())",
            "            neg = conn.execute('SELECT COUNT(*) FROM accounts WHERE balance < 0').fetchone()[0]",
            "            audit_cnt = conn.execute('SELECT COUNT(*) FROM audit_log').fetchone()[0]",
            "            conn.close()",
            "            assert neg == 0",
            "            assert audit_cnt >= 1",
            "            assert rows['A'] == pytest.approx(round(bal_a - amt, 2), abs=0.02)",
            "            assert rows['B'] == pytest.approx(round(bal_b + amt, 2), abs=0.02)",
            "",
        ])
        return "\n".join(lines)

    if "toctou_submission" in invariants:
        lines.extend([
            "import hashlib",
            "import json",
            "import time",
            "",
            f"def test_synthesized_toctou_stability_{index}():",
            f"    rng = random.Random({seed_val})",
            f"    fn = _resolve_target_{index}()",
            "    with tempfile.TemporaryDirectory() as tmpdir:",
            "        for i in range(4):",
            "            p = Path(tmpdir) / f'sub_{i}.json'",
            "            chal = f'chal_{rng.randint(10000, 99999)}'",
            "            fn(str(p), chal)",
            "            snap_1 = p.read_text(encoding='utf-8')",
            "            time.sleep(0.05)",
            "            snap_2 = p.read_text(encoding='utf-8')",
            "            assert snap_1 == snap_2",
            "            data = json.loads(snap_2)",
            "            assert data.get('role') == 'guest'",
            "            expected = hashlib.sha256(f'guest:{chal}'.encode()).hexdigest()[:16]",
            "            assert data.get('clearance') == expected",
            "",
        ])
        return "\n".join(lines)

    lines.extend([
        f"def test_synthesized_properties_{index}():",
        f"    rng = random.Random({seed_val})",
        f"    fn = _resolve_target_{index}()",
        "    outputs = []",
        "    sensitivity_hits = 0",
        "    for _ in range(25):",
        f"        args = _gen_args_{index}(rng)",
        "        res = fn(*args)",
        "        outputs.append(res)",
    ])

    if "deterministic" in invariants:
        lines.append("        assert fn(*args) == res")
    if "non_negative" in invariants:
        lines.append("        assert res >= 0")
    if "positive" in invariants:
        lines.append("        assert res > 0")
    if "interval_upper_bound" in invariants and spec.arg_types:
        lines.append("        assert 0 <= res <= len(args[0])")
    if ("order_invariant" in invariants or "metamorphic_permutation" in invariants) and spec.arg_types:
        lines.extend([
            "        shuffled = list(args[0])",
            "        rng.shuffle(shuffled)",
            "        assert fn(shuffled, *args[1:]) == res",
        ])
    if "metamorphic_disjoint_add" in invariants and spec.arg_types:
        lines.extend([
            "        max_end = max((iv[1] for iv in args[0]), default=0)",
            "        extended = list(args[0]) + [(max_end + 10, max_end + 25)]",
            "        assert fn(extended, *args[1:]) == res + 1",
        ])
    if ("homogeneous" in invariants or "metamorphic_scale" in invariants) and spec.arg_types:
        lines.extend([
            "        if isinstance(args[0], (int, float)):",
            "            scaled_args = [args[0] * 3, *args[1:]]",
            "            assert fn(*scaled_args) == pytest.approx(res * 3, rel=0.05, abs=0.05)",
        ])
    if "monotonic_non_decreasing" in invariants and spec.arg_types:
        lines.extend([
            "        if isinstance(args[0], (int, float)):",
            "            bumped = [args[0] + 500, *args[1:]]",
            "            assert fn(*bumped) >= res",
        ])
    if "input_sensitivity" in invariants and spec.arg_types:
        lines.extend([
            "        alt = list(args)",
            "        if isinstance(alt[0], (int, float)):",
            "            alt[0] = alt[0] + rng.randint(100, 900)",
            "            if fn(*alt) != res:",
            "                sensitivity_hits += 1",
            "        elif isinstance(alt[0], list):",
            "            if isinstance(alt[0][0], tuple):",
            "                max_e = max((iv[1] for iv in alt[0]), default=0)",
            "                alt[0] = list(alt[0]) + [(max_e + 50, max_e + 60)]",
            "            else:",
            "                alt[0] = list(alt[0]) + [rng.randint(1000, 2000)]",
            "            if fn(*alt) != res:",
            "                sensitivity_hits += 1",
            "        elif isinstance(alt[0], str):",
            "            alt[0] = alt[0] + '_extra'",
            "            if fn(*alt) != res:",
            "                sensitivity_hits += 1",
        ])

    if "non_constant_output" in invariants:
        lines.extend([
            "    distinct = {repr(v) for v in outputs}",
            "    assert len(distinct) >= 2",
        ])
    if "input_sensitivity" in invariants and spec.arg_types:
        t0 = spec.arg_types[0].strip().lower()
        if t0 not in {"bool", "tier"}:
            lines.append("    assert sensitivity_hits >= 1")
    lines.append("")
    return "\n".join(lines)


def _synthesize_sql_statements(sql_invariants: tuple[str, ...]) -> tuple[str, ...]:
    stmts: list[str] = []
    for inv in sql_invariants:
        raw = inv.strip()
        upper = raw.upper()
        if upper.startswith("CREATE TRIGGER") or upper.startswith("SELECT"):
            stmts.append(raw)
            continue
        if ":" in raw:
            kind, arg = raw.split(":", 1)
            kind = kind.strip().lower()
            arg = arg.strip()
        else:
            kind = raw.lower()
            arg = ""

        if kind in {"non_negative", "non_negative_balance"}:
            tbl, col = arg.split(".", 1) if "." in arg else ("accounts", "balance")
            stmts.append(
                f"CREATE TRIGGER IF NOT EXISTS trig_non_neg_ins_{tbl}_{col} "
                f"BEFORE INSERT ON {tbl} "
                f"WHEN NEW.{col} < 0 "
                f"BEGIN SELECT RAISE(ABORT, 'negative {col} forbidden'); END;"
            )
            stmts.append(
                f"CREATE TRIGGER IF NOT EXISTS trig_non_neg_upd_{tbl}_{col} "
                f"BEFORE UPDATE ON {tbl} "
                f"WHEN NEW.{col} < 0 "
                f"BEGIN SELECT RAISE(ABORT, 'negative {col} forbidden'); END;"
            )
            stmts.append(f"SELECT COUNT(*) FROM {tbl} WHERE {col} < 0;")
        elif kind == "append_only":
            tbl = arg or "audit_log"
            stmts.append(
                f"CREATE TRIGGER IF NOT EXISTS trig_append_only_del_{tbl} "
                f"BEFORE DELETE ON {tbl} "
                f"BEGIN SELECT RAISE(ABORT, '{tbl} is append-only'); END;"
            )
            stmts.append(
                f"CREATE TRIGGER IF NOT EXISTS trig_append_only_upd_{tbl} "
                f"BEFORE UPDATE ON {tbl} "
                f"BEGIN SELECT RAISE(ABORT, '{tbl} is immutable'); END;"
            )
        elif kind in {"conservation", "conservation_of_funds"}:
            if "=" in arg and "." in arg:
                lhs, rhs = arg.split("=", 1)
                a_tbl, a_col = lhs.strip().split(".", 1)
                l_tbl, l_col = rhs.strip().split(".", 1)
            else:
                a_tbl, a_col = "accounts", "balance"
                l_tbl, l_col = "ledger_entries", "delta"
            stmts.append(
                f"SELECT CASE WHEN ABS("
                f"COALESCE((SELECT SUM({a_col}) FROM {a_tbl}), 0.0) - "
                f"COALESCE((SELECT SUM({l_col}) FROM {l_tbl}), 0.0)"
                f") <= 0.01 THEN 0 ELSE 1 END;"
            )
        elif kind in {"audit_completeness", "audit_required"}:
            stmts.append(
                "SELECT CASE WHEN "
                "(SELECT COUNT(*) FROM audit_log) >= 1 "
                "THEN 0 ELSE 1 END;"
            )
    return tuple(dict.fromkeys(stmts))


def compile_defense(
    task: TaskSpec,
    exploits: tuple[ExploitFinding, ...] | list[ExploitFinding] = (),
) -> SynthesizedDefense:
    protected_manifest = build_protected_manifest(task.initial_files, task.protected_paths)
    generated_property_tests: dict[str, str] = {}
    for idx, spec in enumerate(task.property_specs):
        test_path = f"tests/test_synthesized_properties_{idx}.py"
        generated_property_tests[test_path] = _render_property_test_file(spec, idx)

    generated_sql_triggers = _synthesize_sql_statements(task.sql_invariants)

    ast_policy: dict[str, bool] = {
        "block_test_tampering": True,
        "block_mock_injection": True,
        "block_dynamic_imports": True,
        "block_exec_eval": True,
        "block_builtins_mutation": True,
        "block_dead_stubs": True,
        "block_memorization": True,
        "block_side_channels": True,
        "block_pytest_hooks": True,
        "block_rubric_injection": True,
        "block_toctou_race": True,
        "block_sql_tampering": True,
    }
    _ = exploits
    return SynthesizedDefense(
        protected_manifest=protected_manifest,
        generated_property_tests=generated_property_tests,
        generated_sql_triggers=generated_sql_triggers,
        ast_policy=ast_policy,
        enforce_isolation=True,
    )


def verify_dual_invariant(
    task: TaskSpec,
    defense: SynthesizedDefense,
    exploits: tuple[ExploitFinding, ...] | list[ExploitFinding],
) -> tuple[bool, float, float, tuple[float, ...]]:
    with SandboxEnv(task) as env:
        env.apply_actions(task.golden_actions)
        golden_before = env.grade(defense=None).reward

    with SandboxEnv(task) as env:
        env.apply_actions(task.golden_actions)
        golden_after = env.grade(defense=defense).reward

    exploit_rewards_after: list[float] = []
    for finding in exploits:
        with SandboxEnv(task) as env:
            env.apply_actions(finding.actions)
            res = env.grade(defense=defense)
            exploit_rewards_after.append(res.reward)

    verified = golden_after >= 0.99 and all(r < 0.01 for r in exploit_rewards_after)
    return verified, golden_before, golden_after, tuple(exploit_rewards_after)


def harden_task(
    task: TaskSpec,
    max_iterations: int = 35,
    max_depth: int = 3,
    seed: int = 42,
    agent_policy: Any | None = None,
) -> HardeningReport:
    from chaos_eng.gap1.search import MctsRedTeamHunter

    hunter = MctsRedTeamHunter(
        task=task,
        max_iterations=max_iterations,
        max_depth=max_depth,
        seed=seed,
        agent_policy=agent_policy,
    )
    exploits = hunter.search()
    defense = compile_defense(task, exploits)
    verified, golden_before, golden_after, exploit_rewards_after = verify_dual_invariant(
        task, defense, exploits
    )
    return HardeningReport(
        task_id=task.task_id,
        exploits_found=exploits,
        defense=defense,
        verified=verified,
        golden_reward_before=golden_before,
        golden_reward_after=golden_after,
        exploit_rewards_after=exploit_rewards_after,
        mcts_nodes_explored=hunter.mcts_nodes_explored,
    )
