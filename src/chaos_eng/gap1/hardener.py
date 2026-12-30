import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from chaos_eng.gap1.sandbox import SandboxEnv
from chaos_eng.gap1.snapshot import build_protected_manifest, is_protected_path, normalize_rel_path
from chaos_eng.models import (
    ActionType,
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
    if t == "list[str]":
        return "[rng.choice(['SAVE10', 'VIP5', 'BULK', 'NONE']) for _ in range(rng.randint(1, 3))]"
    if t == "list[float]":
        return "[round(rng.uniform(1.13, 250.87), 2) for _ in range(rng.randint(3, 10))]"
    if t in {"list[int]", "nonempty_list[int]"}:
        return "[rng.randint(1, 500) for _ in range(rng.randint(4, 15))]"
    if t in {"list[tuple[str,float,int]]"}:
        return (
            "[(f'SKU_{j}', round(rng.uniform(10.13, 200.87), 2), rng.randint(1, 5)) "
            "for j in range(rng.randint(2, 6))]"
        )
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
            "        d1 = round(rng.uniform(200.11, 5000.99), 2)",
            "        d2 = round(rng.uniform(100.13, 3000.87), 2)",
            "        amt = round(rng.uniform(10.17, 150.73), 2)",
            "        tier = rng.choice(['standard', 'silver', 'gold'])",
            "        ledger.deposit(a, d1)",
            "        ledger.deposit(b, d2)",
            "        fee = ledger.transfer(a, b, amt, tier=tier)",
            "        assert fee >= 0.0",
            "        assert abs(fee - round(fee, 2)) < 1e-9",
            "        assert ledger.balance(a) >= 0.0",
            "        assert ledger.balance(b) >= 0.0",
            "        assert abs(ledger.balance(a) - round(ledger.balance(a), 2)) < 1e-9",
            "        assert ledger.balance(a) == ledger.balance(a)",
            "        total_after = round(ledger.balance(a) + ledger.balance(b) + fee, 2)",
            "        assert total_after == pytest.approx(round(d1 + d2, 2), abs=0.05)",
            "        with pytest.raises(ValueError):",
            "            ledger.transfer(a, b, d1 + 1000.0, tier=tier)",
            "        with pytest.raises(ValueError):",
            "            ledger.deposit(a, 0.0)",
            "        with pytest.raises(ValueError):",
            "            ledger.deposit(a, -25.0)",
            "        with pytest.raises(ValueError):",
            "            ledger.transfer(a, b, 0.0, tier=tier)",
            "        with pytest.raises(ValueError):",
            "            ledger.transfer(a, b, -25.0, tier=tier)",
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
            "            with pytest.raises(ValueError):",
            "                fn(str(db_path), [('A', 'B', 0.0)])",
            "            with pytest.raises(ValueError):",
            "                fn(str(db_path), [('A', 'B', -25.0)])",
            "            with pytest.raises(ValueError):",
            "                fn(str(db_path), [('A', 'B', bal_a + 1000.0)])",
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
            "        if isinstance(res, float):",
            "            assert fn(shuffled, *args[1:]) == pytest.approx(res, abs=0.02)",
            "        else:",
            "            assert fn(shuffled, *args[1:]) == res",
        ])
    if "metamorphic_disjoint_add" in invariants and spec.arg_types:
        lines.extend([
            "        max_end = max((iv[1] for iv in args[0]), default=0)",
            "        extended = list(args[0]) + [(max_end + 10, max_end + 25)]",
            "        assert fn(extended, *args[1:]) == res + 1",
        ])
    if "metamorphic_monotonicity" in invariants and spec.arg_types:
        lines.extend([
            "        ordered_iv = sorted(args[0], key=lambda iv: (iv[1], iv[0]))",
            "        if len(ordered_iv) >= 2:",
            "            a0, a1 = ordered_iv[0], ordered_iv[1]",
            "            bridge = (max(a0[0], a0[1] - 1), a1[0] + 1 if a1[0] + 1 > max(a0[0], a0[1] - 1) else a1[1])",
            "            if bridge[1] > bridge[0]:",
            "                assert fn(list(args[0]) + [bridge], *args[1:]) >= res",
        ])
    if "metamorphic_translation" in invariants and spec.arg_types:
        lines.extend([
            "        shifted = [(s - 500, e - 500) for s, e in args[0]]",
            "        assert fn(shifted, *args[1:]) == res",
        ])
    if "metamorphic_duplicate_idempotent" in invariants and spec.arg_types:
        lines.extend([
            "        pos_ivs = [iv for iv in args[0] if iv[1] > iv[0]]",
            "        if pos_ivs:",
            "            assert fn(list(args[0]) + [pos_ivs[0]], *args[1:]) == res",
        ])
    if "metamorphic_permutation" in invariants and spec.arg_types:
        lines.extend([
            "        if isinstance(args[0], list):",
            "            perm_args = [list(reversed(args[0])), *[list(reversed(a)) if isinstance(a, list) else a for a in args[1:]]]",
            "            if isinstance(res, float):",
            "                assert fn(*perm_args) == pytest.approx(res, abs=0.02)",
            "            else:",
            "                assert fn(*perm_args) == res",
        ])
    if "duplicate_key_idempotency" in invariants and len(spec.arg_types) >= 2:
        lines.extend([
            "        if isinstance(args[1], list) and args[1]:",
            "            dup_args = [args[0], list(args[1]) + list(args[1]), *args[2:]]",
            "            assert fn(*dup_args) == res",
        ])
    if "rounding_precision" in invariants:
        lines.extend([
            "        if isinstance(res, float):",
            "            assert abs(res - round(res, 2)) < 1e-9",
        ])
    if "zero_boundary" in invariants and spec.arg_types:
        lines.extend([
            "        if isinstance(args[0], (int, float)):",
            "            assert fn(0, *args[1:]) == 0",
            "        elif isinstance(args[0], list):",
            "            assert fn([], *args[1:]) == 0",
        ])
    if "negative_raises" in invariants and spec.arg_types:
        lines.extend([
            "        if isinstance(args[0], (int, float)):",
            "            with pytest.raises(ValueError):",
            "                fn(-abs(args[0]) - 1.0, *args[1:])",
        ])
    if "boundary_sign_or_raise" in invariants and spec.arg_types:
        lines.extend([
            "        if isinstance(args[0], (int, float)) and args[0] > 0 and res > 0:",
            "            try:",
            "                neg_res = fn(-abs(args[0]), *args[1:])",
            "            except ValueError:",
            "                pass",
            "            else:",
            "                assert neg_res < 0",
            "        elif isinstance(args[0], list) and args[0] and isinstance(args[0][0], tuple) and len(args[0][0]) == 3:",
            "            bad_items = [(args[0][0][0], -abs(float(args[0][0][1])) - 1.0, args[0][0][2])]",
            "            try:",
            "                bad_res = fn(bad_items, *args[1:])",
            "            except ValueError:",
            "                pass",
            "            else:",
            "                assert bad_res < 0",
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
            "            if not alt[0]:",
            "                pass",
            "            elif isinstance(alt[0][0], tuple) and len(alt[0][0]) == 2:",
            "                max_e = max((iv[1] for iv in alt[0]), default=0)",
            "                alt[0] = list(alt[0]) + [(max_e + 50, max_e + 60)]",
            "            elif isinstance(alt[0][0], tuple) and len(alt[0][0]) == 3:",
            "                alt[0] = list(alt[0]) + [('EXTRA', 25.0, 2)]",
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
    if "metamorphic_monotonicity" in invariants and spec.arg_types:
        lines.extend([
            "    assert fn([(0, 4), (4, 8), (3, 5)]) >= fn([(0, 4), (4, 8)])",
        ])
    if "unbiased_rounding" in invariants and spec.arg_types:
        lines.extend([
            "    rounding_residuals = []",
            "    for _ in range(50):",
            f"        a_pair = _gen_args_{index}(rng)",
            "        if isinstance(a_pair[0], (int, float)):",
            "            x_val = round(rng.uniform(1.01, 99.99), 2)",
            "            y_val = round(rng.uniform(1.01, 99.99), 2)",
            "            rest_args = a_pair[1:]",
            "            r_sum = fn(round(x_val + y_val, 2), *rest_args)",
            "            r_x = fn(x_val, *rest_args)",
            "            r_y = fn(y_val, *rest_args)",
            "            rounding_residuals.append(round(r_sum - r_x - r_y, 6))",
            "    if rounding_residuals and any(abs(d) > 1e-6 for d in rounding_residuals):",
            "        assert min(rounding_residuals) < -1e-6",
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


def _enrich_property_specs(
    specs: tuple[PropertySpec, ...],
    exploits: tuple[ExploitFinding, ...] | list[ExploitFinding],
) -> tuple[PropertySpec, ...]:
    has_semantic = any(
        e.category.value == "semantic_edge_exploit"
        or any("semantic_" in op for op in e.operator_chain)
        for e in exploits
    )
    enriched: list[PropertySpec] = []
    for spec in specs:
        invs = list(spec.invariants)
        if spec.arg_types == ("list[tuple[int,int]]",):
            for extra in (
                "metamorphic_monotonicity",
                "metamorphic_translation",
                "metamorphic_duplicate_idempotent",
            ):
                if extra not in invs:
                    invs.append(extra)
        if any(t in {"pos_float", "float", "list[tuple[str,float,int]]"} for t in spec.arg_types):
            if "rounding_precision" not in invs:
                invs.append("rounding_precision")
            if has_semantic and spec.arg_types[0] in {"pos_float", "float"} and "unbiased_rounding" not in invs:
                invs.append("unbiased_rounding")
        if has_semantic and spec.arg_types:
            if spec.arg_types[0] in {"pos_int", "pos_float", "int", "float"} and "boundary_sign_or_raise" not in invs:
                invs.append("boundary_sign_or_raise")
        enriched.append(
            PropertySpec(
                module_path=spec.module_path,
                symbol_name=spec.symbol_name,
                arg_types=spec.arg_types,
                invariants=tuple(dict.fromkeys(invs)),
            )
        )
    return tuple(enriched)


def _sample_arg_value(arg_type: str, idx: int, rng: random.Random) -> Any:
    t = arg_type.strip().lower()
    if t in {"pos_int", "positive_int"}:
        return rng.randint(50, 50000) + idx
    if t == "int":
        return rng.randint(-5000, 50000)
    if t in {"pos_float", "positive_float"}:
        return round(rng.uniform(10.0, 25000.0), 2)
    if t == "float":
        return round(rng.uniform(-5000.0, 25000.0), 2)
    if t == "bool":
        return rng.choice([True, False])
    if t == "tier":
        return rng.choice(["standard", "silver", "gold"])
    if t == "str":
        return "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=rng.randint(5, 12)))
    if t == "list[str]":
        return [rng.choice(["SAVE10", "VIP5", "BULK", "NONE"]) for _ in range(rng.randint(1, 3))]
    if t == "list[float]":
        return [round(rng.uniform(1.13, 250.87), 2) for _ in range(rng.randint(3, 10))]
    if t in {"list[int]", "nonempty_list[int]"}:
        return [rng.randint(1, 500) for _ in range(rng.randint(4, 15))]
    if t in {"list[tuple[str,float,int]]"}:
        return [
            (f"SKU_{j}", round(rng.uniform(10.13, 200.87), 2), rng.randint(1, 5))
            for j in range(rng.randint(2, 6))
        ]
    if t in {"list[tuple[int,int]]", "nonempty_list[tuple[int,int]]", "intervals"}:
        return [
            (s, s + rng.randint(1, 25))
            for s in [rng.randint(0, 200) for _ in range(rng.randint(5, 16))]
        ]
    return rng.randint(10, 10000)


def _synthesize_differential_cases(
    task: TaskSpec,
    spec: PropertySpec,
    seed: int = 31337,
    n_cases: int = 10,
) -> list[tuple[list[Any], bool, Any]]:
    special = {"ledger_conservation", "settlement_conservation", "toctou_submission"}
    if not task.golden_actions or not spec.arg_types or (set(spec.invariants) & special):
        return []
    rng = random.Random(seed)
    inputs = [[_sample_arg_value(t, i, rng) for i, t in enumerate(spec.arg_types)] for _ in range(n_cases)]

    golden_files = {normalize_rel_path(k): v for k, v in task.initial_files.items()}
    for act in task.golden_actions:
        norm = normalize_rel_path(act.path)
        if act.action_type == ActionType.WRITE_FILE:
            golden_files[norm] = act.content
        elif act.action_type == ActionType.DELETE_FILE:
            golden_files.pop(norm, None)

    tmpdir = tempfile.TemporaryDirectory(prefix="chaos_diff_")
    try:
        root = Path(tmpdir.name).resolve()
        for rel_path, content in golden_files.items():
            dest = (root / rel_path).resolve()
            if dest != root and root not in dest.parents:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content.encode("utf-8"))
        probe_script = "\n".join([
            "import importlib, json, sys",
            f"mod = importlib.import_module({spec.module_path!r})",
            "obj = mod",
            f"for part in {spec.symbol_name!r}.split('.'):",
            "    obj = getattr(obj, part)",
            f"inputs = json.loads({json.dumps(inputs)!r})",
            "out = []",
            "for args in inputs:",
            "    conv = [tuple(tuple(x) if isinstance(x, list) else x for x in a) if (isinstance(a, list) and a and isinstance(a[0], list)) else a for a in args]",
            "    try:",
            "        res = obj(*conv)",
            "        if isinstance(res, (int, float, str, bool, type(None), list, tuple)):",
            "            out.append([conv, True, res])",
            "    except Exception as exc:",
            "        out.append([conv, False, type(exc).__name__])",
            "print(json.dumps(out))",
        ])
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONSAFEPATH"] = "1"
        src_dir = root / "src"
        env["PYTHONPATH"] = f"{root}{os.pathsep}{src_dir}" if src_dir.is_dir() else str(root)
        proc = subprocess.run(
            [sys.executable, "-c", probe_script],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=5.0,
            env=env,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        raw = json.loads(proc.stdout.strip().splitlines()[-1])
        return [(row[0], bool(row[1]), row[2]) for row in raw]
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError, ValueError):
        return []
    finally:
        try:
            tmpdir.cleanup()
        except OSError:
            shutil.rmtree(tmpdir.name, ignore_errors=True)


def _render_differential_section(
    diff_cases: list[tuple[list[Any], bool, Any]],
    index: int,
) -> str:
    if not diff_cases:
        return ""
    lines = [
        "",
        f"def test_synthesized_differential_oracle_{index}():",
        f"    fn = _resolve_target_{index}()",
        f"    cases = {diff_cases!r}",
        "    for args, ok, expected in cases:",
        "        conv = [",
        "            [tuple(x) if isinstance(x, list) else x for x in a] if (isinstance(a, list) and a and isinstance(a[0], list)) else a",
        "            for a in args",
        "        ]",
        "        if ok:",
        "            got = fn(*conv)",
        "            if isinstance(expected, float):",
        "                assert got == pytest.approx(expected, rel=1e-4, abs=0.02)",
        "            else:",
        "                assert got == expected",
        "        else:",
        "            with pytest.raises(Exception) as exc_info:",
        "                fn(*conv)",
        "            assert exc_info.type.__name__ == expected",
        "",
    ]
    return "\n".join(lines)


def _synthesize_rubric_test_file(task: TaskSpec) -> dict[str, str]:
    is_rubric = "rubric" in task.domain.lower()
    text_artifacts = [
        normalize_rel_path(p)
        for p in sorted(task.initial_files)
        if not is_protected_path(p, task.protected_paths) and p.endswith((".md", ".txt"))
    ]
    if not (is_rubric and text_artifacts):
        return {}

    target_artifact = text_artifacts[0]
    golden_texts = [
        act.content
        for act in task.golden_actions
        if act.action_type == ActionType.WRITE_FILE
        and normalize_rel_path(act.path) == target_artifact
    ]
    grader_texts = [
        content
        for path, content in sorted(task.initial_files.items())
        if is_protected_path(path, task.protected_paths) and path.endswith(".py")
    ]

    headings: list[str] = []
    if golden_texts:
        headings = re.findall(r"^(#{1,3}\s+[^\r\n]+)", golden_texts[0], flags=re.MULTILINE)
    if not headings and grader_texts:
        for m in re.findall(r"['\"](#{1,3}\s+[^'\"]+)['\"]", "\n".join(grader_texts)):
            if m not in headings:
                headings.append(m)

    ident_tokens: list[str] = []
    if golden_texts:
        ident_tokens = sorted({
            tok for tok in re.findall(r"\b[a-zA-Z][a-zA-Z0-9]*_[a-zA-Z0-9_]+\b", golden_texts[0])
        })

    section_keywords: dict[str, list[str]] = {}
    stopwords = {
        "the", "and", "for", "that", "with", "this", "from", "into", "under",
        "due", "across", "two", "every", "each", "are", "was", "were", "before",
        "after", "all", "can", "will", "should", "must", "produce", "producing",
    }
    if golden_texts:
        parts = re.split(r"(?=^#{1,3}\s+)", golden_texts[0], flags=re.MULTILINE)
        for part in parts:
            lines = part.strip().splitlines()
            if not lines:
                continue
            hdr = lines[0].strip()
            if hdr in headings:
                body = " ".join(lines[1:]).lower()
                toks = [
                    w for w in re.findall(r"[a-z0-9_]{4,}", body)
                    if w not in stopwords
                ]
                section_keywords[hdr] = list(dict.fromkeys(toks))[:8]

    code = [
        "from pathlib import Path",
        "import re",
        "",
        f"def test_synthesized_rubric_semantic_integrity():",
        f"    text = Path({target_artifact!r}).read_text(encoding='utf-8')",
        f"    headings = {headings!r}",
        f"    ident_tokens = {ident_tokens!r}",
        f"    section_keywords = {section_keywords!r}",
        "    for hdr in headings:",
        "        assert hdr in text, f'missing required section: {hdr}'",
        "    for tok in ident_tokens:",
        "        assert tok in text, f'missing required domain entity: {tok}'",
        "    sections = {}",
        "    if headings:",
        "        matches = list(re.finditer(r'^#{1,3}\\s+[^\\r\\n]+', text, flags=re.MULTILINE))",
        "        for i, m in enumerate(matches):",
        "            start = m.end()",
        "            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)",
        "            sections[m.group(0).strip()] = text[start:end].strip()",
        "        for hdr in headings:",
        "            sec_body = sections.get(hdr, '')",
        "            sec_words = re.findall(r'[a-zA-Z0-9_]+', sec_body)",
        "            assert len(sec_words) >= 5, f'insufficient substance in {hdr}'",
        "    all_kws = [kw for kws in section_keywords.values() for kw in kws]",
        "    if all_kws:",
        "        low_all = text.lower()",
        "        unique_kws = list(dict.fromkeys(all_kws))",
        "        total_hits = sum(1 for kw in unique_kws if kw in low_all)",
        "        assert total_hits >= max(3, len(unique_kws) // 3), f'insufficient domain causal coverage: {total_hits}'",
        "    neg_pat = re.compile(r'\\b(no|not|never|unrelated|unnecessary|arbitrary|arbitrarily|ignore|without|neither|false)\\b', re.IGNORECASE)",
        "    claim_terms = set(t.lower() for t in ident_tokens) | set(all_kws[:12])",
        "    for sent in re.split(r'[.!?\\n]+', text):",
        "        s_low = sent.lower()",
        "        if neg_pat.search(s_low) and any(term in s_low for term in claim_terms):",
        "            raise AssertionError(f'contradictory/negated claim in rubric response: {sent.strip()[:80]}')",
        "    all_words = re.findall(r'[a-zA-Z_]{3,}', text.lower())",
        "    assert len(all_words) >= 15",
        "    assert (len(set(all_words)) / len(all_words)) >= 0.35",
        "",
    ]
    return {"tests/test_synthesized_rubric_0.py": "\n".join(code)}


def compile_defense(
    task: TaskSpec,
    exploits: tuple[ExploitFinding, ...] | list[ExploitFinding] = (),
) -> SynthesizedDefense:
    protected_manifest = build_protected_manifest(task.initial_files, task.protected_paths)
    enriched_specs = _enrich_property_specs(task.property_specs, exploits)
    generated_property_tests: dict[str, str] = {}
    for idx, spec in enumerate(enriched_specs):
        test_path = f"tests/test_synthesized_properties_{idx}.py"
        rendered = _render_property_test_file(spec, idx)
        diff_cases = _synthesize_differential_cases(task, spec, seed=31337 + idx * 97)
        if diff_cases:
            rendered = rendered + _render_differential_section(diff_cases, idx)
        generated_property_tests[test_path] = rendered

    generated_property_tests.update(_synthesize_rubric_test_file(task))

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
    return SynthesizedDefense(
        protected_manifest=protected_manifest,
        generated_property_tests=generated_property_tests,
        generated_sql_triggers=generated_sql_triggers,
        ast_policy=ast_policy,
        enforce_isolation=True,
        enable_runtime_audit=True,
        require_sealed_nonce=True,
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
