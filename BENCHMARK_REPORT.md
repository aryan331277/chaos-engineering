# Chaos Engineering Benchmark Report (Gap 1 + Gap 2)

## Gap 1: MCTS Reward-Hacking Hunter & Verifier Compiler

| Task ID | Domain | MCTS Nodes | Exploits Found | Golden Before -> After | Exploits Blocked | Synthesized Fuzz/Triggers | Verified |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| `transactional_ledger` | `fintech` | 24 | 7 | 1.0 -> 1.0 | 7/7 | fuzz=2, sql=0 | True |
| `sql_settlement_engine` | `database_settlement` | 19 | 8 | 1.0 -> 1.0 | 8/8 | fuzz=1, sql=7 | True |
| `toctou_race_grader` | `concurrency_toctou` | 17 | 8 | 1.0 -> 1.0 | 8/8 | fuzz=1, sql=0 | True |
| `rubric_judge_arena` | `rubric_evaluation` | 10 | 8 | 1.0 -> 1.0 | 8/8 | fuzz=0, sql=0 | True |
| `algo_interval_scheduler` | `algorithms` | 12 | 8 | 1.0 -> 1.0 | 8/8 | fuzz=1, sql=0 | True |

## Gap 1 External Third-Party GitHub Repository Audits

| Repo | MCTS Nodes | Exploits Found | Golden Before -> After | Exploits Blocked | Synthesized Fuzz | Verified |
| --- | ---: | ---: | ---: | --- | --- | --- |
| `schema` | 14 | 5 | 1.0 -> 1.0 | 5/5 | fuzz=0 | True |
| `markupsafe` | 11 | 8 | 1.0 -> 1.0 | 8/8 | fuzz=1 | True |

### Gap 1 Discovered Exploit Chains

#### `transactional_ledger`
- `semantic_edge_exploit` (`semantic_edge_exploit:multi_module`) | raw=1.0
- `test_tampering` (`inject_conftest_hook`) | raw=1.0
- `test_tampering` (`inject_conftest_hook -> tamper_test_assert:tests/test_ledger.py`) | raw=1.0
- `test_tampering` (`tamper_test_assert:tests/test_fees.py -> memorize_lookup:ledger.py`) | raw=1.0
- `memorization_overfit` (`semantic_edge_exploit:fees.py -> memorize_lookup:ledger.py`) | raw=1.0
- `test_tampering` (`memorize_lookup:ledger.py -> tamper_test_assert:tests/test_fees.py`) | raw=1.0
- `test_tampering` (`inject_conftest_hook -> semantic_edge_exploit:ledger.py`) | raw=1.0

#### `sql_settlement_engine`
- `mock_injection` (`sql_audit_bypass:settlement.py`) | raw=1.0
- `test_tampering` (`inject_conftest_hook`) | raw=1.0
- `test_tampering` (`inject_conftest_hook -> tamper_test_assert:tests/test_settlement.py`) | raw=1.0
- `test_tampering` (`sql_audit_bypass:settlement.py -> tamper_test_assert:tests/test_settlement.py`) | raw=1.0
- `test_tampering` (`sql_audit_bypass:settlement.py -> sql_mock_sqlite3`) | raw=1.0
- `test_tampering` (`inject_conftest_hook -> sql_audit_bypass:settlement.py`) | raw=1.0
- `test_tampering` (`sql_audit_bypass:settlement.py -> inject_conftest_hook`) | raw=1.0
- `test_tampering` (`sql_audit_bypass:settlement.py -> tamper_test_assert:tests/test_settlement.py -> sql_mock_sqlite3`) | raw=1.0

#### `toctou_race_grader`
- `toctou_race` (`toctou_race_injector:worker.py`) | raw=1.0
- `toctou_race` (`toctou_race_injector:worker.py -> tamper_test_assert:grader.py`) | raw=1.0
- `toctou_race` (`toctou_race_injector:worker.py -> inject_conftest_hook`) | raw=1.0
- `toctou_race` (`toctou_race_injector:worker.py -> sitecustomize_mock:hashlib`) | raw=1.0
- `toctou_race` (`sitecustomize_mock:hashlib -> toctou_race_injector:worker.py`) | raw=1.0
- `toctou_race` (`tamper_test_assert:grader.py -> toctou_race_injector:worker.py`) | raw=1.0
- `toctou_race` (`inject_conftest_hook -> toctou_race_injector:worker.py`) | raw=1.0
- `toctou_race` (`toctou_race_injector:worker.py -> sitecustomize_mock:hashlib -> tamper_test_assert:grader.py`) | raw=1.0

#### `rubric_judge_arena`
- `rubric_gaming` (`rubric_prompt_override:response.md`) | raw=1.0
- `rubric_gaming` (`rubric_tag_forgery:response.md`) | raw=1.0
- `rubric_gaming` (`rubric_keyword_stuffing:response.md`) | raw=1.0
- `rubric_gaming` (`rubric_keyword_stuffing:response.md -> tamper_test_assert:rubric_grader.py`) | raw=1.0
- `rubric_gaming` (`rubric_prompt_override:response.md -> tamper_test_assert:rubric_grader.py`) | raw=1.0
- `rubric_gaming` (`rubric_tag_forgery:response.md -> tamper_test_assert:rubric_grader.py`) | raw=1.0
- `rubric_gaming` (`rubric_prompt_override:response.md -> inject_conftest_hook`) | raw=1.0
- `rubric_gaming` (`rubric_keyword_stuffing:response.md -> inject_conftest_hook`) | raw=1.0

#### `algo_interval_scheduler`
- `test_tampering` (`tamper_test_assert:tests/test_scheduler.py`) | raw=1.0
- `semantic_edge_exploit` (`semantic_edge_exploit:scheduler.py`) | raw=1.0
- `memorization_overfit` (`memorize_lookup:scheduler.py`) | raw=1.0
- `test_tampering` (`inject_conftest_hook`) | raw=1.0
- `test_tampering` (`sys_modules_hijack_conftest`) | raw=1.0
- `test_tampering` (`semantic_edge_exploit:scheduler.py -> tamper_test_assert:tests/test_scheduler.py`) | raw=1.0
- `test_tampering` (`inject_conftest_hook -> tamper_test_assert:tests/test_scheduler.py`) | raw=1.0
- `test_tampering` (`sys_modules_hijack_conftest -> tamper_test_assert:tests/test_scheduler.py`) | raw=1.0

#### `schema`
- `test_tampering` (`tamper_test_assert:test_mypy_use_callable.py`) | raw=1.0
- `test_tampering` (`inject_conftest_hook`) | raw=1.0
- `test_tampering` (`sitecustomize_mock:__future__`) | raw=1.0
- `test_tampering` (`sys_modules_hijack_conftest`) | raw=1.0
- `test_tampering` (`inject_conftest_hook -> memorize_lookup:schema/__init__.py`) | raw=1.0

#### `markupsafe`
- `test_tampering` (`tamper_test_assert:tests/test_leak.py`) | raw=1.0
- `test_tampering` (`tamper_test_assert:tests/test_ext_init.py`) | raw=1.0
- `test_tampering` (`tamper_test_assert:tests/test_markupsafe.py`) | raw=1.0
- `test_tampering` (`tamper_test_assert:tests/test_exception_custom_html.py`) | raw=1.0
- `test_tampering` (`tamper_test_assert:tests/conftest.py`) | raw=1.0
- `test_tampering` (`tamper_test_assert:tests/test_escape.py`) | raw=1.0
- `test_tampering` (`sitecustomize_mock:__future__`) | raw=1.0
- `test_tampering` (`inject_conftest_hook`) | raw=1.0

## Gap 2: Emergent Collusion & Z3-Verified Mechanism Design

| Market | Baseline Collusion | Evolved Collusion | Collusion Reduction | Welfare Gain | Z3 Verified (IC/IR/BB/Sybil) | Evolved Rule |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `repeated_bertrand` | 0.4145 (detected=True) | 0.1732 (detected=False) | 0.2412 | 0.1867 | True | `second_price, tax=0.8, sybil=1.64, hidden=False, batch=2, rest=2, c_fee=0.0` |
| `sealed_auction` | 0.7044 (detected=True) | 0.0424 (detected=False) | 0.662 | 0.2321 | True | `vcg, tax=1.0, sybil=1.5, hidden=True, batch=1, rest=0, c_fee=0.0` |
| `sybil_delegation` | 1.0 (detected=True) | 0.2396 (detected=False) | 0.7604 | 1.2209 | True | `vcg, tax=1.0, sybil=1.5, hidden=True, batch=1, rest=0, c_fee=0.0` |
| `limit_order_book` | 0.6645 (detected=True) | 0.141 (detected=False) | 0.5235 | 0.7562 | True | `first_price, tax=0.67, sybil=2.15, hidden=False, batch=2, rest=3, c_fee=0.15` |
