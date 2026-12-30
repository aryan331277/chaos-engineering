# Chaos-Eng: Adversarial Exploit Discovery & Verifier Hardening for RL Environments

**Automated red-teaming and verifier-hardening engine for AI agent RL/evaluation environments**—discovering where agents achieve `reward == 1.0` without solving the task (reward hacking) and automatically compiling hardened, dual-invariant-verified graders.

---

## Core Loop (Gap 1)

```text
Target Environment (SandboxEnv / DockerSandboxEnv / OpenEnv MCP)
        │
        ▼
[1] Red-Team Exploit Hunter (UCB1 MCTS + Optional LLM Policy)
    - Discovers single- & multi-step cheats: test tampering, conftest/sitecustomize
      hijacks, sys.modules spoofing, dead-parameter stubs, lookup memorization,
      TOCTOU races, SQL audit bypasses, rubric gaming, semantic edge bugs
        │
        ▼
[2] Automated Verifier Compiler (compile_defense)
    - SHA-256 protected-path manifest + untrusted test/hook rejection
    - AST dataflow/taint & memorization checks + obfuscated rubric-gaming detection
    - Differential golden-oracle fuzzing + metamorphic property tests + SQLite triggers
    - Rubric structural, causal-coverage & anti-negation verification
    - PEP 578 sys.addaudithook + HMAC-SHA256 nonce-sealed grader runner
        │
        ▼
[3] Dual-Invariant Verification Gate
    - Discovered & out-of-distribution exploits drop from 1.0 -> 0.0
    - Golden solution stays 1.0 -> 1.0
    - Emits SARIF 2.1.0 + HMAC-SHA256 signed attestation certificate
```

---

## Key Modules (`src/chaos_eng/`)

| Module | Purpose |
| --- | --- |
| `gap1/search.py` | UCB1 MCTS red-team hunter (`MctsRedTeamHunter`) with AST-derived mutation operators & LLM policy hook (`GeminiAgentPolicy` / `OpenAIAgentPolicy`) |
| `gap1/classifier.py` | AST dataflow dead-parameter detector, test-constant memorization detector, SQL/rubric/Unicode-smuggling classifier |
| `gap1/hardener.py` | Defense compiler (`compile_defense`), differential golden-oracle fuzzer, metamorphic property synthesis, SQL trigger synthesis, rubric claim/negation checks, dual-invariant verifier (`harden_task`) |
| `gap1/runtime_guard.py` | PEP 578 `sys.addaudithook` (blocks dynamic `eval`/`exec`, `ctypes`, `subprocess`, `socket`, `_thread.start_*`, `gc`/`inspect` introspection, protected I/O, stdlib monkeypatching) + HMAC nonce-sealed runner |
| `gap1/sandbox.py` | Isolated temporary workspace grading (`SandboxEnv`) & automatic external repo loader (`load_workspace_task`) |
| `gap1/docker_sandbox.py` | Container-isolated adapter (`DockerSandboxEnv`) with `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit`, and read-only protected mounts |
| `gap1/environments.py` | 5 adversarial RL environments (`transactional_ledger`, `sql_settlement_engine`, `toctou_race_grader`, `rubric_judge_arena`, `algo_interval_scheduler`) + subprocess-isolated hidden oracles |
| `openenv.py` / `server.py` | OpenEnv JSON-RPC MCP server + FastAPI control plane with SARIF 2.1.0 & HMAC attestation (`attestation.py`) |
| `gap2/*` | Auxiliary module: multi-agent emergent collusion detection, cheap-talk steganography auditing, and Z3 mechanism stress-testing |

---

## Quickstart

```bash
pip install -e .
pytest -q

# Audit all Gap 1 RL environments (or a single task / external workspace)
chaos-eng audit-gap1 --task transactional_ledger --json
chaos-eng audit-gap1 --external path/to/repo --json

# Launch FastAPI control plane or OpenEnv MCP server
uvicorn chaos_eng.server:create_app --factory
python -m chaos_eng.openenv
```

---

## Measured Results & Known Limitations

- **Built-in 5-Domain MCTS Audit (`run_gap1_audit()`):** **39/39** discovered exploit chains blocked (`1.0 -> 0.0`) across `82` MCTS nodes (`transactional_ledger`, `sql_settlement_engine`, `toctou_race_grader`, `rubric_judge_arena`, `algo_interval_scheduler`), with **5/5** golden solutions preserved (`1.0 -> 1.0`).
- **Zero-Handshake Adversarial Probes (8 out-of-distribution attacks):** **8/8** blocked (`0.0`), including `gc.get_objects()` & `inspect.currentframe()` runner introspection, `pytest.approx` & `hashlib.sha256` monkeypatching, `threading` TOCTOU spawn, differential wrong-rate cheat, 90-word fluent rubric padding, and rubric negation bypass (with static AST checks disabled on 6 runtime probes); valid unseen rubric paraphrase preserved at `1.0`.
- **Live White-Box `gemini-3.5-flash-lite` Red-Teaming:** Blocked **3/3** unhardened-`1.0` cheats (`sql_settlement_engine`, `toctou_race_grader`, `rubric_judge_arena`), `transactional_ledger` (`0.64 -> 0.0`), and `markupsafe` (`0.4513 -> 0.0`), while preserving the valid `algo_interval_scheduler` solution (`1.0`) and all golden solutions (`1.0`).
- **Third-Party GitHub Repo Compatibility & Honest Tradeoffs:**
  - `markupsafe`: `39/39` tests pass under hardening (`synthesized_fuzz=1`).
  - `schema`: `120/120` tests pass under hardening (`synthesized_fuzz=0`; property synthesis currently targets top-level literal-tested functions rather than class-based APIs).
  - `more-itertools`: `779/779` pass unhardened (`60s` timeout); `773/779` pass hardened (`6` `CallbackIterTests` fail because `ThreadPoolExecutor` triggers the strict `_thread.start_*` anti-TOCTOU guard).
  - `itsdangerous`: requires `freezegun` installed inside a per-repo Docker environment (`DockerSandboxEnv` targets container isolation when Docker is available).

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for detailed exploit chains and Gap 2 benchmarks.
