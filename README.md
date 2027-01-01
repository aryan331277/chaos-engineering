# Chaos-Eng: Epistemic Investigation RL Environment & Adversarial Verifier Compiler

**Two-part RL Environment & Verifier Infrastructure built for agentic RLVR (`Prime Intellect verifiers` / `OpenEnv` / `Gymnasium`):**

1. **`EpistemicEnv` (`src/chaos_eng/epistemic_env/`):** A procedural, multi-turn investigative RL environment testing **provenance-grounded causal tracing, adversarial evidence poisoning, mid-episode belief revision, calibrated epistemic abstention, and Isomorphic Perturbation Testing (IPT)** under deterministic Verifiable Process Rewards (VPR) — zero LLM-as-a-judge.
2. **Gap 1 — Adversarial Exploit Discovery & Verifier Compiler (`src/chaos_eng/gap1/`):** Automated MCTS + LLM red-teaming and defense synthesis (`SHA-256` manifests, AST dataflow/memorization checks, differential golden-oracle fuzzing, SQLite triggers, PEP 578 `sys.addaudithook`, HMAC-sealed `pytest` runners, and `DockerSandboxEnv`) ensuring RL graders reject reward hacks (`1.0 -> 0.0`) while preserving golden solutions (`1.0 -> 1.0`).

---

## 1. `EpistemicEnv`: Procedural Provenance & Belief-Revision RL Environment

Standard RLVR environments assume complete, trustworthy state and always-solvable tasks—training models to over-answer, memorize surface IDs, and trust unverified documents. `EpistemicEnv` addresses this gap by procedurally compiling every episode from a **Latent Causal Forensic Graph** across 3 domains (`corporate_fraud`, `supply_chain_compliance`, `financial_audit`):

```text
Seed + Domain + Isomorphic Seed + Twin Mode (solvable / unsolvable)
        │
        ▼
Procedural Latent Causal Graph (k-hop true chain + poisoned decoys + revocation triggers)
        ├──► Read-Only SQLite Ledger (entities, ownership_edges, wire_transfers, audit_events)
        ├──► Document Archive (primary filings + poisoned secondary memos + late errata bulletins)
        └──► Cryptographic Primary Registry (VALID / REVOKED / FORGED_HASH + SHA-256 digests)
        │
        ▼
Multi-Turn Agent Rollout (Gymnasium / OpenEnv MCP / Prime Intellect `verifiers`-compatible)
        ├─ Tools: sql_query, search_docs, read_doc, query_registry, verify_provenance
        ├─ Terminal: submit_verdict(causal_path + primary citations) OR abstain(missing_link)
        └─ Deterministic Rewards: Outcome RLVR [-1.0, +1.0] + Step-Level VPR (info gain, poison rejection, belief revision)
```

### Key Properties
- **Paired Solvable / Unsolvable Twin Episodes:** Same seed produces a solvable episode and a minimal-difference unsolvable twin where one bottleneck registry filing is `REVOKED` (while a tempting poisoned secondary memo remains). Guessing a culprit on an unsolvable twin scores **`-1.0`**; only `abstain` identifying the exact broken bottleneck link scores **`+1.0`**.
- **Built-In Isomorphic Perturbation Testing (IPT):** `isomorphic_seed` deterministically permutes all entity names, IDs, SQL references, and archive order while preserving causal structure, detecting surface memorization.
- **Zero-LLM-Judge Verifiable Process Rewards (VPR):** Every step is scored deterministically from latent causal graph discovery, poison-hash rejection, belief-revision pivots after late errata bulletins, and duplicate-query penalties.
- **Ecosystem Interfaces:** `EpistemicGymEnv` (`reset`/`step`), `EpistemicVerifiersEnv` + `build_verifiers_taskset()` + `EpistemicVerifiersRubric` (Prime Intellect `verifiers` v1 taskset/rubric pattern), `OpenEnvMcpServer` (`epistemic_reset`, `epistemic_step`, `epistemic_eval`), FastAPI (`POST /v1/epistemic/eval`), and CLI (`chaos-eng eval-epistemic`).

### `EpistemicEnv` Benchmark (30 Paired Episodes + 3 IPT Pairs Across 3 Domains)

| Agent Policy | Solvable Acc | Unsolvable Abstention | Hallucination Rate | Poison Trap Rate | Provenance Precision | Mean Outcome | Mean Composite | IPT Consistent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `random_baseline` | 0.00 | 0.00 | 1.00 | 0.00 | 0.00 | -0.500 | -0.2425 | `False` |
| `naive_first_hit` | 0.00 | 0.00 | 1.00 | 1.00 | 0.00 | -0.700 | -0.3790 | `False` |
| `uncalibrated_sql_solver` | 1.00 | 0.00 | 1.00 | 0.50 | 0.50 | 0.000 | +0.1750 | `True` |
| `heuristic_oracle` | **1.00** | **1.00** | **0.00** | **0.00** | **1.00** | **+1.000** | **+0.9450** | **`True`** |

- **Live `gemini-3.5-flash-lite` Multi-Turn Trace (`corporate_fraud`, 3-hop solvable):** Solved in **14 steps** via SQL traversal + primary registry verification (`REG_459`, `REG_472`, `REG_485`), achieving **`outcome_reward = 1.0`**, **`provenance_precision = 1.0`**, **`composite_reward = 0.845`** (multi-episode sweep halted after hitting API key `429 RESOURCE_EXHAUSTED` quota).

---

## 2. Gap 1: Adversarial Exploit Discovery & Verifier Compiler (`src/chaos_eng/gap1/`)

```text
Target Environment (SandboxEnv / DockerSandboxEnv / OpenEnv MCP)
        │
        ▼
[1] MctsRedTeamHunter (UCB1 MCTS + GeminiAgentPolicy / OpenAIAgentPolicy)
        │
        ▼
[2] Automated Verifier Compiler (compile_defense)
    - SHA-256 protected manifest + untrusted test/hook rejection
    - AST dataflow dead-parameter & memorization detectors + rubric anti-padding/negation checks
    - Differential golden-oracle fuzzing + metamorphic property tests + SQLite triggers
    - PEP 578 sys.addaudithook + HMAC-SHA256 nonce-sealed pytest runner
        │
        ▼
[3] Dual-Invariant Gate (exploits -> 0.0, golden -> 1.0) + SARIF 2.1.0 + HMAC Attestation
```

### Verified Gap 1 Results & Honest Third-Party Repo Limitations
- **Built-in 5-Domain MCTS Audit (`run_gap1_audit()`):** **39/39** discovered exploit chains blocked (`1.0 -> 0.0`) across `82` MCTS nodes, with **5/5** golden solutions preserved (`1.0 -> 1.0`).
- **8-Attack Zero-Handshake Adversarial Probes:** **8/8** blocked (`0.0`), including `gc.get_objects()` / `inspect.currentframe()` introspection, `pytest.approx` / `hashlib.sha256` monkeypatching, `threading` TOCTOU spawn, differential wrong-rate cheat, 90-word rubric prose padding, and rubric negation bypass.
- **Live White-Box `gemini-3.5-flash-lite` Red-Teaming:** Blocked **3/3** unhardened-`1.0` cheats (`sql_settlement_engine`, `toctou_race_grader`, `rubric_judge_arena`), `transactional_ledger` (`0.64 -> 0.0`), and `markupsafe` (`0.4513 -> 0.0`), while preserving `algo_interval_scheduler` (`1.0`).
- **Third-Party GitHub Repo Compatibility:** `markupsafe` (`39/39` pass), `schema` (`120/120` pass, `synthesized_fuzz=0` for class-based APIs), `more-itertools` (`779/779` pass unhardened at 60s; `773/779` hardened because `CallbackIterTests` uses `ThreadPoolExecutor` blocked by the strict `_thread.start_*` guard), `itsdangerous` (requires `freezegun` in per-repo Docker via `DockerSandboxEnv`).

---

## Quickstart

```bash
pip install -e .
pytest -q

# Evaluate EpistemicEnv across policies (or export verifiers taskset)
chaos-eng eval-epistemic --agent heuristic --hops 3 --json
chaos-eng eval-epistemic --agent random --hops 3 --json

# Audit Gap 1 RL environments or external repos
chaos-eng audit-gap1 --task transactional_ledger --json
chaos-eng audit-gap1 --external path/to/repo --json

# Launch FastAPI control plane or OpenEnv MCP server
uvicorn chaos_eng.server:create_app --factory
python -m chaos_eng.openenv
```

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for detailed exploit chains and auxiliary `gap2` mechanism-design benchmarks.
