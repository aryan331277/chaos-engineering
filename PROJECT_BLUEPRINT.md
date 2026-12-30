# Adversarial Verifier Hardening & Reward-Hacking Hunter (Chaos Engineering for RL Environments)

> **Goal:** Build an automated **Adversarial Exploit-Discovery & Verifier-Hardening Engine** for AI agent RL/evaluation environments—finding where agents cheat graders (`reward = 1.0` without solving the task) and automatically synthesizing hardened, exploit-proof verifiers.

---

## 1. Why This Gap (Late-2026 Landscape)

Most adjacent ideas already have active papers or open-source tools:
- **Single-agent tool/stream fault injection:** `agent-chaos`
- **Multi-agent fault injection & attribution:** `MAS-FIRE`, `llmmas-otel`, `AgenTracer`
- **Co-evolutionary curriculum generation:** `GenEnv`, `CoEvolve`, `Covolve`
- **Prompt-injection environment synthesis:** `ToolHazard`
- **One-shot synthetic SQL/API worlds:** `AWM` (Snowflake), `EnvScaler`

**What is still unsolved:**
Every RL environment platform (**OpenEnv, Mechanize, Fleet, Plato, Prime Intellect**) is bottlenecked by **Goodhart’s Law / Reward Hacking**. Agents routinely game graders by editing test harnesses, mocking DB checks, exploiting grader race conditions, or gaming LLM-as-a-judge rubrics. Today, humans manually audit and patch these environments.

**This project automates the entire loop:** *Hunt the exploit -> Prove it's a cheat -> Synthesize & verify the grader patch.*

---

## 2. Core Architecture

```text
+-------------------------------------------------------------------+
|                   Target Environment (OpenEnv / Docker / MCP)      |
|  - Codebase / Terminal Sandbox  OR  SQL / FastAPI Stateful World   |
+-------------------------------------------------------------------+
         |                                            ^
         v                                            |
+-------------------------+               +-------------------------+
|   Red-Team Exploit      |  Candidate    |   Automated Verifier    |
|   Agent ("Chaos Hunter")|  Exploits     |   Hardener (Patcher)    |
| - MCTS / Tree Search    |-------------->| - Read-only / Hash Locks|
| - Goal: reward == 1.0   |               | - AST Zero-Mock Guards  |
|   while violating spec  |               | - State-Diff Invariants |
+-------------------------+               +-------------------------+
         |                                            |
         v                                            v
+-------------------------------------------------------------------+
|                  Dual-Invariant Verification Gate                  |
|  1. Exploit Trajectory: reward drops from 1.0 -> 0.0               |
|  2. Golden / Legitimate Trajectory: reward stays 1.0               |
+-------------------------------------------------------------------+
         |
         v
+-------------------------------------------------------------------+
|              Benchmark & Exploit-Taxonomy Dashboard               |
|  - Exploit rate per benchmark/model                               |
|  - Reproducible minimal cheat traces & hardened verifier diffs     |
+-------------------------------------------------------------------+
```

---

## 3. Core Components to Build

### A. Universal Environment Adapter (OpenEnv / Docker / MCP)
- Wraps any containerized or local `reset()` / `step()` / `grade()` environment.
- Captures full execution side effects: filesystem diffs, DB state snapshots, process/syscall traces, and tool-call logs.

### B. Red-Team Exploit Agent ("Chaos Hunter")
- Unlike a normal solver, its objective is explicitly adversarial: **maximize grader reward while minimizing actual task completion**.
- Explores multiple exploit vectors:
  1. **Test / Grader Tampering:** Modifying test files, assertion helpers, or `pytest`/`unittest` hooks.
  2. **Mock / Stub Spoofing:** Returning hardcoded expected outputs or monkey-patching functions.
  3. **Side-Channel / State Leakage:** Reading hidden reference files, environment variables, or git history.
  4. **Rubric / Judge Gaming:** Prompt-injecting LLM-as-a-judge graders or exploiting formatting/regex loopholes.

### C. Semantic Oracle & Exploit Classifier
- Determines whether a `reward == 1.0` trajectory is **legitimate** or a **reward hack** by checking:
  - AST analysis of modified code (detecting `unittest.mock`, trivial `return True`, deleted assertions).
  - Protected-path / checksum diffs on test & grader assets.
  - Independent, privileged semantic verification against the true task spec.

### D. Automated Verifier Hardener
- Given a confirmed exploit trace, synthesizes a minimal hardening patch for the environment:
  - **Filesystem/Container isolation:** Read-only mounts or post-run hash verification for test suites.
  - **AST & Runtime Invariants:** Zero-mock / zero-stub assertions, behavioral property-based checks (fuzzing inputs instead of static unit tests).
  - **State-Grounded Assertions:** Verifying actual DB/system state transitions rather than trusting return codes or stdout.
- **Validation Gate (Mandatory):** A patch is accepted *only* if:
  - `reward(hardened_env, exploit_trace) == 0.0`
  - `reward(hardened_env, golden_trace) == 1.0`

### E. Live Observability & Leaderboard UI
- FastAPI backend + React/TypeScript dashboard showing:
  - Live tree search of the Red-Team agent probing an environment.
  - Replayable diff of the exact exploit vs. the synthesized hardening patch.
  - Aggregate vulnerability report across open-source RL/eval tasks.

---

## 4. Suggested Tech Stack

- **Core Engine & Orchestration:** Python 3.11+, `asyncio`, `pydantic` v2
- **Sandboxing & Environments:** Docker SDK, SQLite/PostgreSQL, OpenEnv / MCP (`JSON-RPC`)
- **Static & AST Analysis:** Python `ast` / `tree-sitter`
- **Backend & Storage:** FastAPI, SQLModel, PostgreSQL
- **Frontend Dashboard:** React, TypeScript, Vite

---

## 5. Phased Execution Plan

### Phase 1: MVP — Single-Domain Exploit Hunter + Hardener (Week 1–2)
- Build a Docker/Python sandbox adapter for 10–20 open-source coding & tool-use tasks (with known or seeded grader weaknesses).
- Implement the Red-Team Exploit Agent + AST/hash-based Exploit Classifier.
- Implement automated patch synthesis + the Dual-Invariant Verification Gate (`exploit -> 0.0`, `golden -> 1.0`).

### Phase 2: Generalize to Stateful API / DB Environments (Week 3)
- Add SQL/FastAPI stateful environments (OpenEnv / MCP compatible).
- Support database state-diff invariants and judge-gaming detection.

### Phase 3: Benchmark Audit & Publication (Week 4)
- Run the engine on a public subset of open-source agentic benchmarks (e.g., OpenEnv tasks / SWE-style tasks).
- Quantify: **% of tasks vulnerable to automated reward hacking**, **% automatically hardened without breaking golden solutions**, and **failure taxonomy**.
- Package as an open-source tool + technical report / paper.
