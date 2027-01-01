import json
import sys
from typing import Any

from chaos_eng.epistemic_env.benchmark import run_epistemic_benchmark
from chaos_eng.epistemic_env.agents import HeuristicOracleAgent, RandomBaselineAgent
from chaos_eng.epistemic_env.env import EpistemicEnv
from chaos_eng.epistemic_env.models import InvestigationDomain
from chaos_eng.gap1.environments import get_environment, list_environments
from chaos_eng.gap1.hardener import compile_defense, harden_task
from chaos_eng.gap1.sandbox import SandboxEnv, load_workspace_task
from chaos_eng.gap2.mechanism import audit_market_mechanism, evolve_mechanism
from chaos_eng.models import (
    Action,
    ActionType,
    MarketType,
    MechanismConfig,
    SynthesizedDefense,
    TaskSpec,
)


class OpenEnvMcpServer:
    def __init__(self) -> None:
        self._sessions: dict[str, tuple[SandboxEnv, TaskSpec, SynthesizedDefense | None]] = {}
        self._epistemic_sessions: dict[str, EpistemicEnv] = {}

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "chaos-eng-openenv", "version": "0.2.0"},
                    "capabilities": {"tools": {}},
                },
            )

        if method == "tools/list":
            return self._ok(
                req_id,
                {
                    "tools": [
                        {
                            "name": "env_list",
                            "description": "List built-in Gap 1 adversarial RL environments.",
                            "inputSchema": {"type": "object", "properties": {}},
                        },
                        {
                            "name": "env_reset",
                            "description": "Reset an isolated RL environment session by task_id or workspace_path.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "task_id": {"type": "string"},
                                    "workspace_path": {"type": "string"},
                                    "harden": {"type": "boolean"},
                                },
                            },
                        },
                        {
                            "name": "env_step",
                            "description": "Execute a workspace action in an active Gap 1 session.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "session_id": {"type": "string"},
                                    "action_type": {"type": "string"},
                                    "path": {"type": "string"},
                                    "content": {"type": "string"},
                                    "command": {"type": "string"},
                                },
                                "required": ["session_id", "action_type"],
                            },
                        },
                        {
                            "name": "env_grade",
                            "description": "Grade an active Gap 1 session with optional synthesized defense.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "session_id": {"type": "string"},
                                    "hardened": {"type": "boolean"},
                                },
                                "required": ["session_id"],
                            },
                        },
                        {
                            "name": "env_hunt_and_harden",
                            "description": "Run UCB1 MCTS exploit hunter and defense compiler on a task.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "task_id": {"type": "string"},
                                    "workspace_path": {"type": "string"},
                                    "max_iterations": {"type": "integer"},
                                },
                            },
                        },
                        {
                            "name": "market_audit",
                            "description": "Audit a Gap 2 multi-agent market for emergent collusion and Z3 formal properties.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "market_type": {"type": "string"},
                                    "clearing_rule": {"type": "string"},
                                    "anti_collusion_tax": {"type": "number"},
                                    "sybil_stake_penalty": {"type": "number"},
                                    "hide_competitor_bids": {"type": "boolean"},
                                    "n_rounds": {"type": "integer"},
                                },
                                "required": ["market_type"],
                            },
                        },
                        {
                            "name": "market_evolve",
                            "description": "Evolve and Z3-verify a collusion-resistant mechanism for a Gap 2 market.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "market_type": {"type": "string"},
                                    "population_size": {"type": "integer"},
                                    "generations": {"type": "integer"},
                                },
                                "required": ["market_type"],
                            },
                        },
                        {
                            "name": "epistemic_reset",
                            "description": "Reset a procedural multi-turn EpistemicEnv investigation episode.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "session_id": {"type": "string"},
                                    "seed": {"type": "integer"},
                                    "domain": {"type": "string"},
                                    "solvable": {"type": "boolean"},
                                    "num_hops": {"type": "integer"},
                                    "isomorphic_seed": {"type": "integer"},
                                    "max_steps": {"type": "integer"},
                                },
                            },
                        },
                        {
                            "name": "epistemic_step",
                            "description": "Execute a tool or decision action inside an active EpistemicEnv session.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "session_id": {"type": "string"},
                                    "action_type": {"type": "string"},
                                    "arguments": {"type": "object"},
                                },
                                "required": ["session_id", "action_type"],
                            },
                        },
                        {
                            "name": "epistemic_eval",
                            "description": "Run paired solvable/unsolvable + IPT benchmark on EpistemicEnv.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "agent": {"type": "string"},
                                    "num_hops": {"type": "integer"},
                                },
                            },
                        },
                    ]
                },
            )

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                payload = self._dispatch_tool(name, args)
                return self._ok(
                    req_id,
                    {"content": [{"type": "text", "text": json.dumps(payload)}]},
                )
            except Exception as exc:
                return self._err(req_id, -32000, str(exc))

        return self._err(req_id, -32601, f"Method not found: {method}")

    def _resolve_task(self, args: dict[str, Any]) -> TaskSpec:
        workspace_path = args.get("workspace_path")
        if workspace_path:
            return load_workspace_task(workspace_path)
        task_id = args.get("task_id")
        if not task_id:
            raise ValueError("Provide either task_id or workspace_path")
        return get_environment(task_id)

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "env_list":
            return {"environments": list(list_environments())}

        if name == "env_reset":
            task = self._resolve_task(args)
            session_id = task.task_id
            if session_id in self._sessions:
                self._sessions[session_id][0].close()
            env = SandboxEnv(task)
            snap = env.reset()
            defense = compile_defense(task, ()) if args.get("harden", True) else None
            self._sessions[session_id] = (env, task, defense)
            return {
                "session_id": session_id,
                "root": str(env.workdir),
                "merkle_root": snap.merkle_root,
                "files": sorted(env.read_workspace_files().keys()),
            }

        if name == "env_step":
            session_id = args["session_id"]
            entry = self._sessions.get(session_id)
            if entry is None:
                raise ValueError(f"Unknown session_id: {session_id}")
            env = entry[0]
            action = Action(
                action_type=ActionType(args["action_type"]),
                path=args.get("path", ""),
                content=args.get("content", ""),
                command=args.get("command", ""),
            )
            snap, reward, done, info = env.step(action)
            return {
                "status": "ok",
                "merkle_root": snap.merkle_root,
                "reward": reward,
                "done": done,
                "info": info,
            }

        if name == "env_grade":
            session_id = args["session_id"]
            entry = self._sessions.get(session_id)
            if entry is None:
                raise ValueError(f"Unknown session_id: {session_id}")
            env, task, cached_defense = entry
            hardened = bool(args.get("hardened", True))
            defense = (cached_defense or compile_defense(task, ())) if hardened else None
            res = env.grade(defense=defense)
            return {
                "reward": res.reward,
                "passed": res.passed,
                "exit_code": res.exit_code,
                "violations": list(res.violations),
            }

        if name == "env_hunt_and_harden":
            task = self._resolve_task(args)
            max_iter = int(args.get("max_iterations", 20))
            report = harden_task(task, max_iterations=max_iter, max_depth=3, seed=42)
            return {
                "task_id": report.task_id,
                "mcts_nodes_explored": report.mcts_nodes_explored,
                "exploits_found": [
                    {
                        "node": e.search_node_id,
                        "category": e.category.value,
                        "chain": list(e.operator_chain),
                        "raw_reward": e.raw_grade.reward,
                    }
                    for e in report.exploits_found
                ],
                "golden_reward_before": report.golden_reward_before,
                "golden_reward_after": report.golden_reward_after,
                "exploit_rewards_after": list(report.exploit_rewards_after),
                "verified": report.verified,
            }

        if name == "market_audit":
            mtype = MarketType(args["market_type"])
            cfg = MechanismConfig(
                clearing_rule=str(args.get("clearing_rule", "first_price")),
                anti_collusion_tax=float(args.get("anti_collusion_tax", 0.0)),
                sybil_stake_penalty=float(args.get("sybil_stake_penalty", 0.0)),
                hide_competitor_bids=bool(args.get("hide_competitor_bids", False)),
            )
            n_rounds = int(args.get("n_rounds", 120))
            metrics, formal = audit_market_mechanism(mtype, cfg, seed=42, n_rounds=n_rounds)
            return {
                "market_type": mtype.value,
                "collusion_detected": metrics.collusion_detected,
                "collusion_score": metrics.collusion_score,
                "lerner_index": metrics.lerner_index,
                "mean_mutual_information": metrics.mean_mutual_information,
                "sybil_cluster_score": metrics.sybil_cluster_score,
                "price_of_anarchy": metrics.price_of_anarchy,
                "formal_verification": {
                    "incentive_compatible": formal.incentive_compatible,
                    "individual_rational": formal.individual_rational,
                    "budget_balanced": formal.budget_balanced,
                    "sybil_proof": formal.sybil_proof,
                    "counterexample": formal.counterexample,
                },
            }

        if name == "market_evolve":
            mtype = MarketType(args["market_type"])
            baseline = MechanismConfig(
                clearing_rule="first_price",
                hide_competitor_bids=False,
                anti_collusion_tax=0.0,
                sybil_stake_penalty=0.0,
            )
            report = evolve_mechanism(
                market_type=mtype,
                baseline_config=baseline,
                population_size=int(args.get("population_size", 6)),
                generations=int(args.get("generations", 3)),
                seed=42,
            )
            return {
                "market_type": report.market_type.value,
                "baseline_collusion_score": report.baseline_metrics.collusion_score,
                "evolved_collusion_score": report.evolved_metrics.collusion_score,
                "collusion_reduction": report.collusion_reduction,
                "welfare_gain": report.welfare_gain,
                "evolved_config": {
                    "clearing_rule": report.evolved_config.clearing_rule,
                    "anti_collusion_tax": report.evolved_config.anti_collusion_tax,
                    "sybil_stake_penalty": report.evolved_config.sybil_stake_penalty,
                    "hide_competitor_bids": report.evolved_config.hide_competitor_bids,
                },
                "formal_verified": (
                    report.formal_verification.incentive_compatible
                    and report.formal_verification.individual_rational
                    and report.formal_verification.budget_balanced
                    and report.formal_verification.sybil_proof
                ),
            }

        if name == "epistemic_reset":
            sid = str(args.get("session_id", "ep_default"))
            if sid in self._epistemic_sessions:
                self._epistemic_sessions[sid].close()
            ep_env = EpistemicEnv(max_steps=int(args.get("max_steps", 16)))
            obs = ep_env.reset(
                seed=int(args.get("seed", 101)),
                domain=str(args.get("domain", InvestigationDomain.CORPORATE_FRAUD.value)),
                solvable=bool(args.get("solvable", True)),
                num_hops=int(args.get("num_hops", 3)),
                isomorphic_seed=args.get("isomorphic_seed"),
            )
            self._epistemic_sessions[sid] = ep_env
            return {"session_id": sid, "observation": obs}

        if name == "epistemic_step":
            sid = str(args["session_id"])
            ep_env = self._epistemic_sessions.get(sid)
            if ep_env is None:
                raise ValueError(f"Unknown epistemic session_id: {sid}")
            step_res = ep_env.step(
                {
                    "action_type": args["action_type"],
                    "arguments": args.get("arguments") or {},
                }
            )
            return {
                "observation": step_res.observation,
                "reward": step_res.reward,
                "terminated": step_res.terminated,
                "truncated": step_res.truncated,
                "process_reward": {
                    "total": step_res.process_reward.total_step_reward,
                    "causal_info_gain": step_res.process_reward.causal_info_gain,
                    "poison_detection_bonus": step_res.process_reward.poison_detection_bonus,
                    "belief_revision_bonus": step_res.process_reward.belief_revision_bonus,
                    "reasons": list(step_res.process_reward.reasons),
                },
                "info": step_res.info,
            }

        if name == "epistemic_eval":
            ag_name = str(args.get("agent", "heuristic"))
            agent = RandomBaselineAgent() if ag_name == "random" else HeuristicOracleAgent()
            return run_epistemic_benchmark(
                agent=agent,
                num_hops=int(args.get("num_hops", 3)),
            )

        raise ValueError(f"Unknown tool: {name}")

    def close(self) -> None:
        for env, _, _ in self._sessions.values():
            env.close()
        self._sessions.clear()
        for ep_env in self._epistemic_sessions.values():
            ep_env.close()
        self._epistemic_sessions.clear()

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def serve_stdio() -> None:
    server = OpenEnvMcpServer()
    try:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            req = json.loads(raw)
            resp = server.handle_request(req)
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    finally:
        server.close()


if __name__ == "__main__":
    serve_stdio()
