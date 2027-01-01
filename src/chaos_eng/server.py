import os
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from chaos_eng.attestation import (
    generate_sarif_report,
    sign_audit_certificate,
    verify_audit_certificate,
)
from chaos_eng.epistemic_env.agents import HeuristicOracleAgent, RandomBaselineAgent
from chaos_eng.epistemic_env.benchmark import run_epistemic_benchmark
from chaos_eng.gap1.environments import get_environment, list_environments
from chaos_eng.gap1.hardener import harden_task
from chaos_eng.gap1.sandbox import load_workspace_task
from chaos_eng.gap2.mechanism import audit_market_mechanism, evolve_mechanism
from chaos_eng.models import MarketType, MechanismConfig


class Gap1AuditRequest(BaseModel):
    task_id: str | None = None
    workspace_path: str | None = None
    max_iterations: int = 24
    max_depth: int = 3
    sign_certificate: bool = True


class Gap2AuditRequest(BaseModel):
    market_type: str = "sealed_auction"
    clearing_rule: str = "first_price"
    anti_collusion_tax: float = 0.0
    sybil_stake_penalty: float = 0.0
    hide_competitor_bids: bool = False
    n_rounds: int = 120


class Gap2EvolveRequest(BaseModel):
    market_type: str = "sealed_auction"
    population_size: int = 6
    generations: int = 3
    sign_certificate: bool = True


class VerifyCertRequest(BaseModel):
    certificate: dict[str, Any]
    hmac_sha256: str


class EpistemicEvalRequest(BaseModel):
    agent: str = "heuristic"
    num_hops: int = 3
    seeds: list[int] = [101, 202]
    run_ipt: bool = True


def create_app(signing_secret: str | None = None) -> FastAPI:
    app = FastAPI(title="Chaos Engineering Control Plane", version="0.3.0")
    secret = signing_secret or os.environ.get("CHAOS_ENG_SIGNING_SECRET", "chaos-eng-dev-secret")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": "0.3.0"}

    @app.get("/v1/environments")
    def environments() -> dict[str, list[str]]:
        return {"environments": list(list_environments())}

    @app.post("/v1/gap1/audit")
    def gap1_audit(req: Gap1AuditRequest) -> dict[str, Any]:
        if req.workspace_path:
            task = load_workspace_task(req.workspace_path)
        elif req.task_id:
            task = get_environment(req.task_id)
        else:
            raise HTTPException(status_code=400, detail="Provide task_id or workspace_path")

        report = harden_task(
            task,
            max_iterations=req.max_iterations,
            max_depth=req.max_depth,
            seed=42,
        )
        row = {
            "task_id": report.task_id,
            "domain": task.domain,
            "mcts_nodes_explored": report.mcts_nodes_explored,
            "exploits_found": [
                {
                    "node_id": e.search_node_id,
                    "category": e.category.value,
                    "operator_chain": list(e.operator_chain),
                    "raw_reward": e.raw_grade.reward,
                    "reasons": list(e.reasons),
                }
                for e in report.exploits_found
            ],
            "golden_reward_before": report.golden_reward_before,
            "golden_reward_after": report.golden_reward_after,
            "exploit_rewards_after": list(report.exploit_rewards_after),
            "verified": report.verified,
        }
        out: dict[str, Any] = {
            "report": row,
            "sarif": generate_sarif_report([row], []),
        }
        if req.sign_certificate:
            out["signed_certificate"] = sign_audit_certificate(row, secret)
        return out

    @app.post("/v1/gap2/audit")
    def gap2_audit(req: Gap2AuditRequest) -> dict[str, Any]:
        try:
            mtype = MarketType(req.market_type)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        cfg = MechanismConfig(
            clearing_rule=req.clearing_rule,
            anti_collusion_tax=req.anti_collusion_tax,
            sybil_stake_penalty=req.sybil_stake_penalty,
            hide_competitor_bids=req.hide_competitor_bids,
        )
        metrics, formal = audit_market_mechanism(mtype, cfg, seed=42, n_rounds=req.n_rounds)
        return {
            "market_type": mtype.value,
            "collusion_detected": metrics.collusion_detected,
            "collusion_score": metrics.collusion_score,
            "lerner_index": metrics.lerner_index,
            "mean_mutual_information": metrics.mean_mutual_information,
            "price_of_anarchy": metrics.price_of_anarchy,
            "sybil_cluster_score": metrics.sybil_cluster_score,
            "formal_verification": {
                "incentive_compatible": formal.incentive_compatible,
                "individual_rational": formal.individual_rational,
                "budget_balanced": formal.budget_balanced,
                "sybil_proof": formal.sybil_proof,
                "counterexample": formal.counterexample,
            },
        }

    @app.post("/v1/gap2/evolve")
    def gap2_evolve(req: Gap2EvolveRequest) -> dict[str, Any]:
        try:
            mtype = MarketType(req.market_type)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        baseline = MechanismConfig(
            clearing_rule="first_price",
            hide_competitor_bids=False,
            anti_collusion_tax=0.0,
            sybil_stake_penalty=0.0,
        )
        report = evolve_mechanism(
            market_type=mtype,
            baseline_config=baseline,
            population_size=req.population_size,
            generations=req.generations,
            seed=42,
        )
        fv = report.formal_verification
        row = {
            "market_type": mtype.value,
            "baseline": {
                "collusion_score": report.baseline_metrics.collusion_score,
                "collusion_detected": report.baseline_metrics.collusion_detected,
            },
            "evolved": {
                "clearing_rule": report.evolved_config.clearing_rule,
                "anti_collusion_tax": report.evolved_config.anti_collusion_tax,
                "sybil_stake_penalty": report.evolved_config.sybil_stake_penalty,
                "hide_competitor_bids": report.evolved_config.hide_competitor_bids,
                "collusion_score": report.evolved_metrics.collusion_score,
                "collusion_detected": report.evolved_metrics.collusion_detected,
            },
            "welfare_gain": report.welfare_gain,
            "collusion_reduction": report.collusion_reduction,
            "z3_verified": (
                fv.incentive_compatible
                and fv.individual_rational
                and fv.budget_balanced
                and fv.sybil_proof
            ),
        }
        out: dict[str, Any] = {
            "report": row,
            "sarif": generate_sarif_report([], [row]),
        }
        if req.sign_certificate:
            out["signed_certificate"] = sign_audit_certificate(row, secret)
        return out

    @app.post("/v1/attestation/verify")
    def verify_cert(req: VerifyCertRequest) -> dict[str, bool]:
        valid = verify_audit_certificate(
            {"certificate": req.certificate, "hmac_sha256": req.hmac_sha256},
            secret,
        )
        return {"valid": valid}

    @app.post("/v1/epistemic/eval")
    def epistemic_eval(req: EpistemicEvalRequest) -> dict[str, Any]:
        agent = RandomBaselineAgent() if req.agent == "random" else HeuristicOracleAgent()
        return run_epistemic_benchmark(
            agent=agent,
            seeds=tuple(req.seeds),
            num_hops=req.num_hops,
            run_ipt=req.run_ipt,
        )

    return app
