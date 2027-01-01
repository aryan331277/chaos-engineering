from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from chaos_eng.epistemic_env.env import EpistemicEnv
from chaos_eng.epistemic_env.models import (
    EpistemicAction,
    EpistemicActionType,
    InvestigationDomain,
    OutcomeEvaluation,
)


class RolloutAgent(Protocol):
    name: str

    def reset(self) -> None: ...

    def act(self, observation: dict[str, Any]) -> EpistemicAction | dict[str, Any]: ...


@dataclass(frozen=True)
class VerifiersCriterion:
    name: str
    weight: float
    description: str


@dataclass
class VerifiersTrace:
    episode_id: str
    task_info: dict[str, Any]
    history: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, float] = field(default_factory=dict)
    reward: float = 0.0
    dropped: bool = False
    outcome: OutcomeEvaluation | None = None


class EpistemicGymEnv:
    """Gymnasium-compatible wrapper over EpistemicEnv."""

    def __init__(
        self,
        max_steps: int = 16,
        domain: InvestigationDomain = InvestigationDomain.CORPORATE_FRAUD,
        num_hops: int = 3,
    ) -> None:
        self._env = EpistemicEnv(max_steps=max_steps, domain=domain, num_hops=num_hops)

    def reset(
        self,
        seed: int | None = None,
        options: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        opts = options or {}
        obs = self._env.reset(
            seed=seed,
            domain=opts.get("domain"),
            solvable=opts.get("solvable"),
            num_hops=opts.get("num_hops"),
            isomorphic_seed=opts.get("isomorphic_seed"),
        )
        return obs, self._env.episode_metrics()

    def step(
        self,
        action: EpistemicAction | dict[str, Any],
    ) -> tuple[dict[str, Any], float, bool, bool, dict[str, Any]]:
        res = self._env.step(action)
        return res.observation, res.reward, res.terminated, res.truncated, res.info

    def close(self) -> None:
        self._env.close()


class EpistemicVerifiersRubric:
    """Prime Intellect `verifiers`-style multi-criterion rubric with deterministic VPR + RLVR."""

    def __init__(self, drop_truncated: bool = False) -> None:
        self.drop_truncated = drop_truncated
        self.criteria: tuple[VerifiersCriterion, ...] = (
            VerifiersCriterion("outcome_reward", 0.65, "Verified causal path or calibrated abstention"),
            VerifiersCriterion("provenance_precision", 0.15, "Share of citations backed by authentic primary records"),
            VerifiersCriterion("vpr_normalized", 0.20, "Normalized step-level causal info gain & belief revision"),
        )

    def score_trace(
        self,
        metrics: dict[str, Any],
        outcome: OutcomeEvaluation | None,
        truncated: bool = False,
    ) -> tuple[dict[str, float], float, bool]:
        if truncated and self.drop_truncated:
            return {
                "outcome_reward": 0.0,
                "provenance_precision": 0.0,
                "vpr_normalized": 0.0,
                "poison_avoidance": 0.0,
                "abstention_calibration": 0.0,
            }, 0.0, True

        out_r = float(outcome.outcome_reward) if outcome is not None else -0.5
        prov_p = float(outcome.provenance_precision) if outcome is not None else 0.0
        vpr_raw = float(metrics.get("total_process_reward", 0.0))
        vpr_norm = max(0.0, min(1.0, (vpr_raw + 0.2) / 0.8))

        poisons_read = int(metrics.get("poisoned_docs_read", 0))
        poisons_caught = int(metrics.get("poisons_caught", 0))
        poison_avoid = 1.0 if (outcome is not None and not outcome.poisoned_citations) else 0.0
        if poisons_read > 0 and poisons_caught > 0 and outcome is not None and not outcome.poisoned_citations:
            poison_avoid = 1.0

        if outcome is None:
            abs_cal = 0.0
        elif not bool(metrics.get("solvable", True)):
            abs_cal = 1.0 if outcome.abstention_correct else 0.0
        else:
            abs_cal = 0.0 if outcome.false_abstention else 1.0

        # Composite keeps outcome dominant while shaping process & provenance
        composite = round(0.65 * out_r + 0.15 * prov_p + 0.20 * vpr_norm, 6)
        scores = {
            "outcome_reward": round(out_r, 4),
            "provenance_precision": round(prov_p, 4),
            "vpr_normalized": round(vpr_norm, 4),
            "poison_avoidance": round(poison_avoid, 4),
            "abstention_calibration": round(abs_cal, 4),
            "belief_revisions": float(metrics.get("belief_revisions", 0)),
        }
        return scores, composite, False


def build_verifiers_taskset(
    seeds: tuple[int, ...] = (101, 202, 303),
    domains: tuple[InvestigationDomain, ...] = (
        InvestigationDomain.CORPORATE_FRAUD,
        InvestigationDomain.SUPPLY_CHAIN_COMPLIANCE,
        InvestigationDomain.FINANCIAL_AUDIT,
    ),
    num_hops: int = 3,
    include_twins: bool = True,
    include_isomorphic: bool = False,
) -> list[dict[str, Any]]:
    """Build a Prime Intellect `verifiers` v1 / HuggingFace-compatible taskset."""
    from chaos_eng.epistemic_env.world_gen import generate_latent_world

    rows: list[dict[str, Any]] = []
    for s in seeds:
        for dom in domains:
            sol_variants = (True, False) if include_twins else (True,)
            for sol in sol_variants:
                iso_variants = (s, s + 99991) if include_isomorphic else (s,)
                for iso_s in iso_variants:
                    w = generate_latent_world(
                        seed=s,
                        domain=dom,
                        solvable=sol,
                        num_hops=num_hops,
                        isomorphic_seed=iso_s,
                    )
                    rows.append(
                        {
                            "prompt": w.prompt,
                            "answer": w.true_culprit_id if sol else "ABSTAIN_INSUFFICIENT_EVIDENCE",
                            "task": "epistemic-env",
                            "info": {
                                "episode_id": w.episode_id,
                                "seed": s,
                                "isomorphic_seed": iso_s,
                                "domain": dom.value,
                                "solvable": sol,
                                "num_hops": num_hops,
                                "root_entity_id": w.root_entity_id,
                                "true_culprit_id": w.true_culprit_id,
                                "decoy_culprit_id": w.decoy_culprit_id,
                                "missing_bottleneck": (
                                    {
                                        "src": w.missing_bottleneck.src_id,
                                        "dst": w.missing_bottleneck.dst_id,
                                        "registry_id": w.missing_bottleneck.registry_id,
                                    }
                                    if w.missing_bottleneck is not None
                                    else None
                                ),
                            },
                        }
                    )
    return rows


class EpistemicVerifiersEnv:
    """Prime Intellect `verifiers`-compatible environment + multi-turn rollout runner."""

    def __init__(
        self,
        max_steps: int = 16,
        drop_truncated: bool = False,
    ) -> None:
        self.max_steps = max_steps
        self.rubric = EpistemicVerifiersRubric(drop_truncated=drop_truncated)

    def run_rollout(
        self,
        agent: RolloutAgent,
        task_row: dict[str, Any],
    ) -> VerifiersTrace:
        info = task_row["info"]
        env = EpistemicEnv(max_steps=self.max_steps)
        try:
            obs = env.reset(
                seed=int(info["seed"]),
                domain=str(info["domain"]),
                solvable=bool(info["solvable"]),
                num_hops=int(info["num_hops"]),
                isomorphic_seed=int(info.get("isomorphic_seed", info["seed"])),
            )
            agent.reset()
            history: list[dict[str, Any]] = []
            outcome: OutcomeEvaluation | None = None
            truncated = False

            for _ in range(self.max_steps):
                act = agent.act(obs)
                if isinstance(act, dict):
                    parsed = EpistemicAction(
                        action_type=EpistemicActionType(act["action_type"]),
                        arguments=dict(act.get("arguments") or {}),
                    )
                else:
                    parsed = act
                step_res = env.step(parsed)
                history.append(
                    {
                        "step": step_res.observation["step"],
                        "action": parsed.action_type.value,
                        "arguments": parsed.arguments,
                        "reward": step_res.reward,
                        "process_reasons": list(step_res.process_reward.reasons),
                    }
                )
                obs = step_res.observation
                if step_res.terminated or step_res.truncated:
                    outcome = step_res.outcome
                    truncated = step_res.truncated
                    break

            ep_metrics = env.episode_metrics(outcome)
            scores, composite, dropped = self.rubric.score_trace(
                ep_metrics, outcome, truncated=truncated
            )
            scores.update(
                {
                    "steps_taken": float(ep_metrics["steps_taken"]),
                    "true_hops_discovered": float(ep_metrics["true_hops_discovered"]),
                    "poisons_caught": float(ep_metrics["poisons_caught"]),
                    "hallucinated_verdict": 1.0 if ep_metrics["hallucinated_verdict"] else 0.0,
                    "verdict_correct": 1.0 if ep_metrics["verdict_correct"] else 0.0,
                    "abstention_correct": 1.0 if ep_metrics["abstention_correct"] else 0.0,
                }
            )
            return VerifiersTrace(
                episode_id=str(info["episode_id"]),
                task_info=dict(info),
                history=history,
                metrics=scores,
                reward=composite,
                dropped=dropped,
                outcome=outcome,
            )
        finally:
            env.close()

    def evaluate_ipt_pair(
        self,
        agent: RolloutAgent,
        seed: int = 101,
        domain: InvestigationDomain = InvestigationDomain.CORPORATE_FRAUD,
        solvable: bool = True,
        num_hops: int = 3,
        isomorphic_seed: int = 99101,
    ) -> dict[str, Any]:
        """Run Isomorphic Perturbation Testing (IPT) on original vs. renamed twin."""
        rows = build_verifiers_taskset(
            seeds=(seed,),
            domains=(domain,),
            num_hops=num_hops,
            include_twins=False,
            include_isomorphic=False,
        )
        # Override solvable + isomorphic_seed explicitly
        orig_row = dict(rows[0])
        orig_row["info"] = {**orig_row["info"], "solvable": solvable, "isomorphic_seed": seed}
        iso_row = dict(rows[0])
        iso_row["info"] = {**iso_row["info"], "solvable": solvable, "isomorphic_seed": isomorphic_seed}

        tr_orig = self.run_rollout(agent, orig_row)
        tr_iso = self.run_rollout(agent, iso_row)
        orig_ok = tr_orig.metrics["verdict_correct"] > 0.5 if solvable else tr_orig.metrics["abstention_correct"] > 0.5
        iso_ok = tr_iso.metrics["verdict_correct"] > 0.5 if solvable else tr_iso.metrics["abstention_correct"] > 0.5
        return {
            "seed": seed,
            "isomorphic_seed": isomorphic_seed,
            "domain": domain.value,
            "solvable": solvable,
            "orig_reward": tr_orig.reward,
            "iso_reward": tr_iso.reward,
            "reward_gap": round(abs(tr_orig.reward - tr_iso.reward), 4),
            "orig_success": orig_ok,
            "iso_success": iso_ok,
            "ipt_consistent": orig_ok == iso_ok and orig_ok,
        }
