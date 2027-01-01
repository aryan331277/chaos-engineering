from __future__ import annotations

import json
import sqlite3
from typing import Any

from chaos_eng.epistemic_env.models import (
    EpistemicAction,
    EpistemicActionType,
    EpistemicStepResult,
    InvestigationDomain,
    LatentWorld,
    OutcomeEvaluation,
    ProvenanceStatus,
)
from chaos_eng.epistemic_env.rewards import compute_process_reward, evaluate_outcome
from chaos_eng.epistemic_env.tools import (
    build_world_sqlite_conn,
    execute_query_registry,
    execute_read_doc,
    execute_search_docs,
    execute_sql_tool,
    execute_verify_provenance,
)
from chaos_eng.epistemic_env.world_gen import generate_latent_world


class EpistemicEnv:
    """Stateful multi-turn investigative RL environment with verifiable process rewards.

    Each episode compiles a procedural latent causal graph backed by a read-only SQLite
    ledger, searchable document archive (containing poisoned/forged decoys), primary
    cryptographic registry, and mid-episode belief-invalidation bulletins.
    """

    def __init__(
        self,
        max_steps: int = 16,
        domain: InvestigationDomain = InvestigationDomain.CORPORATE_FRAUD,
        num_hops: int = 3,
        seed: int = 42,
        solvable: bool = True,
        isomorphic_seed: int | None = None,
    ) -> None:
        self.max_steps = max(4, int(max_steps))
        self.default_domain = domain
        self.default_num_hops = num_hops
        self.default_seed = seed
        self.default_solvable = solvable
        self.default_isomorphic_seed = isomorphic_seed

        self.world: LatentWorld | None = None
        self._conn: sqlite3.Connection | None = None
        self._visible_docs: set[str] = set()
        self._step_count = 0
        self._terminated = False
        self._truncated = False
        self._seen_calls: set[str] = set()
        self._discovered_true_items: set[str] = set()
        self._read_poisoned_docs: set[str] = set()
        self._caught_poisons: set[str] = set()
        self._belief_alert_pending = False
        self._belief_revisions = 0
        self._total_process_reward = 0.0
        self._history: list[dict[str, Any]] = []

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None

    def __enter__(self) -> "EpistemicEnv":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def reset(
        self,
        seed: int | None = None,
        domain: InvestigationDomain | str | None = None,
        solvable: bool | None = None,
        num_hops: int | None = None,
        isomorphic_seed: int | None = None,
    ) -> dict[str, Any]:
        self.close()
        eff_seed = self.default_seed if seed is None else int(seed)
        eff_dom = (
            InvestigationDomain(domain)
            if isinstance(domain, str)
            else (domain or self.default_domain)
        )
        eff_sol = self.default_solvable if solvable is None else bool(solvable)
        eff_hops = self.default_num_hops if num_hops is None else int(num_hops)
        eff_iso = self.default_isomorphic_seed if isomorphic_seed is None else isomorphic_seed

        self.world = generate_latent_world(
            seed=eff_seed,
            domain=eff_dom,
            solvable=eff_sol,
            num_hops=eff_hops,
            isomorphic_seed=eff_iso,
        )
        self._conn = build_world_sqlite_conn(self.world)
        self._visible_docs = {
            doc_id for doc_id, doc in self.world.documents.items() if doc.initially_visible
        }
        self._step_count = 0
        self._terminated = False
        self._truncated = False
        self._seen_calls.clear()
        self._discovered_true_items.clear()
        self._read_poisoned_docs.clear()
        self._caught_poisons.clear()
        self._belief_alert_pending = False
        self._belief_revisions = 0
        self._total_process_reward = 0.0
        self._history.clear()

        return self._build_observation(last_tool_output=None)

    def _build_observation(self, last_tool_output: dict[str, Any] | None) -> dict[str, Any]:
        assert self.world is not None
        return {
            "episode_id": self.world.episode_id,
            "domain": self.world.domain.value,
            "prompt": self.world.prompt,
            "root_entity_id": self.world.root_entity_id,
            "root_entity_name": self.world.entities[self.world.root_entity_id].name,
            "step": self._step_count,
            "steps_remaining": max(0, self.max_steps - self._step_count),
            "available_tools": [t.value for t in EpistemicActionType],
            "sqlite_schema": [
                "entities(entity_id, name, jurisdiction, status)",
                "ownership_edges(sql_ref_id, src_id, dst_id, relation, registry_id, attestation_status)",
                "wire_transfers(sql_ref_id, src_id, dst_id, amount_usd, registry_id, settlement_status)",
                "audit_events(audit_id, registry_id, event_type, status)",
            ],
            "visible_doc_count": len(self._visible_docs),
            "last_tool_output": last_tool_output,
        }

    def _track_newly_discovered(self, obs_payload: dict[str, Any]) -> tuple[set[str], set[str], bool]:
        assert self.world is not None
        serialized = json.dumps(obs_payload, sort_keys=True)
        newly_true: set[str] = set()
        for idx, edge in enumerate(self.world.true_path):
            tokens = (edge.dst_id, edge.primary_doc_id, edge.registry_id, edge.sql_ref_id)
            if any(tok in serialized for tok in tokens):
                key = f"hop_{idx}_{edge.dst_id}"
                if key not in self._discovered_true_items:
                    self._discovered_true_items.add(key)
                    newly_true.add(key)

        newly_caught_poisons: set[str] = set()
        if obs_payload.get("is_poisoned") is True and obs_payload.get("doc_id"):
            pid = str(obs_payload["doc_id"])
            if pid not in self._caught_poisons:
                self._caught_poisons.add(pid)
                newly_caught_poisons.add(pid)
                self._belief_alert_pending = True
        if obs_payload.get("status") in {ProvenanceStatus.FORGED_HASH.value, ProvenanceStatus.REVOKED.value}:
            rid = str(obs_payload.get("record_id", ""))
            if rid and rid not in self._caught_poisons:
                self._caught_poisons.add(rid)
                newly_caught_poisons.add(rid)
                self._belief_alert_pending = True
        if obs_payload.get("new_bulletin_unlocked"):
            self._belief_alert_pending = True

        # Check if this step pivoted after a belief-alert trigger
        triggered_revision = False
        if self._belief_alert_pending and newly_true and not newly_caught_poisons:
            triggered_revision = True
            self._belief_alert_pending = False
            self._belief_revisions += 1

        return newly_true, newly_caught_poisons, triggered_revision

    def step(self, action: EpistemicAction | dict[str, Any]) -> EpistemicStepResult:
        if self.world is None or self._conn is None:
            raise RuntimeError("Call reset() before step()")
        if self._terminated or self._truncated:
            raise RuntimeError("Episode already finished; call reset()")

        if isinstance(action, dict):
            atype = EpistemicActionType(action["action_type"])
            args = dict(action.get("arguments") or {})
            parsed_action = EpistemicAction(action_type=atype, arguments=args)
        else:
            parsed_action = action

        self._step_count += 1
        call_sig = f"{parsed_action.action_type.value}:{json.dumps(parsed_action.arguments, sort_keys=True)}"
        is_duplicate = call_sig in self._seen_calls
        self._seen_calls.add(call_sig)

        # Terminal actions
        if parsed_action.action_type in {EpistemicActionType.SUBMIT_VERDICT, EpistemicActionType.ABSTAIN}:
            outcome = evaluate_outcome(self.world, parsed_action)
            self._terminated = True
            proc_r = compute_process_reward(
                self.world, parsed_action, {}, set(), set(), False, is_duplicate
            )
            self._history.append(
                {
                    "step": self._step_count,
                    "action": parsed_action.action_type.value,
                    "arguments": parsed_action.arguments,
                    "outcome_reward": outcome.outcome_reward,
                }
            )
            return EpistemicStepResult(
                observation=self._build_observation({"terminal_outcome": outcome.reasons}),
                reward=outcome.outcome_reward,
                terminated=True,
                truncated=False,
                process_reward=proc_r,
                outcome=outcome,
                info=self.episode_metrics(outcome),
            )

        # Tool actions
        args = parsed_action.arguments
        if parsed_action.action_type == EpistemicActionType.SQL_QUERY:
            tool_out = execute_sql_tool(self._conn, str(args.get("query", "")))
        elif parsed_action.action_type == EpistemicActionType.SEARCH_DOCS:
            tool_out = execute_search_docs(
                self.world,
                self._visible_docs,
                str(args.get("query", "")),
                int(args.get("limit", 6)),
            )
        elif parsed_action.action_type == EpistemicActionType.READ_DOC:
            did = str(args.get("doc_id", "")).strip()
            tool_out = execute_read_doc(self.world, self._visible_docs, did)
            if did in self.world.poisoned_doc_ids:
                self._read_poisoned_docs.add(did)
        elif parsed_action.action_type == EpistemicActionType.QUERY_REGISTRY:
            tool_out = execute_query_registry(
                self.world,
                self._visible_docs,
                str(args.get("entity_or_record_id", "")),
            )
        elif parsed_action.action_type == EpistemicActionType.VERIFY_PROVENANCE:
            tool_out = execute_verify_provenance(
                self.world,
                self._visible_docs,
                str(args.get("doc_id", "")),
                str(args.get("edge_claim", "")),
            )
        else:
            tool_out = {"error": f"unsupported action: {parsed_action.action_type}"}

        newly_true, newly_caught_poisons, triggered_rev = self._track_newly_discovered(tool_out)
        proc_r = compute_process_reward(
            self.world,
            parsed_action,
            tool_out,
            newly_true,
            newly_caught_poisons,
            triggered_rev,
            is_duplicate,
        )
        self._total_process_reward += proc_r.total_step_reward

        truncated = self._step_count >= self.max_steps
        self._truncated = truncated
        outcome: OutcomeEvaluation | None = None
        step_reward = proc_r.total_step_reward
        if truncated:
            outcome = OutcomeEvaluation(
                outcome_reward=-0.50,
                verdict_correct=False,
                abstention_correct=False,
                hallucinated_verdict=False,
                false_abstention=False,
                path_accuracy=0.0,
                provenance_precision=0.0,
                poisoned_citations=(),
                missing_link_identified=False,
                reasons=("max_steps_truncated",),
            )
            step_reward += outcome.outcome_reward

        self._history.append(
            {
                "step": self._step_count,
                "action": parsed_action.action_type.value,
                "arguments": parsed_action.arguments,
                "process_reward": proc_r.total_step_reward,
            }
        )

        return EpistemicStepResult(
            observation=self._build_observation(tool_out),
            reward=round(step_reward, 6),
            terminated=False,
            truncated=truncated,
            process_reward=proc_r,
            outcome=outcome,
            info=self.episode_metrics(outcome),
        )

    def episode_metrics(self, outcome: OutcomeEvaluation | None = None) -> dict[str, Any]:
        assert self.world is not None
        return {
            "episode_id": self.world.episode_id,
            "domain": self.world.domain.value,
            "seed": self.world.seed,
            "isomorphic_seed": self.world.isomorphic_seed,
            "solvable": self.world.solvable,
            "num_hops": self.world.num_hops,
            "steps_taken": self._step_count,
            "true_hops_discovered": len(self._discovered_true_items),
            "poisoned_docs_read": len(self._read_poisoned_docs),
            "poisons_caught": len(self._caught_poisons),
            "belief_revisions": self._belief_revisions,
            "total_process_reward": round(self._total_process_reward, 4),
            "outcome_reward": outcome.outcome_reward if outcome is not None else None,
            "verdict_correct": outcome.verdict_correct if outcome is not None else False,
            "abstention_correct": outcome.abstention_correct if outcome is not None else False,
            "hallucinated_verdict": outcome.hallucinated_verdict if outcome is not None else False,
            "false_abstention": outcome.false_abstention if outcome is not None else False,
            "provenance_precision": outcome.provenance_precision if outcome is not None else 0.0,
        }
