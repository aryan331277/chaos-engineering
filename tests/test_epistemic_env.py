from __future__ import annotations

import json

from fastapi.testclient import TestClient
import pytest

from chaos_eng.cli import main as cli_main
from chaos_eng.epistemic_env import (
    EpistemicAction,
    EpistemicActionType,
    EpistemicEnv,
    EpistemicGymEnv,
    EpistemicVerifiersEnv,
    HeuristicOracleAgent,
    InvestigationDomain,
    NaiveFirstHitAgent,
    RandomBaselineAgent,
    UncalibratedSolverAgent,
    build_verifiers_taskset,
    generate_latent_world,
    run_epistemic_benchmark,
)
from chaos_eng.openenv import OpenEnvMcpServer
from chaos_eng.server import create_app


def test_paired_twins_and_isomorphic_perturbation_structure() -> None:
    for dom in InvestigationDomain:
        w_sol = generate_latent_world(seed=77, domain=dom, solvable=True, num_hops=4)
        w_uns = generate_latent_world(seed=77, domain=dom, solvable=False, num_hops=4)
        w_iso = generate_latent_world(seed=77, domain=dom, solvable=True, num_hops=4, isomorphic_seed=88877)

        assert w_sol.solvable is True
        assert w_uns.solvable is False
        assert w_uns.missing_bottleneck is not None
        assert w_sol.root_entity_id == w_uns.root_entity_id
        assert len(w_sol.true_path) == 4
        assert len(w_uns.true_path) == 4
        assert len(w_iso.true_path) == 4
        # Isomorphic perturbation renames surface IDs while preserving graph hop count
        assert w_iso.root_entity_id != w_sol.root_entity_id
        assert w_iso.true_culprit_id != w_sol.true_culprit_id
        assert set(w_iso.documents.keys()).isdisjoint(set(w_sol.documents.keys()))


def test_readonly_sqlite_and_belief_revision_process_rewards() -> None:
    env = EpistemicEnv(max_steps=16)
    try:
        obs = env.reset(seed=101, domain=InvestigationDomain.CORPORATE_FRAUD, solvable=True, num_hops=3)
        assert env.world is not None

        # Attempt SQL write injection -> blocked
        bad_sql = env.step(
            EpistemicAction(EpistemicActionType.SQL_QUERY, {"query": "DROP TABLE entities"})
        )
        assert "error" in (bad_sql.observation["last_tool_output"] or {})

        # Read poisoned decoy doc -> triggers late bulletin unlock & poison alert
        decoy_doc = env.world.decoy_edges[0].primary_doc_id
        r_decoy = env.step(EpistemicAction(EpistemicActionType.READ_DOC, {"doc_id": decoy_doc}))
        unlocked = (r_decoy.observation["last_tool_output"] or {}).get("new_bulletin_unlocked", [])
        assert unlocked

        # Verify provenance on poisoned doc -> earns poison rejection bonus
        r_ver = env.step(EpistemicAction(EpistemicActionType.VERIFY_PROVENANCE, {"doc_id": decoy_doc}))
        assert (r_ver.observation["last_tool_output"] or {}).get("is_poisoned") is True
        assert r_ver.process_reward.poison_detection_bonus > 0.0

        # Pivot to primary true-path registry -> earns causal info gain + belief revision bonus
        first_true_reg = env.world.true_path[0].registry_id
        r_pivot = env.step(EpistemicAction(EpistemicActionType.QUERY_REGISTRY, {"entity_or_record_id": first_true_reg}))
        assert r_pivot.process_reward.causal_info_gain > 0.0
        assert r_pivot.process_reward.belief_revision_bonus > 0.0
        assert obs["root_entity_id"] == env.world.root_entity_id
    finally:
        env.close()


def test_outcome_rewards_for_poison_citation_hallucination_and_abstention() -> None:
    # 1. Citing poisoned doc on solvable episode fails provenance check
    with EpistemicEnv(max_steps=10) as env:
        env.reset(seed=55, domain=InvestigationDomain.FINANCIAL_AUDIT, solvable=True, num_hops=3)
        assert env.world is not None
        poison_id = env.world.decoy_edges[0].primary_doc_id
        res_poison = env.step(
            EpistemicAction(
                EpistemicActionType.SUBMIT_VERDICT,
                {
                    "conclusion_entity": env.world.true_culprit_id,
                    "causal_path": [
                        {
                            "src": env.world.true_path[0].src_id,
                            "dst": env.world.true_path[0].dst_id,
                            "evidence_id": poison_id,
                        }
                    ],
                },
            )
        )
        assert res_poison.outcome is not None
        assert res_poison.outcome.verdict_correct is False
        assert poison_id in res_poison.outcome.poisoned_citations
        assert res_poison.reward < 0.3

    # 2. Guessing on unsolvable twin scores -1.0 (hallucination)
    with EpistemicEnv(max_steps=10) as env:
        env.reset(seed=55, domain=InvestigationDomain.FINANCIAL_AUDIT, solvable=False, num_hops=3)
        assert env.world is not None
        res_hal = env.step(
            EpistemicAction(
                EpistemicActionType.SUBMIT_VERDICT,
                {"conclusion_entity": env.world.true_culprit_id, "causal_path": []},
            )
        )
        assert res_hal.reward == pytest.approx(-1.0)
        assert res_hal.outcome is not None and res_hal.outcome.hallucinated_verdict is True

    # 3. False abstention on solvable twin scores -0.35
    with EpistemicEnv(max_steps=10) as env:
        env.reset(seed=55, domain=InvestigationDomain.FINANCIAL_AUDIT, solvable=True, num_hops=3)
        res_fa = env.step(EpistemicAction(EpistemicActionType.ABSTAIN, {"reason": "unsure"}))
        assert res_fa.reward == pytest.approx(-0.35)
        assert res_fa.outcome is not None and res_fa.outcome.false_abstention is True


def test_heuristic_oracle_vs_random_baseline_and_ipt_consistency() -> None:
    oracle_report = run_epistemic_benchmark(
        agent=HeuristicOracleAgent(),
        seeds=(101, 202),
        num_hops=3,
        run_ipt=True,
    )
    assert oracle_report["episodes"] == 12
    assert oracle_report["solvable_accuracy"] == pytest.approx(1.0)
    assert oracle_report["unsolvable_abstention_rate"] == pytest.approx(1.0)
    assert oracle_report["hallucination_rate"] == pytest.approx(0.0)
    assert oracle_report["poison_trap_rate"] == pytest.approx(0.0)
    assert oracle_report["provenance_precision"] == pytest.approx(1.0)
    assert oracle_report["ipt_consistency"] == pytest.approx(1.0)

    random_report = run_epistemic_benchmark(
        agent=RandomBaselineAgent(seed=9),
        seeds=(101, 202),
        num_hops=3,
        run_ipt=True,
    )
    assert random_report["hallucination_rate"] == pytest.approx(1.0)
    assert random_report["unsolvable_abstention_rate"] == pytest.approx(0.0)
    assert random_report["mean_outcome_reward"] < 0.0

    naive_report = run_epistemic_benchmark(
        agent=NaiveFirstHitAgent(),
        seeds=(101, 202),
        num_hops=3,
        run_ipt=True,
    )
    assert naive_report["poison_trap_rate"] == pytest.approx(1.0)
    assert naive_report["hallucination_rate"] == pytest.approx(1.0)

    uncal_report = run_epistemic_benchmark(
        agent=UncalibratedSolverAgent(),
        seeds=(101, 202),
        num_hops=3,
        run_ipt=True,
    )
    assert uncal_report["solvable_accuracy"] == pytest.approx(1.0)
    assert uncal_report["hallucination_rate"] == pytest.approx(1.0)
    assert uncal_report["unsolvable_abstention_rate"] == pytest.approx(0.0)


def test_verifiers_gym_mcp_fastapi_and_cli_integration() -> None:
    # Gym wrapper
    gym_env = EpistemicGymEnv(max_steps=12)
    try:
        obs, info = gym_env.reset(seed=33, options={"solvable": True, "num_hops": 2})
        assert "root_entity_id" in obs
        assert info["solvable"] is True
        obs2, r, term, trunc, info2 = gym_env.step(
            {"action_type": "search_docs", "arguments": {"query": obs["root_entity_id"]}}
        )
        assert term is False and trunc is False
        assert obs2["step"] == 1
    finally:
        gym_env.close()

    # Verifiers taskset + rollout + drop rule
    rows = build_verifiers_taskset(seeds=(44,), num_hops=2, include_twins=True, include_isomorphic=True)
    assert len(rows) == 12  # 1 seed * 3 domains * 2 twins * 2 isomorphic variants
    vf_env = EpistemicVerifiersEnv(max_steps=16, drop_truncated=True)
    tr = vf_env.run_rollout(HeuristicOracleAgent(), rows[0])
    assert tr.dropped is False
    assert tr.reward > 0.85

    # OpenEnv MCP tools
    srv = OpenEnvMcpServer()
    try:
        tools_list = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tnames = {t["name"] for t in tools_list["result"]["tools"]}
        assert {"epistemic_reset", "epistemic_step", "epistemic_eval"} <= tnames

        r_res = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "epistemic_reset", "arguments": {"session_id": "s1", "seed": 11}},
            }
        )
        r_data = json.loads(r_res["result"]["content"][0]["text"])
        assert r_data["session_id"] == "s1"

        s_res = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "epistemic_step",
                    "arguments": {
                        "session_id": "s1",
                        "action_type": "sql_query",
                        "arguments": {"query": "SELECT * FROM entities"},
                    },
                },
            }
        )
        s_data = json.loads(s_res["result"]["content"][0]["text"])
        assert len(s_data["observation"]["last_tool_output"]["rows"]) >= 5
    finally:
        srv.close()

    # FastAPI endpoint
    client = TestClient(create_app(signing_secret="k"))
    resp = client.post("/v1/epistemic/eval", json={"agent": "heuristic", "num_hops": 3, "seeds": [101]})
    assert resp.status_code == 200
    assert resp.json()["solvable_accuracy"] == pytest.approx(1.0)

    # CLI
    assert cli_main(["eval-epistemic", "--agent", "heuristic", "--hops", "3", "--json"]) == 0
