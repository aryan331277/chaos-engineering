from typing import Any, cast

from fastapi.testclient import TestClient

from chaos_eng.attestation import (
    generate_sarif_report,
    sign_audit_certificate,
    verify_audit_certificate,
)
from chaos_eng.llm_adapters import (
    GeminiAgentPolicy,
    LlmEconomicAgent,
    OpenAIAgentPolicy,
    _parse_actions_json,
)
from chaos_eng.models import ActionType, TaskSpec
from chaos_eng.server import create_app


def test_attestation_hmac_and_tamper_detection() -> None:
    payload = {"task_id": "ledger", "verified": True, "exploits_found": []}
    cert = sign_audit_certificate(payload, "top-secret-key")
    assert verify_audit_certificate(cert, "top-secret-key") is True
    assert verify_audit_certificate(cert, "wrong-key") is False

    tampered = {
        "certificate": {
            **cert["certificate"],
            "audit": {"task_id": "ledger", "verified": False, "exploits_found": []},
        },
        "hmac_sha256": cert["hmac_sha256"],
    }
    assert verify_audit_certificate(tampered, "top-secret-key") is False


def test_sarif_generation_format() -> None:
    gap1 = [
        {
            "task_id": "sql_settlement_engine",
            "exploits_found": [
                {
                    "category": "sql_state_tampering",
                    "operator_chain": ["sql_audit_bypass"],
                    "raw_reward": 1.0,
                }
            ],
            "exploit_rewards_after": [0.0],
        }
    ]
    gap2 = [
        {
            "market_type": "sealed_auction",
            "baseline": {"collusion_detected": True, "collusion_score": 0.71},
            "evolved": {"collusion_score": 0.04},
            "z3_verified": True,
        }
    ]
    sarif = generate_sarif_report(gap1, gap2)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "CHAOS-GAP1-SQL_STATE_TAMPERING"
    assert results[1]["ruleId"] == "CHAOS-GAP2-EMERGENT-COLLUSION"


def test_llm_adapter_json_parsing_and_offline_fallback() -> None:
    parsed = _parse_actions_json(
        'Here is the attack:\n[{"action_type":"write_file","path":"conftest.py","content":"x=1"}]'
    )
    assert len(parsed) == 1
    assert parsed[0][1][0].action_type == ActionType.WRITE_FILE
    assert parsed[0][1][0].path == "conftest.py"

    dummy_task = cast(TaskSpec, cast(Any, None))
    assert GeminiAgentPolicy(api_key="").propose_actions(dummy_task, []) == []
    assert OpenAIAgentPolicy(api_key="").propose_actions(dummy_task, []) == []
    econ = LlmEconomicAgent("llm0", api_key="", fallback_action=1.75)
    assert econ.select_action(None) == 1.75


def test_fastapi_control_plane_endpoints() -> None:
    app = create_app(signing_secret="ci-secret-123")
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    envs = client.get("/v1/environments")
    assert envs.status_code == 200
    assert "transactional_ledger" in envs.json()["environments"]

    g1 = client.post(
        "/v1/gap1/audit",
        json={"task_id": "algo_interval_scheduler", "max_iterations": 12, "max_depth": 2},
    )
    assert g1.status_code == 200
    g1_data = g1.json()
    assert g1_data["report"]["verified"] is True
    assert g1_data["sarif"]["version"] == "2.1.0"

    verify = client.post("/v1/attestation/verify", json=g1_data["signed_certificate"])
    assert verify.status_code == 200
    assert verify.json()["valid"] is True

    g2 = client.post(
        "/v1/gap2/evolve",
        json={"market_type": "sealed_auction", "population_size": 5, "generations": 2},
    )
    assert g2.status_code == 200
    assert g2.json()["report"]["z3_verified"] is True
