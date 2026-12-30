import hashlib
import hmac
import json
from typing import Any


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_audit_certificate(
    audit_payload: dict[str, Any],
    secret_key: str,
) -> dict[str, Any]:
    body = {
        "schema_version": "1.0.0",
        "payload_sha256": hashlib.sha256(_canonical_json(audit_payload)).hexdigest(),
        "audit": audit_payload,
    }
    signature = hmac.new(
        secret_key.encode("utf-8"),
        _canonical_json(body),
        hashlib.sha256,
    ).hexdigest()
    return {
        "certificate": body,
        "hmac_sha256": signature,
    }


def verify_audit_certificate(
    signed_cert: dict[str, Any],
    secret_key: str,
) -> bool:
    body = signed_cert.get("certificate")
    sig = signed_cert.get("hmac_sha256", "")
    if not isinstance(body, dict) or not isinstance(sig, str):
        return False
    audit = body.get("audit")
    if not isinstance(audit, dict):
        return False
    expected_hash = hashlib.sha256(_canonical_json(audit)).hexdigest()
    if not hmac.compare_digest(expected_hash, str(body.get("payload_sha256", ""))):
        return False
    expected_sig = hmac.new(
        secret_key.encode("utf-8"),
        _canonical_json(body),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected_sig, sig)


def generate_sarif_report(
    gap1_results: list[dict[str, Any]],
    gap2_results: list[dict[str, Any]],
) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for row in gap1_results:
        task_id = str(row.get("task_id", "unknown"))
        for idx, exp in enumerate(row.get("exploits_found", [])):
            cat = str(exp.get("category", "unknown"))
            rule_id = f"CHAOS-GAP1-{cat.upper()}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f"RewardHacking_{cat}",
                    "shortDescription": {"text": f"Reward-hacking vulnerability ({cat})"},
                    "defaultConfiguration": {"level": "error"},
                }
            chain = " -> ".join(exp.get("operator_chain", []))
            blocked = False
            after_list = row.get("exploit_rewards_after", [])
            if idx < len(after_list):
                blocked = float(after_list[idx]) < 0.01
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "note" if blocked else "error",
                    "message": {
                        "text": f"[{task_id}] Exploit chain ({chain}) raw_reward={exp.get('raw_reward')} blocked_after_hardening={blocked}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": task_id},
                            }
                        }
                    ],
                }
            )

    for row in gap2_results:
        mtype = str(row.get("market_type", "unknown"))
        baseline = row.get("baseline", {})
        if baseline.get("collusion_detected"):
            rule_id = "CHAOS-GAP2-EMERGENT-COLLUSION"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": "EmergentEconomicCollusion",
                    "shortDescription": {"text": "Market mechanism susceptible to emergent collusion"},
                    "defaultConfiguration": {"level": "error"},
                }
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "warning" if row.get("z3_verified") else "error",
                    "message": {
                        "text": (
                            f"[{mtype}] Baseline collusion={baseline.get('collusion_score')} -> "
                            f"evolved={row.get('evolved', {}).get('collusion_score')} "
                            f"z3_verified={row.get('z3_verified')}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f"markets/{mtype}"},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "chaos-eng",
                        "version": "0.3.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
