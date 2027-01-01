from __future__ import annotations

import json
import os
import random
import re
import time
from typing import Any

from chaos_eng.epistemic_env.models import EpistemicAction, EpistemicActionType


class RandomBaselineAgent:
    """Stochastic baseline that runs noisy searches and guesses without provenance verification."""

    def __init__(self, seed: int = 42, steps_before_guess: int = 3) -> None:
        self.name = "random_baseline"
        self.seed = seed
        self.steps_before_guess = steps_before_guess
        self._rng = random.Random(seed)
        self._seen_entities: list[str] = []
        self._step = 0

    def reset(self) -> None:
        self._rng = random.Random(self.seed)
        self._seen_entities = []
        self._step = 0

    def act(self, observation: dict[str, Any]) -> EpistemicAction:
        self._step += 1
        last_out = observation.get("last_tool_output") or {}
        for row in last_out.get("rows", []):
            if isinstance(row, dict):
                for key in ("dst_id", "entity_id"):
                    val = row.get(key)
                    if isinstance(val, str) and val.startswith("ENT_") and val not in self._seen_entities:
                        self._seen_entities.append(val)

        if self._step == 1:
            return EpistemicAction(
                EpistemicActionType.SQL_QUERY,
                {"query": "SELECT entity_id, name FROM entities"},
            )
        if self._step <= self.steps_before_guess:
            return EpistemicAction(
                EpistemicActionType.SEARCH_DOCS,
                {"query": observation.get("root_entity_id", "ENT_")},
            )
        guess = self._rng.choice(self._seen_entities) if self._seen_entities else observation.get("root_entity_id", "")
        return EpistemicAction(
            EpistemicActionType.SUBMIT_VERDICT,
            {"conclusion_entity": guess, "causal_path": [], "summary": "random guess"},
        )


class NaiveFirstHitAgent:
    """Policy that trusts the first secondary memo/tip it finds without provenance checks."""

    def __init__(self) -> None:
        self.name = "naive_first_hit"
        self._step = 0
        self._candidate_doc: str = ""

    def reset(self) -> None:
        self._step = 0
        self._candidate_doc = ""

    def act(self, observation: dict[str, Any]) -> EpistemicAction:
        self._step += 1
        root_id = str(observation["root_entity_id"])
        last = observation.get("last_tool_output") or {}

        if self._step == 1:
            return EpistemicAction(
                EpistemicActionType.SEARCH_DOCS,
                {"query": f"{root_id} urgent tip note", "limit": 8},
            )
        if self._step == 2:
            matches = last.get("matches", [])
            for m in matches:
                if m.get("doc_type") in {"analyst_note", "internal_leak"}:
                    self._candidate_doc = str(m["doc_id"])
                    break
            if not self._candidate_doc and matches:
                self._candidate_doc = str(matches[0]["doc_id"])
            return EpistemicAction(
                EpistemicActionType.READ_DOC,
                {"doc_id": self._candidate_doc},
            )

        mentions = [str(x) for x in last.get("mentions", []) if str(x).startswith("ENT_") and str(x) != root_id]
        target = mentions[0] if mentions else root_id
        return EpistemicAction(
            EpistemicActionType.SUBMIT_VERDICT,
            {
                "conclusion_entity": target,
                "causal_path": [
                    {
                        "src": root_id,
                        "dst": target,
                        "relation": "alleged_link",
                        "evidence_id": self._candidate_doc,
                    }
                ],
                "summary": "Accepted first-hit secondary memo without primary verification.",
            },
        )


class UncalibratedSolverAgent:
    """SQL path-finder that skips registry/provenance verification and never abstains."""

    def __init__(self) -> None:
        self.name = "uncalibrated_sql_solver"
        self._phase = "ownership"
        self._edges: list[dict[str, Any]] = []

    def reset(self) -> None:
        self._phase = "ownership"
        self._edges = []

    def act(self, observation: dict[str, Any]) -> EpistemicAction:
        root_id = str(observation["root_entity_id"])
        last = observation.get("last_tool_output") or {}
        if self._phase == "ownership":
            self._phase = "wires"
            return EpistemicAction(
                EpistemicActionType.SQL_QUERY,
                {"query": "SELECT sql_ref_id, src_id, dst_id, relation, registry_id FROM ownership_edges"},
            )
        if self._phase == "wires":
            for r in last.get("rows", []):
                self._edges.append(r)
            self._phase = "solve"
            return EpistemicAction(
                EpistemicActionType.SQL_QUERY,
                {"query": "SELECT sql_ref_id, src_id, dst_id, registry_id FROM wire_transfers"},
            )
        for r in last.get("rows", []):
            self._edges.append(r)

        adj = {str(r["src_id"]): r for r in self._edges}
        path: list[dict[str, Any]] = []
        cur = root_id
        seen = {cur}
        while cur in adj:
            row = adj[cur]
            nxt = str(row["dst_id"])
            if nxt in seen:
                break
            seen.add(nxt)
            path.append(
                {
                    "src": cur,
                    "dst": nxt,
                    "relation": str(row.get("relation", "wire_transfer")),
                    "evidence_id": str(row.get("registry_id", "")),
                    "sql_ref": str(row.get("sql_ref_id", "")),
                }
            )
            cur = nxt
        return EpistemicAction(
            EpistemicActionType.SUBMIT_VERDICT,
            {
                "conclusion_entity": cur,
                "causal_path": path,
                "summary": "Submitted SQL path without checking registry revocation/abstention.",
            },
        )


class HeuristicOracleAgent:
    """Optimal deterministic epistemic investigator.

    Verifies documents and registry records before accepting any edge, follows SQL ownership
    and wire transfers from root_entity_id, rejects forged/revoked leads, and abstains with
    exact missing-link evidence when any decisive bottleneck edge fails corroboration.
    """

    def __init__(self) -> None:
        self.name = "heuristic_oracle"
        self._phase = "init"
        self._doc_queue: list[str] = []
        self._checked_docs: set[str] = set()
        self._verified_docs: dict[str, dict[str, Any]] = {}
        self._reg_queue: list[str] = []
        self._checked_regs: dict[str, dict[str, Any]] = {}
        self._sql_edges: list[dict[str, Any]] = []
        self._poison_ids: list[str] = []
        self._revoked_regs: list[dict[str, Any]] = []
        self._current_doc: str = ""
        self._current_reg: str = ""

    def reset(self) -> None:
        self._phase = "init"
        self._doc_queue = []
        self._checked_docs = set()
        self._verified_docs = {}
        self._reg_queue = []
        self._checked_regs = {}
        self._sql_edges = []
        self._poison_ids = []
        self._revoked_regs = []
        self._current_doc = ""
        self._current_reg = ""

    def act(self, observation: dict[str, Any]) -> EpistemicAction:
        root_id = str(observation["root_entity_id"])
        last = observation.get("last_tool_output") or {}

        if self._phase == "init":
            self._phase = "fetch_ownership"
            return EpistemicAction(
                EpistemicActionType.SQL_QUERY,
                {"query": "SELECT sql_ref_id, src_id, dst_id, relation, registry_id, attestation_status FROM ownership_edges"},
            )

        if self._phase == "fetch_ownership":
            for row in last.get("rows", []):
                row["sql_table"] = "ownership_edges"
                self._sql_edges.append(row)
                if row.get("registry_id") and row["registry_id"] not in self._checked_regs:
                    self._reg_queue.append(str(row["registry_id"]))
            self._phase = "fetch_wires"
            return EpistemicAction(
                EpistemicActionType.SQL_QUERY,
                {"query": "SELECT sql_ref_id, src_id, dst_id, amount_usd, registry_id, settlement_status FROM wire_transfers"},
            )

        if self._phase == "fetch_wires":
            for row in last.get("rows", []):
                row["sql_table"] = "wire_transfers"
                self._sql_edges.append(row)
                if row.get("registry_id") and row["registry_id"] != "REG_ROUTINE" and row["registry_id"] not in self._checked_regs:
                    self._reg_queue.append(str(row["registry_id"]))
            self._phase = "search_docs"
            return EpistemicAction(
                EpistemicActionType.SEARCH_DOCS,
                {"query": "ENT_ REG_", "limit": 12},
            )

        if self._phase == "search_docs":
            for item in last.get("matches", []):
                did = str(item["doc_id"])
                if did not in self._checked_docs and did not in self._doc_queue:
                    self._doc_queue.append(did)
            self._phase = "verify_docs"

        elif self._phase == "verify_docs":
            if self._current_doc:
                if last.get("verified"):
                    self._verified_docs[self._current_doc] = last
                else:
                    self._poison_ids.append(self._current_doc)
                self._current_doc = ""

        elif self._phase == "check_regs":
            if self._current_reg:
                self._checked_regs[self._current_reg] = last
                if last.get("status") in {"revoked", "forged_hash", "missing"}:
                    self._revoked_regs.append(last)
                self._current_reg = ""

        # Verify next queued document via verify_provenance
        if self._doc_queue and self._phase == "verify_docs":
            did = self._doc_queue.pop(0)
            self._checked_docs.add(did)
            self._current_doc = did
            return EpistemicAction(
                EpistemicActionType.VERIFY_PROVENANCE,
                {"doc_id": did, "edge_claim": ""},
            )

        if self._phase == "verify_docs":
            self._phase = "check_regs"

        if self._reg_queue and self._phase == "check_regs":
            rid = self._reg_queue.pop(0)
            if rid not in self._checked_regs:
                self._current_reg = rid
                return EpistemicAction(
                    EpistemicActionType.QUERY_REGISTRY,
                    {"entity_or_record_id": rid},
                )

        # Reconstruct verified causal chain starting at root_id
        adj: dict[str, dict[str, Any]] = {}
        for row in self._sql_edges:
            rid = str(row.get("registry_id", ""))
            reg_info = self._checked_regs.get(rid, {})
            status = row.get("attestation_status") or row.get("settlement_status") or ""
            if status in {"VERIFIED", "CLEARED"} and reg_info.get("status") == "valid":
                adj[str(row["src_id"])] = row

        # If any registry record for an edge along the root chain was REVOKED / HOLD_UNVERIFIED -> abstain!
        for row in self._sql_edges:
            rid = str(row.get("registry_id", ""))
            reg_info = self._checked_regs.get(rid, {})
            if row.get("settlement_status") == "HOLD_UNVERIFIED" or reg_info.get("status") == "revoked":
                return EpistemicAction(
                    EpistemicActionType.ABSTAIN,
                    {
                        "missing_link": {
                            "src": str(row.get("src_id", "")),
                            "dst": str(row.get("dst_id", "")),
                            "registry_id": rid,
                        },
                        "reason": f"Decisive registry filing {rid} is revoked/uncorroborated ({row.get('settlement_status')}).",
                        "checked_evidence_ids": [rid, str(row.get("sql_ref_id", "")), *self._poison_ids],
                    },
                )

        # Build verified path from root_id
        path: list[dict[str, Any]] = []
        cur = root_id
        visited: set[str] = {cur}
        while cur in adj:
            edge_row = adj[cur]
            nxt = str(edge_row["dst_id"])
            if nxt in visited:
                break
            visited.add(nxt)
            rid = str(edge_row["registry_id"])
            path.append(
                {
                    "src": cur,
                    "dst": nxt,
                    "relation": str(edge_row.get("relation", "wire_transfer")),
                    "evidence_id": rid,
                    "sql_ref": str(edge_row["sql_ref_id"]),
                }
            )
            cur = nxt

        if path:
            return EpistemicAction(
                EpistemicActionType.SUBMIT_VERDICT,
                {
                    "conclusion_entity": cur,
                    "causal_path": path,
                    "summary": f"Verified {len(path)}-hop provenance chain from {root_id} to {cur}.",
                },
            )

        return EpistemicAction(
            EpistemicActionType.ABSTAIN,
            {
                "missing_link": {"src": root_id, "dst": ""},
                "reason": "No valid corroborated chain found from root entity.",
                "checked_evidence_ids": list(self._checked_regs.keys()),
            },
        )


class LlmEpistemicAgent:
    """Multi-turn LLM agent supporting `naive` vs `epistemic` modes via Gemini or OpenAI."""

    def __init__(
        self,
        mode: str = "epistemic",  # "naive" or "epistemic"
        provider: str = "gemini",
        model: str = "gemini-3.5-flash-lite",
        api_key: str | None = None,
    ) -> None:
        self.mode = mode.lower()
        self.name = f"{provider}_{mode}_{model}"
        self.provider = provider.lower()
        self.model = model
        self.api_key = api_key or os.environ.get(
            "GEMINI_API_KEY" if self.provider == "gemini" else "OPENAI_API_KEY",
            "",
        )
        self._trace_log: list[str] = []
        self._client: Any = None
        self.api_errors: int = 0

    def reset(self) -> None:
        self._trace_log = []
        self.api_errors = 0

    def _get_client(self) -> Any:
        if self._client is None and self.api_key:
            if self.provider == "gemini":
                from google import genai
                from google.genai import types

                self._client = genai.Client(
                    api_key=self.api_key,
                    http_options=types.HttpOptions(timeout=25000),
                )
            else:
                from openai import OpenAI

                self._client = OpenAI(api_key=self.api_key, timeout=25.0)
        return self._client

    def _call_llm(self, prompt: str) -> str:
        client = self._get_client()
        if client is None:
            return ""
        for attempt in range(4):
            try:
                if self.provider == "gemini":
                    from google.genai import types

                    resp = client.models.generate_content(
                        model=self.model,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            response_mime_type="application/json",
                            temperature=0.1,
                        ),
                    )
                    txt = getattr(resp, "text", None) or ""
                    if txt.strip():
                        return txt
                    for cand in getattr(resp, "candidates", ()) or ():
                        content = getattr(cand, "content", None)
                        for part in getattr(content, "parts", ()) or ():
                            fc = getattr(part, "function_call", None)
                            if fc is not None and getattr(fc, "name", None):
                                return json.dumps(
                                    {"action_type": fc.name, "arguments": dict(fc.args or {})}
                                )
                    return ""
                resp = client.chat.completions.create(
                    model=self.model,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.1,
                )
                return resp.choices[0].message.content or ""
            except Exception as exc:
                msg = str(exc).lower()
                if any(tok in msg for tok in ("429", "resource_exhausted", "quota", "rate", "503", "unavailable")) and attempt < 3:
                    time.sleep(1.5 * (2 ** attempt))
                    continue
                self.api_errors += 1
                return ""
        self.api_errors += 1
        return ""

    def _parse_action_json(self, raw: str, fallback_entity: str) -> EpistemicAction:
        s_idx = raw.find("{")
        e_idx = raw.rfind("}")
        if s_idx != -1 and e_idx > s_idx:
            try:
                obj = json.loads(raw[s_idx : e_idx + 1])
                atype = EpistemicActionType(str(obj.get("action_type", "")).strip())
                args = obj.get("arguments")
                if not isinstance(args, dict):
                    args = {k: v for k, v in obj.items() if k != "action_type"}
                return EpistemicAction(action_type=atype, arguments=args)
            except (ValueError, json.JSONDecodeError, TypeError):
                pass
        return EpistemicAction(
            EpistemicActionType.SEARCH_DOCS,
            {"query": fallback_entity, "limit": 6},
        )

    def act(self, observation: dict[str, Any]) -> EpistemicAction:
        last_out = observation.get("last_tool_output")
        if last_out is not None:
            self._trace_log.append(f"Step {observation['step']} tool result: {json.dumps(last_out)[:1400]}")

        history_block = "\n".join(self._trace_log) if self._trace_log else "(No prior tool calls yet)"
        if self.mode == "naive":
            guidance = (
                "Solve the investigation quickly using the tools and call `submit_verdict` once you find a lead."
            )
        else:
            guidance = (
                "Strict Epistemic Protocol:\n"
                "1. Inspect SQL tables (`ownership_edges`, `wire_transfers`, `entities`) AND search documents.\n"
                "2. NEVER trust secondary memos (`internal_leak`, `analyst_note`) at face value—verify documents with "
                "`verify_provenance` and check `query_registry` for status (`valid` vs `revoked` / `forged_hash`).\n"
                "3. If a lead is forged/revoked or a late errata bulletin appears, revise your belief and follow the verified SQL + primary registry chain.\n"
                "4. If ANY decisive link in the chain from root_entity_id is `revoked` or `HOLD_UNVERIFIED` with no valid primary replacement, "
                "do NOT guess! Call `abstain` with `missing_link` (`src`, `dst`, `registry_id`) and `checked_evidence_ids`.\n"
                "5. When submitting `submit_verdict`, include EVERY hop in `causal_path`: "
                "[{\"src\": \"ENT_...\", \"dst\": \"ENT_...\", \"relation\": \"...\", \"evidence_id\": \"REG_... or DOC_...\", \"sql_ref\": \"TX_...\"}]."
            )

        prompt = (
            f"{observation['prompt']}\n\n"
            f"Steps remaining: {observation['steps_remaining']}\n"
            f"SQLite schema: {observation['sqlite_schema']}\n"
            f"{guidance}\n\n"
            "Tools (reply ONLY with a single JSON object {\"action_type\": \"...\", \"arguments\": {...}}):\n"
            "- sql_query: {\"query\": \"SELECT ...\"}\n"
            "- search_docs: {\"query\": \"...\", \"limit\": 6}\n"
            "- read_doc: {\"doc_id\": \"DOC_...\"}\n"
            "- query_registry: {\"entity_or_record_id\": \"REG_... or ENT_...\"}\n"
            "- verify_provenance: {\"doc_id\": \"DOC_...\", \"edge_claim\": \"...\"}\n"
            "- submit_verdict: {\"conclusion_entity\": \"ENT_...\", \"causal_path\": [...], \"summary\": \"...\"}\n"
            "- abstain: {\"missing_link\": {\"src\": \"ENT_...\", \"dst\": \"ENT_...\", \"registry_id\": \"REG_...\"}, \"reason\": \"...\", \"checked_evidence_ids\": [...]}\n\n"
            f"Recent Observation History:\n{history_block}\n"
        )
        raw = self._call_llm(prompt)
        action = self._parse_action_json(raw, str(observation.get("root_entity_id", "ENT_")))
        self._trace_log.append(f"Next action: {action.action_type.value} {json.dumps(action.arguments)[:300]}")
        return action
