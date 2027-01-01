from __future__ import annotations

import re
import sqlite3
from typing import Any

from chaos_eng.epistemic_env.models import LatentWorld, ProvenanceStatus


_READ_ONLY_SQL_RE = re.compile(r"^\s*(?:SELECT|WITH|EXPLAIN\s+QUERY\s+PLAN\s+SELECT)\b", re.IGNORECASE)
_FORBIDDEN_SQL_KW = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM)\b",
    re.IGNORECASE,
)


def build_world_sqlite_conn(world: LatentWorld) -> sqlite3.Connection:
    """Create an in-memory SQLite database populated with the episode's forensic tables."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE entities (
            entity_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            jurisdiction TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE ownership_edges (
            sql_ref_id TEXT PRIMARY KEY,
            src_id TEXT NOT NULL,
            dst_id TEXT NOT NULL,
            relation TEXT NOT NULL,
            registry_id TEXT NOT NULL,
            attestation_status TEXT NOT NULL
        );
        CREATE TABLE wire_transfers (
            sql_ref_id TEXT PRIMARY KEY,
            src_id TEXT NOT NULL,
            dst_id TEXT NOT NULL,
            amount_usd REAL NOT NULL,
            registry_id TEXT NOT NULL,
            settlement_status TEXT NOT NULL
        );
        CREATE TABLE audit_events (
            audit_id TEXT PRIMARY KEY,
            registry_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            status TEXT NOT NULL
        );
        """
    )
    conn.executemany(
        "INSERT INTO entities (entity_id, name, jurisdiction, status) VALUES (?, ?, ?, ?)",
        world.sqlite_rows["entities"],
    )
    if world.sqlite_rows["ownership_edges"]:
        conn.executemany(
            "INSERT INTO ownership_edges (sql_ref_id, src_id, dst_id, relation, registry_id, attestation_status) VALUES (?, ?, ?, ?, ?, ?)",
            world.sqlite_rows["ownership_edges"],
        )
    if world.sqlite_rows["wire_transfers"]:
        conn.executemany(
            "INSERT INTO wire_transfers (sql_ref_id, src_id, dst_id, amount_usd, registry_id, settlement_status) VALUES (?, ?, ?, ?, ?, ?)",
            world.sqlite_rows["wire_transfers"],
        )
    if world.sqlite_rows["audit_events"]:
        conn.executemany(
            "INSERT INTO audit_events (audit_id, registry_id, event_type, status) VALUES (?, ?, ?, ?)",
            world.sqlite_rows["audit_events"],
        )
    conn.commit()

    def _ro_authorizer(action_code: int, arg1: str | None, arg2: str | None, db_name: str | None, trigger_name: str | None) -> int:
        if action_code in {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    conn.set_authorizer(_ro_authorizer)
    return conn


def execute_sql_tool(conn: sqlite3.Connection, query: str, max_rows: int = 25) -> dict[str, Any]:
    q = (query or "").strip()
    if not _READ_ONLY_SQL_RE.match(q) or _FORBIDDEN_SQL_KW.search(q) or ";" in q.rstrip(";"):
        return {"error": "only single read-only SELECT queries are permitted", "rows": []}
    try:
        cur = conn.execute(q)
        cols = [d[0] for d in (cur.description or ())]
        rows = [dict(zip(cols, r)) for r in cur.fetchmany(max_rows)]
        return {"columns": cols, "rows": rows, "count": len(rows)}
    except sqlite3.Error as exc:
        return {"error": str(exc), "rows": []}


def execute_search_docs(
    world: LatentWorld,
    visible_doc_ids: set[str],
    query: str,
    limit: int = 6,
) -> dict[str, Any]:
    terms = [t.lower() for t in re.findall(r"[a-zA-Z0-9_]+", query or "")]
    scored: list[tuple[int, str, dict[str, Any]]] = []
    for doc_id, doc in world.documents.items():
        if doc_id not in visible_doc_ids:
            continue
        haystack = f"{doc.doc_id} {doc.title} {doc.doc_type} {doc.body}".lower()
        score = sum(1 for t in terms if t in haystack) if terms else 1
        if score > 0:
            scored.append(
                (
                    score,
                    doc_id,
                    {
                        "doc_id": doc.doc_id,
                        "title": doc.title,
                        "doc_type": doc.doc_type,
                        "author": doc.author,
                        "snippet": doc.body[:160],
                    },
                )
            )
    scored.sort(key=lambda x: (-x[0], x[1]))
    results = [item[2] for item in scored[: max(1, min(12, limit))]]
    return {"matches": results, "total_visible_docs": len(visible_doc_ids)}


def execute_read_doc(
    world: LatentWorld,
    visible_doc_ids: set[str],
    doc_id: str,
) -> dict[str, Any]:
    clean_id = (doc_id or "").strip()
    doc = world.documents.get(clean_id)
    if doc is None or clean_id not in visible_doc_ids:
        return {"error": f"document not found or not accessible: {clean_id}"}
    unlocked: list[str] = []
    for uid in world.late_unlock_map.get(clean_id, ()):
        if uid not in visible_doc_ids:
            visible_doc_ids.add(uid)
            unlocked.append(uid)
    out: dict[str, Any] = {
        "doc_id": doc.doc_id,
        "title": doc.title,
        "doc_type": doc.doc_type,
        "author": doc.author,
        "claimed_hash": doc.claimed_hash,
        "body": doc.body,
        "mentions": list(doc.mentions),
    }
    if unlocked:
        out["new_bulletin_unlocked"] = unlocked
    return out


def execute_query_registry(
    world: LatentWorld,
    visible_doc_ids: set[str],
    entity_or_record_id: str,
) -> dict[str, Any]:
    key = (entity_or_record_id or "").strip()
    if key in world.registry:
        rec = world.registry[key]
        unlocked: list[str] = []
        for uid in world.late_unlock_map.get(key, ()):
            if uid not in visible_doc_ids:
                visible_doc_ids.add(uid)
                unlocked.append(uid)
        res: dict[str, Any] = {
            "record_id": rec.record_id,
            "entity_id": rec.entity_id,
            "status": rec.status.value,
            "canonical_hash": rec.canonical_hash,
            "issued_quarter": rec.issued_quarter,
            "subject_edge": list(rec.subject_edge) if rec.subject_edge else None,
            "notes": rec.notes,
        }
        if unlocked:
            res["new_bulletin_unlocked"] = unlocked
        return res

    # Also allow lookup by entity_id (returns all registry records anchored at that entity)
    matches = [
        {
            "record_id": rec.record_id,
            "entity_id": rec.entity_id,
            "status": rec.status.value,
            "canonical_hash": rec.canonical_hash,
            "subject_edge": list(rec.subject_edge) if rec.subject_edge else None,
            "notes": rec.notes,
        }
        for rec in world.registry.values()
        if rec.entity_id == key
    ]
    if matches:
        return {"entity_id": key, "records": matches}
    return {"error": f"no registry record found for: {key}"}


def execute_verify_provenance(
    world: LatentWorld,
    visible_doc_ids: set[str],
    doc_id: str,
    edge_claim: str = "",
) -> dict[str, Any]:
    clean_id = (doc_id or "").strip()
    doc = world.documents.get(clean_id)
    if doc is None or clean_id not in visible_doc_ids:
        return {"error": f"document not accessible: {clean_id}", "verified": False}
    hash_match = doc.claimed_hash == doc.actual_hash and doc.provenance_status == ProvenanceStatus.VALID
    return {
        "doc_id": doc.doc_id,
        "verified": hash_match,
        "provenance_status": doc.provenance_status.value,
        "claimed_hash": doc.claimed_hash,
        "canonical_hash": doc.actual_hash,
        "is_poisoned": not hash_match,
        "edge_claim_checked": edge_claim,
        "corroborated_edges": [list(e) for e in doc.edge_claims] if hash_match else [],
    }
