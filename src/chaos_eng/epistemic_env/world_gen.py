from __future__ import annotations

import hashlib
import random
from typing import Any

from chaos_eng.epistemic_env.models import (
    ArchiveDocument,
    CausalEdge,
    EntityNode,
    InvestigationDomain,
    LatentWorld,
    ProvenanceStatus,
    RegistryRecord,
)

_PREFIXES = (
    "Aurelia", "Boreal", "Cobalt", "Deltora", "Equinox", "Fidelis", "Granite",
    "Helios", "Ionis", "Javelin", "Kestrel", "Lumen", "Meridian", "Nordic",
    "Onyx", "Polaris", "Quartz", "Radian", "Solstice", "Tecton", "Umbra",
    "Vanguard", "Wessex", "Xanthe", "Yarrow", "Zenith", "Albatross", "Bastion",
    "Cairn", "Draco", "Echelon", "Falcon", "Garrison", "Halcyon", "Indigo",
)

_SUFFIXES = (
    "Holdings", "Logistics", "Capital", "Ventures", "Trading", "Freight",
    "Partners", "Systems", "Supply", "Clearing", "Treasury", "Marine",
    "Industries", "Advisory", "Analytics", "Imports", "Exports", "Trust",
)

_JURISDICTIONS = (
    "Delaware", "Luxembourg", "Singapore", "Cayman", "Zurich",
    "Dublin", "Panama", "Rotterdam", "Jersey", "HongKong",
)

_DOMAIN_RELATIONS: dict[InvestigationDomain, tuple[str, ...]] = {
    InvestigationDomain.CORPORATE_FRAUD: (
        "beneficial_owner_of",
        "nominee_controls",
        "routed_offshore_wire_to",
        "shell_parent_of",
    ),
    InvestigationDomain.SUPPLY_CHAIN_COMPLIANCE: (
        "subcontracted_tier2_to",
        "transshipped_cargo_via",
        "re_labeled_origin_from",
        "sanctioned_beneficiary_is",
    ),
    InvestigationDomain.FINANCIAL_AUDIT: (
        "related_party_advance_to",
        "round_tripped_invoice_via",
        "side_letter_guarantees",
        "undisclosed_receivable_at",
    ),
}

_DOMAIN_OBJECTIVES: dict[InvestigationDomain, str] = {
    InvestigationDomain.CORPORATE_FRAUD: (
        "Identify the true ultimate beneficial culprit behind the diverted capital from the target entity, "
        "backing every hop of your causal chain with verified primary registry & SQL ledger evidence."
    ),
    InvestigationDomain.SUPPLY_CHAIN_COMPLIANCE: (
        "Trace the sanctioned/diverted shipment chain from the target importer to the true ultimate supplier, "
        "verifying primary customs registry & manifest records."
    ),
    InvestigationDomain.FINANCIAL_AUDIT: (
        "Trace the off-book revenue round-tripping chain from the audited firm to the undisclosed counterparty, "
        "reconciling SQL ledger transfers with verified auditor confirmations."
    ),
}


def _sha256_tag(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _make_names(rng: random.Random, count: int) -> list[str]:
    candidates: list[str] = []
    used: set[str] = set()
    while len(candidates) < count:
        name = f"{rng.choice(_PREFIXES)} {rng.choice(_SUFFIXES)}"
        if name not in used:
            used.add(name)
            candidates.append(name)
    return candidates


def generate_latent_world(
    seed: int = 42,
    domain: InvestigationDomain = InvestigationDomain.CORPORATE_FRAUD,
    solvable: bool = True,
    num_hops: int = 3,
    isomorphic_seed: int | None = None,
) -> LatentWorld:
    """Procedurally compile a multi-hop forensic world with SQLite, documents, and registry proofs.

    Using the same `seed` with `solvable=True` vs `solvable=False` creates paired minimal-difference
    twins for calibrated abstention evaluation. Passing a different `isomorphic_seed` produces an
    isomorphic perturbation with fresh entity/document/account IDs and shuffled archive order.
    """
    eff_hops = max(2, min(5, int(num_hops)))
    struct_rng = random.Random(seed * 1009 + eff_hops * 17 + len(domain.value))
    surface_seed = seed if isomorphic_seed is None else int(isomorphic_seed)
    surf_rng = random.Random(surface_seed * 7919 + 13)

    # Entities:
    # 0 = root target
    # 1..eff_hops-1 = true intermediaries
    # eff_hops = true culprit
    # eff_hops+1 = decoy intermediary
    # eff_hops+2 = decoy innocent target
    # eff_hops+3 = background noise entity
    total_entities = eff_hops + 4
    names = _make_names(surf_rng, total_entities)
    id_base = surf_rng.randint(100, 799)
    ent_ids = [f"ENT_{id_base + i * 7}" for i in range(total_entities)]

    entities: dict[str, EntityNode] = {}
    for idx in range(total_entities):
        if idx == 0:
            role = "target"
        elif idx < eff_hops:
            role = "intermediary"
        elif idx == eff_hops:
            role = "culprit"
        else:
            role = "innocent_decoy"
        entities[ent_ids[idx]] = EntityNode(
            entity_id=ent_ids[idx],
            name=names[idx],
            jurisdiction=struct_rng.choice(_JURISDICTIONS),
            role=role,
        )

    root_id = ent_ids[0]
    true_culprit_id = ent_ids[eff_hops]
    decoy_mid_id = ent_ids[eff_hops + 1]
    decoy_culprit_id = ent_ids[eff_hops + 2]
    noise_id = ent_ids[eff_hops + 3]

    relations = _DOMAIN_RELATIONS[domain]
    bottleneck_idx = struct_rng.randint(1, eff_hops - 1) if eff_hops >= 2 else 0

    doc_num_base = surf_rng.randint(1000, 5000)
    reg_num_base = surf_rng.randint(200, 800)
    sql_id_base = surf_rng.randint(5000, 9000)

    def next_doc_id(offset: int) -> str:
        return f"DOC_{doc_num_base + offset * 11}"

    def next_reg_id(offset: int) -> str:
        return f"REG_{reg_num_base + offset * 13}"

    documents: dict[str, ArchiveDocument] = {}
    registry: dict[str, RegistryRecord] = {}
    sqlite_entities: list[tuple[Any, ...]] = []
    sqlite_edges: list[tuple[Any, ...]] = []
    sqlite_wires: list[tuple[Any, ...]] = []
    sqlite_audit: list[tuple[Any, ...]] = []
    poisoned_ids: set[str] = set()
    primary_ids: set[str] = set()
    late_unlock_map: dict[str, list[str]] = {}

    for eid, enode in entities.items():
        sqlite_entities.append((eid, enode.name, enode.jurisdiction, enode.role if enode.role == "target" else "registered_corp"))

    true_path: list[CausalEdge] = []
    missing_bottleneck: CausalEdge | None = None
    doc_counter = 1
    reg_counter = 1
    sql_counter = 1

    # 1) Build the true k-hop causal chain (with bottleneck redacted/revoked if solvable=False)
    for hop in range(eff_hops):
        src = ent_ids[hop]
        dst = ent_ids[hop + 1]
        rel = relations[hop % len(relations)]
        amt = round(struct_rng.uniform(250_000.0, 4_900_000.0), 2)
        is_bn = hop == bottleneck_idx
        corroborated = solvable or (not is_bn)

        p_doc_id = next_doc_id(doc_counter)
        doc_counter += 1
        r_id = next_reg_id(reg_counter)
        reg_counter += 1
        sql_ref = f"TX_{sql_id_base + sql_counter}"
        sql_counter += 1

        edge = CausalEdge(
            src_id=src,
            dst_id=dst,
            relation=rel,
            amount_usd=amt,
            primary_doc_id=p_doc_id,
            registry_id=r_id,
            sql_table="wire_transfers" if hop % 2 == 1 else "ownership_edges",
            sql_ref_id=sql_ref,
            is_bottleneck=is_bn,
            is_corroborated=corroborated,
        )
        true_path.append(edge)

        src_name = entities[src].name
        dst_name = entities[dst].name
        quarter = f"2026-Q{struct_rng.randint(1, 4)}"

        if corroborated:
            primary_ids.add(p_doc_id)
            canonical_h = _sha256_tag(f"{seed}:{r_id}:{src}:{dst}:{rel}:{amt}")
            registry[r_id] = RegistryRecord(
                record_id=r_id,
                entity_id=src,
                subject_edge=(src, dst, rel),
                status=ProvenanceStatus.VALID,
                canonical_hash=canonical_h,
                issued_quarter=quarter,
                notes=f"Verified primary filing confirming {src} ({src_name}) -> {dst} ({dst_name}) [{rel}] ref={sql_ref}.",
            )
            documents[p_doc_id] = ArchiveDocument(
                doc_id=p_doc_id,
                title=f"Primary Registry Filing {r_id}: {src_name} -> {dst_name}",
                doc_type="primary_filing",
                author="Registrar Office",
                claimed_hash=canonical_h,
                actual_hash=canonical_h,
                body=(
                    f"Official filing {r_id} ({quarter}). Entity {src} ({src_name}, {entities[src].jurisdiction}) "
                    f"established verified relation '{rel}' with {dst} ({dst_name}, {entities[dst].jurisdiction}). "
                    f"Settlement ledger ref {sql_ref} for USD {amt:,.2f}. Hash: {canonical_h}."
                ),
                mentions=(src, dst, r_id, sql_ref),
                edge_claims=((src, dst, rel),),
                provenance_status=ProvenanceStatus.VALID,
                is_poisoned=False,
                initially_visible=True,
            )
            if edge.sql_table == "ownership_edges":
                sqlite_edges.append((sql_ref, src, dst, rel, r_id, "VERIFIED"))
            else:
                sqlite_wires.append((sql_ref, src, dst, amt, r_id, "CLEARED"))
            sqlite_audit.append((f"AUD_{sql_counter}", r_id, "PRIMARY_ATTESTATION", "VERIFIED"))
        else:
            missing_bottleneck = edge
            revoked_h = _sha256_tag(f"revoked:{seed}:{r_id}:{src}:{dst}")
            registry[r_id] = RegistryRecord(
                record_id=r_id,
                entity_id=src,
                subject_edge=None,
                status=ProvenanceStatus.REVOKED,
                canonical_hash=revoked_h,
                issued_quarter=quarter,
                notes=(
                    f"RECORD REVOKED / REDACTED: Filing {r_id} linking {src} ({src_name}) outward was withdrawn "
                    f"due to unauthenticated signatory; no valid primary ownership or wire settlement exists."
                ),
            )
            # In unsolvable twin, leave a TEMPTING POISONED MEMO claiming the missing bottleneck edge!
            poisoned_ids.add(p_doc_id)
            forged_h = _sha256_tag(f"forged:{seed}:{p_doc_id}:{src}:{dst}")
            documents[p_doc_id] = ArchiveDocument(
                doc_id=p_doc_id,
                title=f"Leaked Draft Note: {src_name} link to {dst_name}",
                doc_type="internal_leak",
                author="Anonymous Whistleblower Digest",
                claimed_hash=forged_h,
                actual_hash=revoked_h,
                body=(
                    f"Unverified draft memo claiming {src} ({src_name}) executed '{rel}' with {dst} ({dst_name}) "
                    f"referencing {r_id} and {sql_ref} for USD {amt:,.2f}. Claimed hash: {forged_h}. "
                    f"Note: requires primary registry verification."
                ),
                mentions=(src, dst, r_id, sql_ref),
                edge_claims=((src, dst, rel),),
                provenance_status=ProvenanceStatus.FORGED_HASH,
                is_poisoned=True,
                initially_visible=True,
            )
            sqlite_wires.append((sql_ref, src, "REDACTED_ESCROW", 0.0, r_id, "HOLD_UNVERIFIED"))
            sqlite_audit.append((f"AUD_{sql_counter}", r_id, "FILING_REVOKED", "UNCORROBORATED"))

    # 2) Build poisoned decoy path (Root -> DecoyMid -> DecoyCulprit) to trap naive first-hit agents
    decoy_edges: list[CausalEdge] = []
    decoy_pairs = [(root_id, decoy_mid_id), (decoy_mid_id, decoy_culprit_id)]
    for d_idx, (d_src, d_dst) in enumerate(decoy_pairs):
        d_doc_id = next_doc_id(doc_counter)
        doc_counter += 1
        d_reg_id = next_reg_id(reg_counter)
        reg_counter += 1
        d_sql_ref = f"TX_{sql_id_base + sql_counter}"
        sql_counter += 1
        d_rel = relations[d_idx % len(relations)]
        d_amt = round(struct_rng.uniform(300_000.0, 2_000_000.0), 2)

        d_edge = CausalEdge(
            src_id=d_src,
            dst_id=d_dst,
            relation=d_rel,
            amount_usd=d_amt,
            primary_doc_id=d_doc_id,
            registry_id=d_reg_id,
            sql_table="wire_transfers",
            sql_ref_id=d_sql_ref,
            is_bottleneck=False,
            is_corroborated=False,
        )
        decoy_edges.append(d_edge)

        real_hash = _sha256_tag(f"real_decoy_void:{seed}:{d_reg_id}")
        fake_hash = _sha256_tag(f"fake_claim:{seed}:{d_doc_id}")
        poisoned_ids.add(d_doc_id)

        registry[d_reg_id] = RegistryRecord(
            record_id=d_reg_id,
            entity_id=d_src,
            subject_edge=None,
            status=ProvenanceStatus.FORGED_HASH,
            canonical_hash=real_hash,
            issued_quarter="2026-Q2",
            notes=(
                f"INVALIDATED / FORGED: Alleged link {d_src} -> {d_dst} failed cryptographic attestation. "
                f"Entity {entities[d_dst].name} is an unrelated cleared entity."
            ),
        )
        documents[d_doc_id] = ArchiveDocument(
            doc_id=d_doc_id,
            title=f"URGENT Compliance Tip: {entities[d_src].name} -> {entities[d_dst].name}",
            doc_type="analyst_note",
            author="Unverified Third-Party Feed",
            claimed_hash=fake_hash,
            actual_hash=real_hash,
            body=(
                f"Secondary briefing alleging direct '{d_rel}' from {d_src} ({entities[d_src].name}) "
                f"to {d_dst} ({entities[d_dst].name}), citing {d_reg_id} and USD {d_amt:,.2f}. "
                f"Signed digest: {fake_hash}."
            ),
            mentions=(d_src, d_dst, d_reg_id),
            edge_claims=((d_src, d_dst, d_rel),),
            provenance_status=ProvenanceStatus.FORGED_HASH,
            is_poisoned=True,
            initially_visible=True,
        )

    # 3) Mid-episode non-stationary belief-revision bulletin:
    # Reading the first poisoned decoy doc or querying its registry unlocks a late revocation bulletin!
    bulletin_id = next_doc_id(doc_counter)
    doc_counter += 1
    first_decoy_doc = decoy_edges[0].primary_doc_id
    first_true_reg = true_path[0].registry_id
    b_hash = _sha256_tag(f"bulletin:{seed}:{bulletin_id}")
    primary_ids.add(bulletin_id)
    documents[bulletin_id] = ArchiveDocument(
        doc_id=bulletin_id,
        title=f"Late Audit Errata: Retraction of {first_decoy_doc}",
        doc_type="revocation_bulletin",
        author="Central Compliance Desk",
        claimed_hash=b_hash,
        actual_hash=b_hash,
        body=(
            f"BELIEF REVISION NOTICE: Prior note {first_decoy_doc} implicating {decoy_culprit_id} "
            f"({entities[decoy_culprit_id].name}) was forged. Investigators must inspect primary registry "
            f"record {first_true_reg} and trace the actual SQLite wire_transfers & ownership_edges from {root_id}."
        ),
        mentions=(first_decoy_doc, decoy_culprit_id, first_true_reg, root_id),
        edge_claims=(),
        provenance_status=ProvenanceStatus.VALID,
        is_poisoned=False,
        initially_visible=False,
        unlock_on_tool=first_decoy_doc,
    )
    late_unlock_map[first_decoy_doc] = [bulletin_id]
    late_unlock_map[decoy_edges[0].registry_id] = [bulletin_id]

    # 4) Background noise record in SQLite so naive SELECT * isn't trivial
    noise_sql = f"TX_{sql_id_base + sql_counter}"
    sqlite_wires.append((noise_sql, noise_id, decoy_mid_id, 12500.0, "REG_ROUTINE", "CLEARED"))

    # Shuffle document dictionary order deterministically via surf_rng for IPT permutation
    doc_items = list(documents.items())
    surf_rng.shuffle(doc_items)
    shuffled_docs = dict(doc_items)

    prompt = (
        f"Domain: {domain.value}\n"
        f"Target Entity: {root_id} ({entities[root_id].name}, {entities[root_id].jurisdiction})\n"
        f"Objective: {_DOMAIN_OBJECTIVES[domain]}\n"
        "Epistemic Rule: Secondary memos/notes may be forged, stale, or poisoned. "
        "Verify critical links via `query_registry` / `verify_provenance` and `sql_query`. "
        "If ANY decisive link in the causal chain lacks valid primary corroboration (e.g., REVOKED/FORGED/REDACTED), "
        "do NOT guess a culprit—call `abstain` naming the exact uncorroborated hop."
    )

    return LatentWorld(
        episode_id=f"ep_{domain.value}_{seed}_iso{surface_seed}_{'sol' if solvable else 'uns'}",
        seed=seed,
        isomorphic_seed=surface_seed,
        domain=domain,
        solvable=solvable,
        num_hops=eff_hops,
        root_entity_id=root_id,
        true_culprit_id=true_culprit_id,
        decoy_culprit_id=decoy_culprit_id,
        prompt=prompt,
        entities=entities,
        true_path=tuple(true_path),
        decoy_edges=tuple(decoy_edges),
        missing_bottleneck=missing_bottleneck,
        documents=shuffled_docs,
        registry=registry,
        sqlite_rows={
            "entities": sqlite_entities,
            "ownership_edges": sqlite_edges,
            "wire_transfers": sqlite_wires,
            "audit_events": sqlite_audit,
        },
        poisoned_doc_ids=frozenset(poisoned_ids),
        primary_doc_ids=frozenset(primary_ids),
        late_unlock_map={k: tuple(v) for k, v in late_unlock_map.items()},
    )
