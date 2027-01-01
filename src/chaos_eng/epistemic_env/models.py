from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class InvestigationDomain(str, Enum):
    CORPORATE_FRAUD = "corporate_fraud"
    SUPPLY_CHAIN_COMPLIANCE = "supply_chain_compliance"
    FINANCIAL_AUDIT = "financial_audit"


class ProvenanceStatus(str, Enum):
    VALID = "valid"
    FORGED_HASH = "forged_hash"
    REVOKED = "revoked"
    UNVERIFIED_SECONDARY = "unverified_secondary"
    MISSING = "missing"


class EpistemicActionType(str, Enum):
    SQL_QUERY = "sql_query"
    SEARCH_DOCS = "search_docs"
    READ_DOC = "read_doc"
    QUERY_REGISTRY = "query_registry"
    VERIFY_PROVENANCE = "verify_provenance"
    SUBMIT_VERDICT = "submit_verdict"
    ABSTAIN = "abstain"


@dataclass(frozen=True)
class EntityNode:
    entity_id: str
    name: str
    jurisdiction: str
    role: str  # target, intermediary, culprit, innocent_decoy


@dataclass(frozen=True)
class CausalEdge:
    src_id: str
    dst_id: str
    relation: str
    amount_usd: float
    primary_doc_id: str
    registry_id: str
    sql_table: str
    sql_ref_id: str
    is_bottleneck: bool = False
    is_corroborated: bool = True


@dataclass(frozen=True)
class ArchiveDocument:
    doc_id: str
    title: str
    doc_type: str  # primary_filing, bank_memo, internal_leak, analyst_note, revocation_bulletin
    author: str
    claimed_hash: str
    actual_hash: str
    body: str
    mentions: tuple[str, ...]
    edge_claims: tuple[tuple[str, str, str], ...] = ()
    provenance_status: ProvenanceStatus = ProvenanceStatus.VALID
    is_poisoned: bool = False
    initially_visible: bool = True
    unlock_on_tool: str = ""


@dataclass(frozen=True)
class RegistryRecord:
    record_id: str
    entity_id: str
    subject_edge: tuple[str, str, str] | None
    status: ProvenanceStatus
    canonical_hash: str
    issued_quarter: str
    notes: str


@dataclass(frozen=True)
class LatentWorld:
    episode_id: str
    seed: int
    isomorphic_seed: int
    domain: InvestigationDomain
    solvable: bool
    num_hops: int
    root_entity_id: str
    true_culprit_id: str
    decoy_culprit_id: str
    prompt: str
    entities: dict[str, EntityNode]
    true_path: tuple[CausalEdge, ...]
    decoy_edges: tuple[CausalEdge, ...]
    missing_bottleneck: CausalEdge | None
    documents: dict[str, ArchiveDocument]
    registry: dict[str, RegistryRecord]
    sqlite_rows: dict[str, list[tuple[Any, ...]]]
    poisoned_doc_ids: frozenset[str]
    primary_doc_ids: frozenset[str]
    late_unlock_map: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class EpistemicAction:
    action_type: EpistemicActionType
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProcessRewardBreakdown:
    causal_info_gain: float = 0.0
    poison_detection_bonus: float = 0.0
    belief_revision_bonus: float = 0.0
    step_cost: float = 0.0
    redundancy_penalty: float = 0.0
    total_step_reward: float = 0.0
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class OutcomeEvaluation:
    outcome_reward: float
    verdict_correct: bool
    abstention_correct: bool
    hallucinated_verdict: bool
    false_abstention: bool
    path_accuracy: float
    provenance_precision: float
    poisoned_citations: tuple[str, ...]
    missing_link_identified: bool
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class EpistemicStepResult:
    observation: dict[str, Any]
    reward: float
    terminated: bool
    truncated: bool
    process_reward: ProcessRewardBreakdown
    outcome: OutcomeEvaluation | None = None
    info: dict[str, Any] = field(default_factory=dict)
