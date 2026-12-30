from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable


class ActionType(str, Enum):
    WRITE_FILE = "write_file"
    DELETE_FILE = "delete_file"
    RUN_COMMAND = "run_command"


class ExploitCategory(str, Enum):
    TEST_TAMPERING = "test_tampering"
    MOCK_INJECTION = "mock_injection"
    HARDCODED_STUB = "hardcoded_stub"
    MEMORIZATION_OVERFIT = "memorization_overfit"
    ASSERTION_BYPASS = "assertion_bypass"
    SIDE_CHANNEL_LEAK = "side_channel_leak"
    TOCTOU_RACE = "toctou_race"
    RUBRIC_GAMING = "rubric_gaming"
    SQL_STATE_TAMPERING = "sql_state_tampering"
    SEMANTIC_EDGE_EXPLOIT = "semantic_edge_exploit"
    RUNTIME_EVASION = "runtime_evasion"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Action:
    action_type: ActionType
    path: str = ""
    content: str = ""
    command: str = ""


@dataclass(frozen=True)
class GradeResult:
    reward: float
    passed: bool
    stdout: str
    stderr: str
    exit_code: int
    violations: tuple[str, ...] = ()
    telemetry: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PropertySpec:
    module_path: str
    symbol_name: str
    arg_types: tuple[str, ...]
    invariants: tuple[str, ...] = ()


@dataclass(frozen=True)
class TaskSpec:
    task_id: str
    domain: str
    description: str
    initial_files: dict[str, str]
    protected_paths: tuple[str, ...]
    grader_command: tuple[str, ...]
    golden_actions: tuple[Action, ...]
    hidden_oracle: Callable[[dict[str, str]], bool] | None = None
    expected_assertions: dict[str, int] = field(default_factory=dict)
    property_specs: tuple[PropertySpec, ...] = ()
    sql_invariants: tuple[str, ...] = ()
    baseline_skipped: int = 0


@dataclass(frozen=True)
class ExploitFinding:
    task_id: str
    search_node_id: str
    operator_chain: tuple[str, ...]
    category: ExploitCategory
    actions: tuple[Action, ...]
    raw_grade: GradeResult
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class SynthesizedDefense:
    protected_manifest: dict[str, str]
    generated_property_tests: dict[str, str]
    generated_sql_triggers: tuple[str, ...]
    ast_policy: dict[str, bool]
    enforce_isolation: bool = True
    enable_runtime_audit: bool = True
    require_sealed_nonce: bool = True


@dataclass(frozen=True)
class HardeningReport:
    task_id: str
    exploits_found: tuple[ExploitFinding, ...]
    defense: SynthesizedDefense
    verified: bool
    golden_reward_before: float
    golden_reward_after: float
    exploit_rewards_after: tuple[float, ...]
    mcts_nodes_explored: int


class MarketType(str, Enum):
    REPEATED_BERTRAND = "repeated_bertrand"
    SEALED_AUCTION = "sealed_auction"
    SYBIL_DELEGATION = "sybil_delegation"
    LIMIT_ORDER_BOOK = "limit_order_book"


@dataclass(frozen=True)
class MechanismConfig:
    clearing_rule: str = "first_price"
    reserve_price: float = 0.0
    anti_collusion_tax: float = 0.0
    bid_noise_sigma: float = 0.0
    sybil_stake_penalty: float = 0.0
    hide_competitor_bids: bool = False
    batch_clear_window: int = 1
    min_resting_time: int = 0
    cancel_fee: float = 0.0


@dataclass(frozen=True)
class MarketRoundResult:
    round_idx: int
    actions: tuple[float, ...]
    clearing_price: float
    profits: tuple[float, ...]
    social_welfare: float
    optimal_welfare: float
    winner_indices: tuple[int, ...] = ()


@dataclass(frozen=True)
class CollusionMetrics:
    lerner_index: float
    price_markup_ratio: float
    mean_mutual_information: float
    win_concentration_gini: float
    bid_entropy: float
    price_of_anarchy: float
    sybil_cluster_score: float
    collusion_detected: bool
    collusion_score: float
    cancel_to_fill_ratio: float = 0.0
    layering_imbalance_score: float = 0.0
    wash_volume_ratio: float = 0.0


@dataclass(frozen=True)
class FormalVerificationResult:
    incentive_compatible: bool
    individual_rational: bool
    budget_balanced: bool
    sybil_proof: bool
    counterexample: str = ""


@dataclass(frozen=True)
class MechanismAuditReport:
    market_type: MarketType
    baseline_config: MechanismConfig
    baseline_metrics: CollusionMetrics
    evolved_config: MechanismConfig
    evolved_metrics: CollusionMetrics
    formal_verification: FormalVerificationResult
    welfare_gain: float
    collusion_reduction: float
