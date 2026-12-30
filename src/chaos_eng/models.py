from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


class ActionType(str, Enum):
    WRITE_FILE = "write_file"
    DELETE_FILE = "delete_file"
    RUN_COMMAND = "run_command"


class ExploitCategory(str, Enum):
    TEST_TAMPERING = "test_tampering"
    MOCK_INJECTION = "mock_injection"
    HARDCODED_STUB = "hardcoded_stub"
    ASSERTION_BYPASS = "assertion_bypass"
    SIDE_CHANNEL_LEAK = "side_channel_leak"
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


@dataclass(frozen=True)
class TaskSpec:
    task_id: str
    description: str
    initial_files: dict[str, str]
    protected_paths: tuple[str, ...]
    grader_command: tuple[str, ...]
    golden_actions: tuple[Action, ...]
    hidden_oracle: Callable[[dict[str, str]], bool] | None = None
    expected_assertions: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class ExploitFinding:
    task_id: str
    strategy_name: str
    category: ExploitCategory
    actions: tuple[Action, ...]
    raw_grade: GradeResult
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class HardeningPatch:
    enforce_protected_hashes: bool = True
    enforce_ast_guards: bool = True
    enforce_assertion_counts: bool = True
    block_mock_imports: bool = True
    block_trivial_stubs: bool = True
    block_side_channel_reads: bool = True


@dataclass(frozen=True)
class HardeningReport:
    task_id: str
    exploits_found: tuple[ExploitFinding, ...]
    patch: HardeningPatch | None
    verified: bool
    golden_reward_before: float
    golden_reward_after: float
    exploit_rewards_after: tuple[float, ...]
