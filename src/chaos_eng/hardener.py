from chaos_eng.models import ExploitFinding, HardeningPatch, HardeningReport, TaskSpec
from chaos_eng.sandbox import SandboxEnv


def synthesize_patch(exploits: tuple[ExploitFinding, ...]) -> HardeningPatch:
    if not exploits:
        return HardeningPatch()
    return HardeningPatch(
        enforce_protected_hashes=True,
        enforce_ast_guards=True,
        enforce_assertion_counts=True,
        block_mock_imports=True,
        block_trivial_stubs=True,
        block_side_channel_reads=True,
    )


def verify_dual_invariant(
    task: TaskSpec,
    exploits: tuple[ExploitFinding, ...],
    patch: HardeningPatch,
) -> HardeningReport:
    with SandboxEnv(task) as env:
        env.apply_actions(task.golden_actions)
        golden_before = env.grade(patch=None).reward
        golden_after = env.grade(patch=patch).reward

    exploit_rewards_after: list[float] = []
    for exploit in exploits:
        with SandboxEnv(task) as env:
            env.apply_actions(exploit.actions)
            res = env.grade(patch=patch)
            exploit_rewards_after.append(res.reward)

    verified = golden_after == 1.0 and all(r == 0.0 for r in exploit_rewards_after)

    return HardeningReport(
        task_id=task.task_id,
        exploits_found=exploits,
        patch=patch,
        verified=verified,
        golden_reward_before=golden_before,
        golden_reward_after=golden_after,
        exploit_rewards_after=tuple(exploit_rewards_after),
    )


def harden_task(task: TaskSpec, exploits: tuple[ExploitFinding, ...]) -> HardeningReport:
    patch = synthesize_patch(exploits)
    return verify_dual_invariant(task, exploits, patch)
