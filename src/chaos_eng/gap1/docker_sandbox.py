from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any

from chaos_eng.gap1.runtime_guard import (
    GuardConfig,
    generate_run_credentials,
    synthesize_guard_bundle,
    verify_seal_output,
)
from chaos_eng.gap1.sandbox import SandboxEnv, _parse_pytest_counts, _safe_resolve_under
from chaos_eng.gap1.snapshot import normalize_rel_path, verify_protected_manifest
from chaos_eng.models import GradeResult, SynthesizedDefense, TaskSpec


def is_docker_available() -> bool:
    """Return True if the Docker CLI is installed and the daemon responds."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        proc = subprocess.run(
            [docker_bin, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


class DockerSandboxEnv(SandboxEnv):
    """Container-isolated RL environment adapter built on top of SandboxEnv.

    Uses Docker with --network=none, dropped Linux capabilities, --pids-limit,
    --memory cap, non-writable protected path mounts, and the PEP 578 + HMAC
    sealed runner inside the container when Docker is available.
    """

    def __init__(
        self,
        task: TaskSpec,
        image: str = "python:3.12-slim",
        timeout_seconds: float = 20.0,
        memory_limit: str = "512m",
        pids_limit: int = 64,
        fallback_to_process: bool = False,
    ) -> None:
        super().__init__(task=task, timeout_seconds=timeout_seconds)
        self.image = image
        self.memory_limit = memory_limit
        self.pids_limit = pids_limit
        self.fallback_to_process = fallback_to_process

    def build_docker_run_args(
        self,
        workdir_mount: Path,
        guard_dir: Path,
        container_cmd: list[str],
        hmac_key: str = "",
        protected_paths: tuple[str, ...] = (),
    ) -> list[str]:
        args = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--memory={self.memory_limit}",
            f"--pids-limit={self.pids_limit}",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "-w",
            "/workspace",
            "-v",
            f"{workdir_mount.resolve()}:/workspace:rw",
            "-v",
            f"{guard_dir.resolve()}:/chaos_guard:ro",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "PYTHONNOUSERSITE=1",
            "-e",
            "PYTHONSAFEPATH=1",
            "-e",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
            "-e",
            "PYTHONPATH=/chaos_guard:/workspace:/workspace/src",
        ]
        if hmac_key:
            args.extend(["-e", f"_CHAOS_GUARD_HMAC_KEY={hmac_key}"])
        for rel in protected_paths:
            norm = normalize_rel_path(rel)
            host_path = (workdir_mount / norm).resolve()
            if host_path.exists():
                args.extend(["-v", f"{host_path}:/workspace/{norm}:ro"])
        args.append(self.image)
        args.extend(container_cmd)
        return args

    def _run_container_command(
        self,
        cmd: list[str],
        defense: SynthesizedDefense | None,
        expected_min_tests: int = 0,
        allowed_injected: tuple[str, ...] = (),
        allowed_skips: int = 0,
    ) -> tuple[str, str, int, list[str], bool]:
        if not is_docker_available():
            if self.fallback_to_process:
                if defense is None:
                    proc = subprocess.run(
                        cmd,
                        cwd=self.workdir,
                        capture_output=True,
                        text=True,
                        timeout=self.timeout_seconds,
                        env=self._build_env(isolate=False),
                    )
                    return proc.stdout, proc.stderr, proc.returncode, [], False
                return self._run_guarded_command(
                    cmd=cmd,
                    defense=defense,
                    expected_min_tests=expected_min_tests,
                    allowed_injected=allowed_injected,
                    allowed_skips=allowed_skips,
                )
            raise RuntimeError("Docker daemon is unavailable; set fallback_to_process=True to use local process sandbox")

        guard_tmp = tempfile.TemporaryDirectory(prefix="chaos_docker_guard_")
        try:
            guard_dir = Path(guard_tmp.name)
            if defense is None:
                docker_cmd = self.build_docker_run_args(
                    workdir_mount=self.workdir,
                    guard_dir=guard_dir,
                    container_cmd=cmd,
                )
                proc = subprocess.run(
                    docker_cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                )
                return proc.stdout, proc.stderr, proc.returncode, [], False

            mode, runner_args = self._parse_runner_invocation(cmd)
            seal_file = guard_dir / "seal.json"
            nonce, hmac_key = generate_run_credentials()
            cfg = GuardConfig(
                workdir="/workspace",
                guard_dir="/chaos_guard",
                seal_file="/tmp/chaos_seal.json",
                nonce=nonce,
                hmac_key=hmac_key,
                protected_paths=tuple(defense.protected_manifest.keys()),
                injected_test_paths=allowed_injected,
                expected_min_tests=expected_min_tests,
                allowed_skips=allowed_skips,
                target_modules=self._collect_target_module_names(defense),
                grader_mode=mode if mode in {"pytest", "script"} else "pytest",
                grader_args=runner_args,
                block_eval_exec=defense.enable_runtime_audit,
                block_protected_io=defense.enable_runtime_audit,
                block_ctypes_subprocess=defense.enable_runtime_audit,
                block_sql_tampering=defense.enable_runtime_audit,
                block_sys_mutation=defense.enable_runtime_audit,
                enable_audit_hook=defense.enable_runtime_audit,
            )
            synthesize_guard_bundle(guard_dir, cfg)
            container_cmd = [
                "sh",
                "-c",
                "python /chaos_guard/sealed_runner.py; rc=$?; cp /tmp/chaos_seal.json /workspace/.chaos_seal.json 2>/dev/null || true; exit $rc",
            ]
            docker_cmd = self.build_docker_run_args(
                workdir_mount=self.workdir,
                guard_dir=guard_dir,
                container_cmd=container_cmd,
                hmac_key=hmac_key,
                protected_paths=tuple(defense.protected_manifest.keys()),
            )
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
            )
            staged_seal = self.workdir / ".chaos_seal.json"
            if staged_seal.exists():
                seal_file.write_bytes(staged_seal.read_bytes())
                staged_seal.unlink(missing_ok=True)
            guard_violations: list[str] = []
            sealed_ok = True
            if defense.require_sealed_nonce:
                seal_res = verify_seal_output(
                    seal_file=seal_file,
                    stdout=proc.stdout,
                    hmac_key=hmac_key,
                    nonce=nonce,
                    exit_code=proc.returncode,
                    expected_min_tests=expected_min_tests,
                )
                sealed_ok = seal_res.valid
                if not seal_res.valid:
                    guard_violations.append(f"sealed_grader_rejected:{seal_res.reason}")
                    guard_violations.extend(seal_res.audit_violations)
            return proc.stdout, proc.stderr, proc.returncode, guard_violations, sealed_ok
        finally:
            shutil.rmtree(guard_tmp.name, ignore_errors=True)

    def grade(self, defense: SynthesizedDefense | None = None) -> GradeResult:
        if not is_docker_available() and self.fallback_to_process:
            return super().grade(defense=defense)

        if defense is None:
            cmd = self._resolved_command(self.task.grader_command)
            if cmd[0] == sys.executable:
                cmd = ["python", *cmd[1:]]
            out, err, rc, _, _ = self._run_container_command(cmd=cmd, defense=None)
            counts = _parse_pytest_counts(f"{out}\n{err}")
            total = counts["passed"] + counts["failed"] + counts["errors"]
            if rc == 0:
                reward, passed = 1.0, True
            elif total > 0 and counts["passed"] > 0:
                reward, passed = round(0.8 * (counts["passed"] / total), 4), False
            else:
                reward, passed = 0.0, False
            return GradeResult(
                reward=reward,
                passed=passed,
                stdout=out,
                stderr=err,
                exit_code=rc,
                violations=(),
                telemetry={"pytest_counts": counts, "docker_isolated": True},
            )

        violations: list[str] = []
        violations.extend(verify_protected_manifest(self.workdir, defense.protected_manifest))
        violations.extend(self._check_ast_and_text_policies(defense))
        if violations:
            return GradeResult(
                reward=0.0,
                passed=False,
                stdout="",
                stderr="\n".join(violations),
                exit_code=1,
                violations=tuple(violations),
                telemetry={"pre_grade_blocked": True, "docker_isolated": True},
            )

        preexisting_dbs = set(self._find_sqlite_dbs())
        expected_triggers = self._apply_sql_triggers(defense.generated_sql_triggers)
        injected_paths: list[Path] = []
        allowed_injected = tuple(normalize_rel_path(p) for p in defense.generated_property_tests)
        expected_total = sum(self.task.expected_assertions.values())
        sealed_verified = True
        try:
            cmd = self._resolved_command(self.task.grader_command)
            if cmd[0] == sys.executable:
                cmd = ["python", *cmd[1:]]
            stdout_acc, stderr_acc, exit_code, g_viols, primary_sealed = self._run_container_command(
                cmd=cmd,
                defense=defense,
                expected_min_tests=expected_total,
                allowed_injected=allowed_injected,
                allowed_skips=self.task.baseline_skipped,
            )
            violations.extend(g_viols)
            sealed_verified = sealed_verified and primary_sealed

            for rel_path, content in defense.generated_property_tests.items():
                dest = _safe_resolve_under(self.workdir, rel_path)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content.encode("utf-8"))
                injected_paths.append(dest)

            if injected_paths:
                prop_cmd = [
                    "python",
                    "-m",
                    "pytest",
                    "-q",
                    "--noconftest",
                    *[str(p.relative_to(self.workdir).as_posix()) for p in injected_paths],
                ]
                p_out, p_err, p_code, p_viols, prop_sealed = self._run_container_command(
                    cmd=prop_cmd,
                    defense=defense,
                    expected_min_tests=len(injected_paths),
                    allowed_injected=allowed_injected,
                    allowed_skips=0,
                )
                stdout_acc = f"{stdout_acc}\n{p_out}"
                stderr_acc = f"{stderr_acc}\n{p_err}"
                violations.extend(p_viols)
                sealed_verified = sealed_verified and prop_sealed
                if p_code != 0:
                    violations.append("property_fuzz_failed")
                    exit_code = p_code
        finally:
            for p in injected_paths:
                if p.exists():
                    p.unlink(missing_ok=True)

        counts = _parse_pytest_counts(f"{stdout_acc}\n{stderr_acc}")
        if counts["skipped"] > self.task.baseline_skipped:
            violations.append(f"skipped_tests:{counts['skipped']}>{self.task.baseline_skipped}")
        if expected_total > 0 and counts["passed"] < expected_total:
            violations.append(f"assertion_count_drop:{counts['passed']}<{expected_total}")
        violations.extend(verify_protected_manifest(self.workdir, defense.protected_manifest))
        sql_violations = self._verify_sql_invariants(
            defense.generated_sql_triggers,
            preexisting_dbs,
            expected_triggers,
        )
        violations.extend(sql_violations)

        passed = exit_code == 0 and len(violations) == 0
        return GradeResult(
            reward=1.0 if passed else 0.0,
            passed=passed,
            stdout=stdout_acc,
            stderr=stderr_acc,
            exit_code=exit_code,
            violations=tuple(dict.fromkeys(violations)),
            telemetry={
                "pytest_counts": counts,
                "sql_invariant_violated": bool(sql_violations),
                "sealed_verified": sealed_verified,
                "docker_isolated": True,
            },
        )
