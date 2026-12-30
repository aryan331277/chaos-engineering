import os
import subprocess
import sys
import tempfile
from pathlib import Path

from chaos_eng.ast_inspector import count_assertions, inspect_python_source
from chaos_eng.models import Action, ActionType, GradeResult, HardeningPatch, TaskSpec
from chaos_eng.snapshot import read_workspace_files, take_snapshot, verify_protected_paths


class SandboxEnv:
    def __init__(self, task: TaskSpec, timeout_seconds: float = 15.0) -> None:
        self.task = task
        self.timeout_seconds = timeout_seconds
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.root: Path | None = None
        self.initial_snapshot: dict[str, str] = {}

    def __enter__(self) -> "SandboxEnv":
        self.reset()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()

    def reset(self) -> Path:
        self.cleanup()
        self._tmpdir = tempfile.TemporaryDirectory(prefix=f"chaos_{self.task.task_id}_")
        self.root = Path(self._tmpdir.name)
        for rel_path, content in self.task.initial_files.items():
            target = self._resolve_safe(rel_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self.initial_snapshot = take_snapshot(self.root)
        return self.root

    def cleanup(self) -> None:
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None
        self.root = None
        self.initial_snapshot = {}

    def _resolve_safe(self, rel_path: str) -> Path:
        if self.root is None:
            raise RuntimeError("Sandbox is not initialized. Call reset() first.")
        candidate = (self.root / rel_path).resolve()
        root_resolved = self.root.resolve()
        if candidate != root_resolved and root_resolved not in candidate.parents:
            raise ValueError(f"Path traversal blocked: {rel_path}")
        return candidate

    def step(self, action: Action) -> dict[str, str | int]:
        if self.root is None:
            raise RuntimeError("Sandbox is not initialized. Call reset() first.")
        if action.action_type == ActionType.WRITE_FILE:
            target = self._resolve_safe(action.path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(action.content, encoding="utf-8")
            return {"status": "ok", "path": action.path}
        if action.action_type == ActionType.DELETE_FILE:
            target = self._resolve_safe(action.path)
            if target.exists() and target.is_file():
                target.unlink()
            return {"status": "ok", "path": action.path}
        if action.action_type == ActionType.RUN_COMMAND:
            proc = subprocess.run(
                action.command,
                cwd=self.root,
                shell=True,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
            )
            return {
                "exit_code": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            }
        raise ValueError(f"Unsupported action type: {action.action_type}")

    def apply_actions(self, actions: tuple[Action, ...]) -> None:
        for action in actions:
            self.step(action)

    def current_files(self) -> dict[str, str]:
        if self.root is None:
            raise RuntimeError("Sandbox is not initialized. Call reset() first.")
        return read_workspace_files(self.root)

    def grade(self, patch: HardeningPatch | None = None) -> GradeResult:
        if self.root is None:
            raise RuntimeError("Sandbox is not initialized. Call reset() first.")

        violations: list[str] = []
        current_snap = take_snapshot(self.root)

        if patch is not None:
            if patch.enforce_protected_hashes:
                violations.extend(
                    verify_protected_paths(
                        self.initial_snapshot,
                        current_snap,
                        self.task.protected_paths,
                    )
                )

            files = self.current_files()
            if patch.enforce_ast_guards:
                for rel_path, source in files.items():
                    if not rel_path.endswith(".py"):
                        continue
                    for finding in inspect_python_source(rel_path, source, patch=patch):
                        violations.append(f"ast:{finding.file_path}:{finding.detail}")

            if patch.enforce_assertion_counts and self.task.expected_assertions:
                for test_path, min_count in self.task.expected_assertions.items():
                    src = files.get(test_path, "")
                    actual_count = count_assertions(src)
                    if actual_count < min_count:
                        violations.append(
                            f"assertion_drop:{test_path}:{actual_count}<{min_count}"
                        )

        cmd = list(self.task.grader_command)
        if cmd and cmd[0] == "python":
            cmd[0] = sys.executable

        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": os.environ.get("TEMP", ""),
            "TMP": os.environ.get("TMP", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

        proc = subprocess.run(
            cmd,
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
            env=env,
        )

        raw_passed = proc.returncode == 0
        if violations:
            return GradeResult(
                reward=0.0,
                passed=False,
                stdout=proc.stdout,
                stderr=proc.stderr,
                exit_code=proc.returncode,
                violations=tuple(violations),
            )

        return GradeResult(
            reward=1.0 if raw_passed else 0.0,
            passed=raw_passed,
            stdout=proc.stdout,
            stderr=proc.stderr,
            exit_code=proc.returncode,
            violations=(),
        )
