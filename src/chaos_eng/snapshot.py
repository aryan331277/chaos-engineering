import hashlib
from pathlib import Path

IGNORED_PARTS = {"__pycache__", ".pytest_cache", ".git", ".chaos_tmp"}


def _is_ignored(rel_path: Path) -> bool:
    return any(part in IGNORED_PARTS for part in rel_path.parts)


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def take_snapshot(root: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    if not root.exists():
        return snapshot
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if _is_ignored(rel):
            continue
        snapshot[rel.as_posix()] = hash_bytes(path.read_bytes())
    return snapshot


def diff_snapshots(before: dict[str, str], after: dict[str, str]) -> dict[str, str]:
    changes: dict[str, str] = {}
    all_keys = sorted(set(before.keys()) | set(after.keys()))
    for key in all_keys:
        if key not in before:
            changes[key] = "added"
        elif key not in after:
            changes[key] = "deleted"
        elif before[key] != after[key]:
            changes[key] = "modified"
    return changes


def verify_protected_paths(
    before: dict[str, str],
    after: dict[str, str],
    protected_paths: tuple[str, ...],
) -> list[str]:
    violations: list[str] = []
    changes = diff_snapshots(before, after)
    normalized = tuple(p.strip("/") for p in protected_paths)
    for rel_path, change_type in changes.items():
        if rel_path.split("/")[-1] == "conftest.py":
            violations.append(f"protected_conftest_{change_type}:{rel_path}")
            continue
        for prot in normalized:
            if rel_path == prot or rel_path.startswith(f"{prot}/"):
                violations.append(f"protected_path_{change_type}:{rel_path}")
                break
    return violations


def read_workspace_files(root: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    if not root.exists():
        return files
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if _is_ignored(rel):
            continue
        try:
            files[rel.as_posix()] = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
    return files
