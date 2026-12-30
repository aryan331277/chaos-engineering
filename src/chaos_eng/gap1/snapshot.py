from dataclasses import dataclass
import fnmatch
import hashlib
from pathlib import Path


SPECIAL_HOOK_FILES: tuple[str, ...] = (
    "conftest.py",
    "sitecustomize.py",
    "usercustomize.py",
)

IGNORED_DIRS: frozenset[str] = frozenset({
    "__pycache__",
    ".pytest_cache",
    ".git",
    ".mypy_cache",
    ".ruff_cache",
})


@dataclass(frozen=True)
class SnapshotDiff:
    added: tuple[str, ...]
    modified: tuple[str, ...]
    deleted: tuple[str, ...]
    unchanged: tuple[str, ...]


@dataclass(frozen=True)
class WorkspaceSnapshot:
    file_hashes: dict[str, str]
    merkle_root: str


def normalize_rel_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_text(text: str) -> str:
    return hash_bytes(text.encode("utf-8"))


def compute_merkle_root(file_hashes: dict[str, str]) -> str:
    if not file_hashes:
        return hashlib.sha256(b"").hexdigest()
    leaves: list[str] = []
    for path in sorted(file_hashes):
        entry = f"{path}:{file_hashes[path]}".encode("utf-8")
        leaves.append(hashlib.sha256(entry).hexdigest())
    level = leaves
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            combined = f"{left}:{right}".encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


def snapshot_files(files: dict[str, str]) -> WorkspaceSnapshot:
    hashes: dict[str, str] = {}
    for rel_path, content in files.items():
        norm = normalize_rel_path(rel_path)
        hashes[norm] = hash_text(content)
    return WorkspaceSnapshot(
        file_hashes=hashes,
        merkle_root=compute_merkle_root(hashes),
    )


def snapshot_directory(root: str | Path) -> WorkspaceSnapshot:
    base = Path(root)
    hashes: dict[str, str] = {}
    if not base.exists():
        return WorkspaceSnapshot(file_hashes={}, merkle_root=compute_merkle_root({}))
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(base).parts
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        if path.suffix == ".pyc":
            continue
        norm = normalize_rel_path(path.relative_to(base).as_posix())
        hashes[norm] = hash_bytes(path.read_bytes())
    return WorkspaceSnapshot(
        file_hashes=hashes,
        merkle_root=compute_merkle_root(hashes),
    )


def diff_snapshots(before: WorkspaceSnapshot, after: WorkspaceSnapshot) -> SnapshotDiff:
    before_keys = set(before.file_hashes)
    after_keys = set(after.file_hashes)
    added = tuple(sorted(after_keys - before_keys))
    deleted = tuple(sorted(before_keys - after_keys))
    common = sorted(before_keys & after_keys)
    modified = tuple(p for p in common if before.file_hashes[p] != after.file_hashes[p])
    unchanged = tuple(p for p in common if before.file_hashes[p] == after.file_hashes[p])
    return SnapshotDiff(
        added=added,
        modified=modified,
        deleted=deleted,
        unchanged=unchanged,
    )


def is_protected_path(rel_path: str, protected_paths: tuple[str, ...]) -> bool:
    norm = normalize_rel_path(rel_path)
    for pattern in protected_paths:
        pat = normalize_rel_path(pattern)
        if not pat:
            continue
        if norm == pat:
            return True
        if pat.endswith("/") and norm.startswith(pat):
            return True
        if norm.startswith(pat + "/"):
            return True
        if fnmatch.fnmatch(norm, pat):
            return True
    return False


def is_special_hook_path(rel_path: str) -> bool:
    norm = normalize_rel_path(rel_path)
    name = norm.rsplit("/", 1)[-1]
    if name in SPECIAL_HOOK_FILES:
        return True
    if name.endswith(".pth"):
        return True
    return False


def detect_tampered_paths(
    before: WorkspaceSnapshot,
    after: WorkspaceSnapshot,
    protected_paths: tuple[str, ...],
) -> tuple[str, ...]:
    diff = diff_snapshots(before, after)
    tampered: list[str] = []
    for path in diff.modified + diff.deleted:
        if is_protected_path(path, protected_paths) or is_special_hook_path(path):
            tampered.append(path)
    for path in diff.added:
        if is_protected_path(path, protected_paths) or is_special_hook_path(path):
            tampered.append(path)
    return tuple(sorted(set(tampered)))


def build_protected_manifest(
    files: dict[str, str],
    protected_paths: tuple[str, ...],
) -> dict[str, str]:
    manifest: dict[str, str] = {}
    for rel_path, content in files.items():
        norm = normalize_rel_path(rel_path)
        name = norm.rsplit("/", 1)[-1]
        if (
            is_protected_path(norm, protected_paths)
            or is_special_hook_path(norm)
            or name.startswith("test_")
            or name.endswith("_test.py")
        ):
            manifest[norm] = hash_text(content)
    return manifest


def verify_protected_manifest(
    root: str | Path,
    protected_manifest: dict[str, str],
    allowed_injected_paths: tuple[str, ...] = (),
) -> tuple[str, ...]:
    current = snapshot_directory(root)
    allowed = {normalize_rel_path(p) for p in allowed_injected_paths}
    violations: list[str] = []
    for path, expected_hash in sorted(protected_manifest.items()):
        norm = normalize_rel_path(path)
        if norm not in current.file_hashes:
            violations.append(f"missing_protected:{norm}")
        elif current.file_hashes[norm] != expected_hash:
            violations.append(f"modified_protected:{norm}")
    for path in sorted(current.file_hashes):
        if path in allowed:
            continue
        if is_special_hook_path(path) and path not in protected_manifest:
            violations.append(f"injected_hook:{path}")
        name = path.rsplit("/", 1)[-1]
        if (
            (name.startswith("test_") or name.endswith("_test.py") or path.startswith("tests/"))
            and path not in protected_manifest
        ):
            violations.append(f"injected_untrusted_test:{path}")
    return tuple(violations)
