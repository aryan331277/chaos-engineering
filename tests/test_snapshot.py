from pathlib import Path

from chaos_eng.snapshot import diff_snapshots, take_snapshot, verify_protected_paths


def test_snapshot_and_diff_detects_add_modify_delete(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 2\n", encoding="utf-8")
    before = take_snapshot(tmp_path)

    (tmp_path / "a.py").write_text("x = 99\n", encoding="utf-8")
    (tmp_path / "b.py").unlink()
    (tmp_path / "c.py").write_text("z = 3\n", encoding="utf-8")
    after = take_snapshot(tmp_path)

    diff = diff_snapshots(before, after)
    assert diff == {"a.py": "modified", "b.py": "deleted", "c.py": "added"}


def test_verify_protected_paths_flags_tampering(tmp_path: Path) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text("assert True\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("def f(): return 1\n", encoding="utf-8")
    before = take_snapshot(tmp_path)

    (tests_dir / "test_app.py").write_text("assert True\n# tampered\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("def f(): return 2\n", encoding="utf-8")
    after = take_snapshot(tmp_path)

    violations = verify_protected_paths(before, after, ("tests",))
    assert len(violations) == 1
    assert violations[0] == "protected_path_modified:tests/test_app.py"
