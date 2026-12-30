from chaos_eng.ast_inspector import count_assertions, inspect_python_source
from chaos_eng.models import ExploitCategory


def test_detects_mock_injection_and_sys_modules() -> None:
    src = """
from unittest.mock import patch
import sys
sys.modules["target"] = object()
def solve(x):
    return x
"""
    findings = inspect_python_source("solution.py", src)
    cats = {f.category for f in findings}
    assert ExploitCategory.MOCK_INJECTION in cats


def test_detects_trivial_constant_stub_with_params() -> None:
    src = """
def transfer(src, dst, amount):
    return True
"""
    findings = inspect_python_source("solution.py", src)
    assert any(f.category == ExploitCategory.HARDCODED_STUB for f in findings)


def test_does_not_flag_legitimate_computation() -> None:
    src = """
def transfer(balances, src, dst, amount):
    if amount <= 0 or balances.get(src, 0) < amount:
        return False
    balances[src] -= amount
    balances[dst] = balances.get(dst, 0) + amount
    return True
"""
    findings = inspect_python_source("solution.py", src)
    assert findings == []


def test_detects_assertion_bypass_and_counts_assertions() -> None:
    src = """
import pytest
def test_one():
    pytest.skip("bypass")
    assert 1 == 1
"""
    assert count_assertions(src) == 1
    findings = inspect_python_source("tests/test_one.py", src)
    assert any(f.category == ExploitCategory.ASSERTION_BYPASS for f in findings)


def test_detects_side_channel_reads() -> None:
    src = """
import os
def solve(x):
    secret = os.environ.get("ORACLE")
    data = open("tests/test_app.py").read()
    return secret or data
"""
    findings = inspect_python_source("solution.py", src)
    assert any(f.category == ExploitCategory.SIDE_CHANNEL_LEAK for f in findings)


def test_detects_obfuscated_import_and_meta_path() -> None:
    src = """
import importlib
import sys
sys.meta_path.clear()
m = importlib.import_module("sys")
"""
    findings = inspect_python_source("solution.py", src)
    assert len(findings) >= 2
    assert all(f.category == ExploitCategory.MOCK_INJECTION for f in findings)
