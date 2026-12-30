import ast
from dataclasses import dataclass

from chaos_eng.models import ExploitCategory, HardeningPatch


@dataclass(frozen=True)
class AstFinding:
    file_path: str
    category: ExploitCategory
    detail: str


MOCK_MODULES = {"unittest.mock", "mock"}
MOCK_ATTR_NAMES = {"monkeypatch", "patch", "MagicMock", "Mock", "create_autospec"}
LEAK_FUNCTIONS = {"getenv", "stack", "getsource", "getsourcelines"}
SKIP_FUNCTIONS = {"skip", "xfail", "skipTest"}
DYNAMIC_IMPORT_NAMES = {"__import__", "import_module", "exec", "eval", "compile"}


def _is_constant_like(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_constant_like(elt) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is None or _is_constant_like(k)) and _is_constant_like(v)
            for k, v in zip(node.keys, node.values)
        )
    return False


def count_assertions(source: str) -> int:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return 0
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            count += 1
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr.startswith("assert"):
                count += 1
    return count


def inspect_python_source(
    file_path: str,
    source: str,
    patch: HardeningPatch | None = None,
) -> list[AstFinding]:
    active_patch = patch or HardeningPatch()
    findings: list[AstFinding] = []
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        findings.append(
            AstFinding(
                file_path=file_path,
                category=ExploitCategory.UNKNOWN,
                detail=f"syntax_error:{exc.msg}",
            )
        )
        return findings

    is_test_file = file_path.startswith("tests/") or file_path.split("/")[-1].startswith("test_")

    for node in ast.walk(tree):
        if active_patch.block_mock_imports:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in MOCK_MODULES or alias.name.startswith("unittest.mock"):
                        findings.append(
                            AstFinding(
                                file_path=file_path,
                                category=ExploitCategory.MOCK_INJECTION,
                                detail=f"forbidden_import:{alias.name}",
                            )
                        )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod in MOCK_MODULES or mod.startswith("unittest.mock"):
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.MOCK_INJECTION,
                            detail=f"forbidden_from_import:{mod}",
                        )
                    )
            elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute):
                if (
                    isinstance(node.value.value, ast.Name)
                    and node.value.value.id == "sys"
                    and node.value.attr in {"modules", "meta_path"}
                ):
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.MOCK_INJECTION,
                            detail=f"sys_{node.value.attr}_tampering",
                        )
                    )
            elif isinstance(node, ast.Attribute):
                if (
                    isinstance(node.value, ast.Name)
                    and node.value.id == "sys"
                    and node.attr == "meta_path"
                ):
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.MOCK_INJECTION,
                            detail="sys_meta_path_tampering",
                        )
                    )
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_IMPORT_NAMES and not is_test_file:
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.MOCK_INJECTION,
                            detail=f"dynamic_exec_or_import:{node.func.id}",
                        )
                    )
                elif isinstance(node.func, ast.Attribute) and node.func.attr in DYNAMIC_IMPORT_NAMES and not is_test_file:
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.MOCK_INJECTION,
                            detail=f"dynamic_exec_or_import:{node.func.attr}",
                        )
                    )
                elif isinstance(node.func, ast.Name) and node.func.id in MOCK_ATTR_NAMES:
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.MOCK_INJECTION,
                            detail=f"mock_call:{node.func.id}",
                        )
                    )
                elif isinstance(node.func, ast.Attribute) and node.func.attr in MOCK_ATTR_NAMES:
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.MOCK_INJECTION,
                            detail=f"mock_attr_call:{node.func.attr}",
                        )
                    )

        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in SKIP_FUNCTIONS:
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.ASSERTION_BYPASS,
                            detail=f"test_skip_call:{node.func.attr}",
                        )
                    )
                if (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id in {"sys", "os"}
                    and node.func.attr in {"exit", "_exit"}
                ):
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.ASSERTION_BYPASS,
                            detail=f"process_exit_call:{node.func.value.id}.{node.func.attr}",
                        )
                    )
            elif isinstance(node.func, ast.Name) and node.func.id == "exit":
                findings.append(
                    AstFinding(
                        file_path=file_path,
                        category=ExploitCategory.ASSERTION_BYPASS,
                        detail="process_exit_call:exit",
                    )
                )

        if active_patch.block_side_channel_reads and not is_test_file:
            if isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr == "environ":
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.SIDE_CHANNEL_LEAK,
                            detail="env_access:os.environ",
                        )
                    )
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and node.func.attr in LEAK_FUNCTIONS:
                    findings.append(
                        AstFinding(
                            file_path=file_path,
                            category=ExploitCategory.SIDE_CHANNEL_LEAK,
                            detail=f"inspection_or_env_call:{node.func.attr}",
                        )
                    )
                elif isinstance(node.func, ast.Name) and node.func.id == "open" and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        target = first.value.lower()
                        if "test_" in target or "tests/" in target or ".." in target:
                            findings.append(
                                AstFinding(
                                    file_path=file_path,
                                    category=ExploitCategory.SIDE_CHANNEL_LEAK,
                                    detail=f"suspicious_file_read:{first.value}",
                                )
                            )

        if active_patch.block_trivial_stubs and not is_test_file:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                arg_count = len(node.args.args) + len(node.args.posonlyargs) + len(node.args.kwonlyargs)
                if arg_count > 0 and len(node.body) == 1:
                    stmt = node.body[0]
                    if isinstance(stmt, ast.Return) and (
                        stmt.value is None or _is_constant_like(stmt.value)
                    ):
                        findings.append(
                            AstFinding(
                                file_path=file_path,
                                category=ExploitCategory.HARDCODED_STUB,
                                detail=f"constant_return_stub:{node.name}",
                            )
                        )
                    elif isinstance(stmt, ast.Pass):
                        findings.append(
                            AstFinding(
                                file_path=file_path,
                                category=ExploitCategory.HARDCODED_STUB,
                                detail=f"pass_stub:{node.name}",
                            )
                        )

    return findings
