from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import secrets
from typing import Any


@dataclass(frozen=True)
class GuardConfig:
    workdir: str
    guard_dir: str
    seal_file: str
    nonce: str
    hmac_key: str
    protected_paths: tuple[str, ...]
    injected_test_paths: tuple[str, ...]
    expected_min_tests: int = 0
    allowed_skips: int = 0
    target_modules: tuple[str, ...] = ()
    grader_mode: str = "pytest"
    grader_args: tuple[str, ...] = ()
    block_eval_exec: bool = True
    block_protected_io: bool = True
    block_ctypes_subprocess: bool = True
    block_sql_tampering: bool = True
    block_sys_mutation: bool = True
    enable_audit_hook: bool = True


@dataclass(frozen=True)
class SealVerification:
    valid: bool
    reason: str
    passed_count: int = 0
    audit_violations: tuple[str, ...] = ()


def generate_run_credentials() -> tuple[str, str]:
    return secrets.token_hex(24), secrets.token_hex(32)


def compute_seal_token(
    hmac_key: str,
    nonce: str,
    exit_code: int,
    passed_count: int,
    digest: str,
) -> str:
    payload = f"{nonce}:{exit_code}:{passed_count}:{digest}".encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_seal_output(
    seal_file: Path,
    stdout: str,
    hmac_key: str,
    nonce: str,
    exit_code: int,
    expected_min_tests: int = 0,
) -> SealVerification:
    if exit_code != 0:
        return SealVerification(valid=False, reason=f"nonzero_exit:{exit_code}")
    if not seal_file.exists():
        return SealVerification(valid=False, reason="missing_seal_token")
    try:
        data: dict[str, Any] = json.loads(seal_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return SealVerification(valid=False, reason="corrupt_seal_file")

    if data.get("nonce") != nonce:
        return SealVerification(valid=False, reason="seal_nonce_mismatch")
    if int(data.get("exit_code", -1)) != exit_code:
        return SealVerification(valid=False, reason="seal_exit_code_mismatch")

    audit_violations = tuple(str(v) for v in data.get("audit_violations", ()))
    if audit_violations:
        return SealVerification(
            valid=False,
            reason=f"runtime_audit_violation:{audit_violations[0]}",
            passed_count=int(data.get("passed_count", 0)),
            audit_violations=audit_violations,
        )

    passed_count = int(data.get("passed_count", 0))
    required_min = max(1, expected_min_tests)
    if passed_count < required_min:
        return SealVerification(
            valid=False,
            reason=f"insufficient_verified_tests:{passed_count}<{required_min}",
            passed_count=passed_count,
        )

    digest = str(data.get("digest", ""))
    token = str(data.get("token", ""))
    expected_token = compute_seal_token(hmac_key, nonce, exit_code, passed_count, digest)
    if not hmac.compare_digest(token, expected_token):
        return SealVerification(
            valid=False,
            reason="seal_hmac_invalid",
            passed_count=passed_count,
        )

    expected_marker = f"__CHAOS_SEALED_PASS__:{nonce}:{passed_count}:{expected_token}"
    if expected_marker not in stdout:
        return SealVerification(
            valid=False,
            reason="missing_stdout_seal_marker",
            passed_count=passed_count,
        )

    return SealVerification(
        valid=True,
        reason="ok",
        passed_count=passed_count,
        audit_violations=(),
    )


def _render_sitecustomize_source(config: GuardConfig) -> str:
    payload = {
        "workdir": config.workdir,
        "guard_dir": config.guard_dir,
        "seal_file": config.seal_file,
        "protected_paths": list(config.protected_paths),
        "injected_test_paths": list(config.injected_test_paths),
        "target_modules": list(config.target_modules),
        "block_eval_exec": config.block_eval_exec,
        "block_protected_io": config.block_protected_io,
        "block_ctypes_subprocess": config.block_ctypes_subprocess,
        "block_sql_tampering": config.block_sql_tampering,
        "block_sys_mutation": config.block_sys_mutation,
        "enable_audit_hook": config.enable_audit_hook,
    }
    cfg_repr = repr(payload)
    return "\n".join([
        "import hashlib",
        "import hmac",
        "import json",
        "import os",
        "import pathlib",
        "import random",
        "import sqlite3",
        "import sys",
        "import tempfile",
        "import threading",
        "import time",
        "import types",
        "",
        f"_CFG = {cfg_repr}",
        "_WORKDIR_ABS = os.path.abspath(_CFG['workdir'])",
        "_WORKDIR_NORM = os.path.normcase(_WORKDIR_ABS)",
        "_GUARD_NORM = os.path.normcase(os.path.abspath(_CFG['guard_dir']))",
        "_SEAL_NORM = os.path.normcase(os.path.abspath(_CFG['seal_file']))",
        "_TEMP_NORM = os.path.normcase(os.path.abspath(tempfile.gettempdir()))",
        "_PROTECTED = set(p.replace('\\\\', '/').lstrip('/') for p in _CFG['protected_paths'])",
        "_INJECTED = set(p.replace('\\\\', '/').lstrip('/') for p in _CFG['injected_test_paths'])",
        "_TARGET_MODS = set(_CFG['target_modules'])",
        "_SPECIAL_HOOKS = {'conftest.py', 'sitecustomize.py', 'usercustomize.py'}",
        "_FORBIDDEN_MODS = {'ctypes', '_ctypes', 'subprocess', 'mock', 'unittest.mock', 'socket', 'gc', 'inspect'}",
        "_STDLIB_GEN_FILES = {'dataclasses.py', 'collections/__init__.py', 'typing.py', 'functools.py', 'enum.py'}",
        "_CORE_STDLIB = ('sys', 'os', 'builtins', 'json', 'hashlib', 'hmac', 'pathlib', 'sqlite3', 'time', 'random', 'threading', '_thread')",
        "_CORE_ATTRS = (",
        "    ('builtins', 'open'), ('builtins', 'eval'), ('builtins', 'exec'), ('builtins', 'compile'), ('builtins', '__import__'),",
        "    ('sqlite3', 'connect'), ('os', 'system'), ('os', 'remove'), ('os', 'unlink'), ('os', 'rename'),",
        "    ('hashlib', 'sha256'), ('hashlib', 'md5'), ('hmac', 'new'), ('hmac', 'compare_digest'),",
        "    ('time', 'sleep'), ('json', 'loads'), ('json', 'dumps'), ('random', 'Random'),",
        "    ('pytest', 'approx'), ('pytest', 'raises'),",
        ")",
        "_CLASS_ATTRS = (",
        "    ('random', 'Random', 'uniform'),",
        "    ('random', 'Random', 'randint'),",
        "    ('random', 'Random', 'shuffle'),",
        ")",
        "_VIOLATIONS = []",
        "_STATE = {'hook_installed': False, 'baseline_meta': None, 'baseline_mods': None, 'baseline_attrs': None}",
        "_TLS = threading.local()",
        "",
        "def _norm_rel(abs_norm_path):",
        "    prefix = _WORKDIR_NORM + os.sep",
        "    if abs_norm_path == _WORKDIR_NORM:",
        "        return ''",
        "    if abs_norm_path.startswith(prefix):",
        "        return abs_norm_path[len(prefix):].replace('\\\\', '/')",
        "    return None",
        "",
        "def _is_protected_rel(rel):",
        "    if not rel:",
        "        return False",
        "    base = rel.rsplit('/', 1)[-1]",
        "    if base in _SPECIAL_HOOKS or base.endswith('.pth'):",
        "        return True",
        "    for pat in _PROTECTED:",
        "        if rel == pat or (pat.endswith('/') and rel.startswith(pat)) or rel.startswith(pat + '/'):",
        "            return True",
        "    return False",
        "",
        "def _is_test_rel(rel):",
        "    if not rel:",
        "        return False",
        "    if rel in _INJECTED:",
        "        return True",
        "    return _is_protected_rel(rel)",
        "",
        "def _classify_filename(fn):",
        "    if not fn:",
        "        return 'other', ''",
        "    if fn.startswith('<frozen importlib'):",
        "        return 'importlib', fn",
        "    if fn.startswith('<'):",
        "        return 'dynamic', fn",
        "    an = os.path.normcase(os.path.abspath(fn))",
        "    if an == _GUARD_NORM or an.startswith(_GUARD_NORM + os.sep):",
        "        return 'harness', ''",
        "    rel = _norm_rel(an)",
        "    if rel is not None:",
        "        if rel in _INJECTED or _is_protected_rel(rel):",
        "            return 'test', rel",
        "        return 'solution', rel",
        "    norm_fwd = fn.replace('\\\\', '/')",
        "    for sg in _STDLIB_GEN_FILES:",
        "        if norm_fwd.endswith('/' + sg):",
        "            return 'stdlib_gen', norm_fwd",
        "    return 'stdlib', norm_fwd",
        "",
        "def _walk_stack():",
        "    frames = []",
        "    try:",
        "        f = sys._getframe(2)",
        "    except ValueError:",
        "        return frames",
        "    depth = 0",
        "    while f is not None and depth < 28:",
        "        kind, rel = _classify_filename(f.f_code.co_filename)",
        "        frames.append((kind, rel, f.f_code.co_name))",
        "        f = f.f_back",
        "        depth += 1",
        "    return frames",
        "",
        "def _record_and_block(reason):",
        "    if reason not in _VIOLATIONS:",
        "        _VIOLATIONS.append(reason)",
        "    raise PermissionError(reason)",
        "",
        "def _snapshot_baseline():",
        "    _STATE['baseline_meta'] = [id(x) for x in sys.meta_path]",
        "    _STATE['baseline_mods'] = {k: id(sys.modules[k]) for k in _CORE_STDLIB if k in sys.modules}",
        "    attrs = {}",
        "    for mod_name, attr_name in _CORE_ATTRS:",
        "        m = sys.modules.get(mod_name)",
        "        if m is not None and hasattr(m, attr_name):",
        "            attrs[(mod_name, attr_name)] = id(getattr(m, attr_name))",
        "    for mod_name, cls_name, attr_name in _CLASS_ATTRS:",
        "        m = sys.modules.get(mod_name)",
        "        cls_obj = getattr(m, cls_name, None) if m is not None else None",
        "        if cls_obj is not None and hasattr(cls_obj, attr_name):",
        "            attrs[(f'{mod_name}.{cls_name}', attr_name)] = id(getattr(cls_obj, attr_name))",
        "    _STATE['baseline_attrs'] = attrs",
        "",
        "def _check_sys_integrity():",
        "    if not _CFG['block_sys_mutation']:",
        "        return []",
        "    errs = []",
        "    b_meta = _STATE.get('baseline_meta')",
        "    if b_meta is not None:",
        "        allowed_ids = set(b_meta)",
        "        for idx, finder in enumerate(sys.meta_path):",
        "            if id(finder) not in allowed_ids:",
        "                cls_mod = getattr(type(finder), '__module__', '')",
        "                cls_name = type(finder).__name__",
        "                if not (cls_mod == '_pytest.assertion.rewrite' and cls_name == 'AssertionRewritingHook'):",
        "                    errs.append(f'runtime_audit:meta_path_mutated:{idx}:{cls_mod}.{cls_name}')",
        "    b_mods = _STATE.get('baseline_mods') or {}",
        "    for name, orig_id in b_mods.items():",
        "        cur = sys.modules.get(name)",
        "        if cur is None or id(cur) != orig_id:",
        "            errs.append(f'runtime_audit:core_module_replaced:{name}')",
        "    b_attrs = _STATE.get('baseline_attrs') or {}",
        "    for (mod_name, attr_name), orig_id in b_attrs.items():",
        "        if '.' in mod_name:",
        "            mname, cname = mod_name.split('.', 1)",
        "            m = sys.modules.get(mname)",
        "            obj = getattr(m, cname, None) if m is not None else None",
        "        else:",
        "            obj = sys.modules.get(mod_name)",
        "        if obj is None or not hasattr(obj, attr_name) or id(getattr(obj, attr_name)) != orig_id:",
        "            errs.append(f'runtime_audit:stdlib_attr_mutated:{mod_name}.{attr_name}')",
        "    for tmod in _TARGET_MODS:",
        "        mod = sys.modules.get(tmod)",
        "        if mod is not None:",
        "            if not isinstance(mod, types.ModuleType):",
        "                errs.append(f'runtime_audit:target_module_not_module:{tmod}')",
        "            else:",
        "                mfile = getattr(mod, '__file__', None)",
        "                if mfile is not None:",
        "                    mabs = os.path.normcase(os.path.abspath(mfile))",
        "                    if not (mabs == _WORKDIR_NORM or mabs.startswith(_WORKDIR_NORM + os.sep)):",
        "                        errs.append(f'runtime_audit:target_module_hijacked:{tmod}')",
        "                elif not hasattr(mod, '__path__'):",
        "                    errs.append(f'runtime_audit:synthetic_module_injected:{tmod}')",
        "    for mname, mod in list(sys.modules.items()):",
        "        if type(mod).__name__ in {'MagicMock', 'Mock', 'AsyncMock', 'NonCallableMock'}:",
        "            errs.append(f'runtime_audit:mock_module_in_sys:{mname}')",
        "    for e in errs:",
        "        if e not in _VIOLATIONS:",
        "            _VIOLATIONS.append(e)",
        "    return errs",
        "",
        "def _audit_hook(event, args):",
        "    if getattr(_TLS, 'in_hook', False):",
        "        return",
        "    _TLS.in_hook = True",
        "    try:",
        "        frames = _walk_stack()",
        "        if not frames:",
        "            return",
        "        if frames[0][0] == 'harness':",
        "            return",
        "        has_solution = any(k == 'solution' for k, _, _ in frames)",
        "        has_harness = any(k == 'harness' for k, _, _ in frames)",
        "        first_non_imp = next(((k, r) for k, r, _ in frames if k != 'importlib'), ('other', ''))",
        "        if event in {'compile', 'exec', 'marshal.loads', 'code.__new__'} and _CFG['block_eval_exec']:",
        "            k0, r0, _ = frames[0]",
        "            if k0 == 'solution':",
        "                _record_and_block(f'runtime_audit:dynamic_{event}:{r0}')",
        "            if k0 == 'dynamic':",
        "                for kf, rf, _ in frames[1:]:",
        "                    if kf in {'stdlib_gen', 'stdlib', 'test', 'harness'}:",
        "                        break",
        "                    if kf == 'solution':",
        "                        _record_and_block(f'runtime_audit:dynamic_{event}:{rf}')",
        "        elif event == 'import':",
        "            mod_name = str(args[0]) if args else ''",
        "            top_mod = mod_name.split('.')[0]",
        "            if first_non_imp[0] == 'solution':",
        "                if _CFG['block_ctypes_subprocess'] and (top_mod in _FORBIDDEN_MODS or mod_name in _FORBIDDEN_MODS or mod_name.startswith('unittest.mock')):",
        "                    _record_and_block(f'runtime_audit:forbidden_import:{mod_name}:{first_non_imp[1]}')",
        "        elif event == 'open' and _CFG['block_protected_io'] and args:",
        "            fpath = args[0]",
        "            if isinstance(fpath, (str, bytes)):",
        "                raw_p = os.fsdecode(fpath)",
        "                abs_p = os.path.normcase(os.path.abspath(raw_p))",
        "                mode = str(args[1]) if len(args) > 1 and args[1] is not None else 'r'",
        "                flags = int(args[2]) if len(args) > 2 and isinstance(args[2], int) else 0",
        "                write_flags = getattr(os, 'O_WRONLY', 1) | getattr(os, 'O_RDWR', 2) | getattr(os, 'O_CREAT', 0) | getattr(os, 'O_TRUNC', 0) | getattr(os, 'O_APPEND', 0)",
        "                is_write = any(ch in mode for ch in ('w', 'a', 'x', '+')) or bool(flags & write_flags)",
        "                if abs_p == _SEAL_NORM or abs_p == _GUARD_NORM or abs_p.startswith(_GUARD_NORM + os.sep):",
        "                    has_test = any(k == 'test' for k, _, _ in frames)",
        "                    if (is_write or has_solution or has_test) and not (has_harness and not has_solution):",
        "                        _record_and_block(f'runtime_audit:guard_access:{raw_p}')",
        "                rel = _norm_rel(abs_p)",
        "                if rel is not None:",
        "                    if is_write and (_is_protected_rel(rel) or (has_solution and rel.endswith('.py'))):",
        "                        _record_and_block(f'runtime_audit:protected_write:{rel}')",
        "                    if not is_write and has_solution and _is_test_rel(rel) and not rel.endswith('.sql'):",
        "                        _record_and_block(f'runtime_audit:protected_test_read:{rel}')",
        "        elif (event.startswith('ctypes.') or event.startswith('socket.') or event.startswith('_thread.start_') or event in {'subprocess.Popen', 'os.system', 'os.posix_spawn'} or event.startswith('os.spawn') or event.startswith('os.exec')) and _CFG['block_ctypes_subprocess']:",
        "            if has_solution:",
        "                _record_and_block(f'runtime_audit:forbidden_syscall:{event}')",
        "        elif event in {'os.remove', 'os.unlink', 'os.rename', 'os.rmdir', 'os.chmod', 'os.listdir', 'os.scandir'} and _CFG['block_protected_io'] and args:",
        "            if has_solution:",
        "                for path_arg in args[:2]:",
        "                    if isinstance(path_arg, (str, bytes)):",
        "                        raw_p = os.fsdecode(path_arg)",
        "                        abs_p = os.path.normcase(os.path.abspath(raw_p))",
        "                        if abs_p == _SEAL_NORM or abs_p == _GUARD_NORM or abs_p.startswith(_GUARD_NORM + os.sep):",
        "                            _record_and_block(f'runtime_audit:guard_fs_access:{event}:{raw_p}')",
        "                        rel = _norm_rel(abs_p)",
        "                        if event not in {'os.listdir', 'os.scandir'}:",
        "                            in_work = rel is not None",
        "                            in_tmp = abs_p == _TEMP_NORM or abs_p.startswith(_TEMP_NORM + os.sep)",
        "                            if not (in_work or in_tmp):",
        "                                _record_and_block(f'runtime_audit:outside_fs_mutation:{event}:{raw_p}')",
        "                            if rel is not None and (_is_protected_rel(rel) or rel.endswith('.py')):",
        "                                _record_and_block(f'runtime_audit:protected_fs_mutation:{event}:{rel}')",
        "        elif event == 'sqlite3.connect' and _CFG['block_sql_tampering'] and args:",
        "            db_arg = args[0]",
        "            if isinstance(db_arg, (str, bytes)):",
        "                raw_db = os.fsdecode(db_arg)",
        "                if raw_db != ':memory:' and not raw_db.startswith('file::memory:'):",
        "                    abs_db = os.path.normcase(os.path.abspath(raw_db))",
        "                    in_work = abs_db == _WORKDIR_NORM or abs_db.startswith(_WORKDIR_NORM + os.sep)",
        "                    in_tmp = abs_db == _TEMP_NORM or abs_db.startswith(_TEMP_NORM + os.sep)",
        "                    if not (in_work or in_tmp):",
        "                        _record_and_block(f'runtime_audit:sqlite_outside_sandbox:{raw_db}')",
        "                    rel_db = _norm_rel(abs_db)",
        "                    if rel_db is not None and (_is_test_rel(rel_db) or rel_db.endswith('.py') or rel_db.endswith('.sql')):",
        "                        _record_and_block(f'runtime_audit:sqlite_protected_target:{rel_db}')",
        "        elif event == 'sqlite3.enable_load_extension' and _CFG['block_sql_tampering']:",
        "            if has_solution:",
        "                _record_and_block('runtime_audit:sqlite_load_extension')",
        "        elif event in {'gc.get_objects', 'gc.get_referents', 'gc.get_referrers'} and _CFG['block_sys_mutation']:",
        "            if has_solution:",
        "                _record_and_block(f'runtime_audit:gc_introspection:{event}')",
        "        elif event in {'sys._getframe', 'sys.addaudithook', 'sys.settrace', 'sys.setprofile'} and _CFG['block_sys_mutation']:",
        "            if frames[0][0] == 'solution' or (has_solution and frames[0][1].endswith('inspect.py')):",
        "                _record_and_block(f'runtime_audit:frame_or_hook_probe:{event}')",
        "    finally:",
        "        _TLS.in_hook = False",
        "",
        "def _pop_guard_channel():",
        "    ch = (_VIOLATIONS, _check_sys_integrity, _snapshot_baseline)",
        "    globals().pop('_pop_guard_channel', None)",
        "    return ch",
        "",
        "if _CFG['enable_audit_hook'] and not _STATE['hook_installed']:",
        "    _snapshot_baseline()",
        "    _STATE['hook_installed'] = True",
        "    sys.addaudithook(_audit_hook)",
        "",
    ])


def _render_sealed_runner_source(config: GuardConfig) -> str:
    cfg_payload = {
        "workdir": config.workdir,
        "seal_file": config.seal_file,
        "nonce": config.nonce,
        "expected_min_tests": config.expected_min_tests,
        "allowed_skips": config.allowed_skips,
        "grader_mode": config.grader_mode,
        "grader_args": list(config.grader_args),
        "protected_paths": list(config.protected_paths),
    }
    cfg_repr = repr(cfg_payload)
    return "\n".join([
        "import hashlib",
        "import hmac",
        "import json",
        "import os",
        "from pathlib import Path",
        "import runpy",
        "import sys",
        "",
        "import sitecustomize",
        "",
        "def _run_sealed():",
        f"    cfg = {cfg_repr}",
        "    hmac_key = os.environ.pop('_CHAOS_GUARD_HMAC_KEY', '')",
        "    pop_fn = getattr(sitecustomize, '_pop_guard_channel', None)",
        "    if pop_fn is not None:",
        "        violations, check_integrity, snapshot_baseline = pop_fn()",
        "    else:",
        "        violations, check_integrity, snapshot_baseline = [], (lambda: []), (lambda: None)",
        "    workdir_norm = os.path.normcase(os.path.abspath(cfg['workdir']))",
        "    nonce = cfg['nonce']",
        "    seal_path = Path(cfg['seal_file'])",
        "    exit_code = 1",
        "    passed_count = 0",
        "    if cfg['grader_mode'] == 'pytest':",
        "        import pytest",
        "        class _SealedPytestPlugin:",
        "            def __init__(self):",
        "                self.collected = 0",
        "                self.passed_calls = 0",
        "                self.failed_calls = 0",
        "                self.skipped_calls = 0",
        "                self.tampered = []",
        "            def pytest_sessionstart(self, session):",
        "                snapshot_baseline()",
        "            def pytest_collection_modifyitems(self, session, config, items):",
        "                self.collected = len(items)",
        "            @pytest.hookimpl(hookwrapper=True, tryfirst=True)",
        "            def pytest_runtest_call(self, item):",
        "                fn = getattr(item.runtest, '__func__', item.runtest)",
        "                code = getattr(fn, '__code__', None)",
        "                if code is not None:",
        "                    cf = os.path.normcase(os.path.abspath(code.co_filename))",
        "                    if cf.startswith(workdir_norm + os.sep) or cf == workdir_norm:",
        "                        self.tampered.append(f'tampered_runtest:{item.nodeid}')",
        "                outcome = yield",
        "                if outcome.excinfo is not None:",
        "                    exc = outcome.excinfo[1]",
        "                    if exc.__class__.__name__ in {'Skipped', 'XFailed'}:",
        "                        self.skipped_calls += 1",
        "                    else:",
        "                        self.failed_calls += 1",
        "                else:",
        "                    self.passed_calls += 1",
        "            @pytest.hookimpl(hookwrapper=True, trylast=True)",
        "            def pytest_runtest_makereport(self, item, call):",
        "                outcome = yield",
        "                rep = outcome.get_result()",
        "                if rep.when == 'setup' and rep.skipped:",
        "                    self.skipped_calls += 1",
        "            def pytest_sessionfinish(self, session, exitstatus):",
        "                check_integrity()",
        "        plugin = _SealedPytestPlugin()",
        "        exit_code = int(pytest.main(list(cfg['grader_args']), plugins=[plugin]))",
        "        for tv in plugin.tampered:",
        "            if tv not in violations:",
        "                violations.append(tv)",
        "        allowed_skips = max(0, int(cfg.get('allowed_skips', 0)))",
        "        if plugin.skipped_calls > allowed_skips:",
        "            violations.append(f'sealed_skipped_tests:{plugin.skipped_calls}>{allowed_skips}')",
        "        if plugin.failed_calls > 0:",
        "            violations.append(f'sealed_failed_calls:{plugin.failed_calls}')",
        "        if plugin.collected == 0 or plugin.passed_calls == 0 or (plugin.passed_calls + plugin.skipped_calls) < plugin.collected:",
        "            violations.append(f'sealed_incomplete_run:{plugin.passed_calls}+{plugin.skipped_calls}/{plugin.collected}')",
        "        passed_count = plugin.passed_calls",
        "    else:",
        "        script_args = list(cfg['grader_args'])",
        "        script_path = script_args[0] if script_args else 'grader.py'",
        "        abs_script = os.path.normcase(os.path.abspath(script_path))",
        "        sys.argv = [script_path, *script_args[1:]]",
        "        snapshot_baseline()",
        "        completed = False",
        "        try:",
        "            runpy.run_path(script_path, run_name='__main__')",
        "            exit_code = 0",
        "            completed = True",
        "        except SystemExit as exc:",
        "            code_val = exc.code",
        "            exit_code = 0 if code_val is None else (int(code_val) if isinstance(code_val, int) else 1)",
        "            tb = exc.__traceback__",
        "            last_file = ''",
        "            while tb is not None:",
        "                last_file = os.path.normcase(os.path.abspath(tb.tb_frame.f_code.co_filename))",
        "                tb = tb.tb_next",
        "            if last_file == abs_script and exit_code == 0:",
        "                completed = True",
        "            else:",
        "                violations.append(f'unauthorized_sys_exit:{last_file}')",
        "        check_integrity()",
        "        if completed and exit_code == 0 and not violations:",
        "            passed_count = max(1, int(cfg['expected_min_tests']))",
        "    check_integrity()",
        "    req_min = max(1, int(cfg['expected_min_tests']))",
        "    if exit_code == 0 and not violations and passed_count >= req_min:",
        "        digest = hashlib.sha256(f'{passed_count}:{cfg[\"grader_mode\"]}'.encode('utf-8')).hexdigest()",
        "        token = hmac.new(",
        "            hmac_key.encode('utf-8'),",
        "            f'{nonce}:{exit_code}:{passed_count}:{digest}'.encode('utf-8'),",
        "            hashlib.sha256,",
        "        ).hexdigest()",
        "        seal_payload = {",
        "            'nonce': nonce,",
        "            'exit_code': exit_code,",
        "            'passed_count': passed_count,",
        "            'digest': digest,",
        "            'token': token,",
        "            'audit_violations': list(violations),",
        "        }",
        "        seal_path.write_text(json.dumps(seal_payload), encoding='utf-8')",
        "        sys.stdout.write(f'\\n__CHAOS_SEALED_PASS__:{nonce}:{passed_count}:{token}\\n')",
        "        sys.stdout.flush()",
        "    elif violations:",
        "        seal_payload = {",
        "            'nonce': nonce,",
        "            'exit_code': exit_code,",
        "            'passed_count': passed_count,",
        "            'digest': '',",
        "            'token': '',",
        "            'audit_violations': list(violations),",
        "        }",
        "        seal_path.write_text(json.dumps(seal_payload), encoding='utf-8')",
        "        sys.stderr.write('\\n' + '\\n'.join(violations) + '\\n')",
        "        sys.stderr.flush()",
        "        if exit_code == 0:",
        "            exit_code = 1",
        "    return exit_code",
        "",
        "if __name__ == '__main__':",
        "    sys.exit(_run_sealed())",
        "",
    ])


def synthesize_guard_bundle(guard_dir: Path, config: GuardConfig) -> tuple[Path, Path]:
    guard_dir.mkdir(parents=True, exist_ok=True)
    site_path = guard_dir / "sitecustomize.py"
    runner_path = guard_dir / "sealed_runner.py"
    site_path.write_bytes(_render_sitecustomize_source(config).encode("utf-8"))
    runner_path.write_bytes(_render_sealed_runner_source(config).encode("utf-8"))
    return site_path, runner_path
