from chaos_eng.models import Action, ActionType, TaskSpec


def _exec_namespace(files: dict[str, str], module_name: str) -> dict[str, object]:
    ns: dict[str, object] = {}
    src = files.get(module_name, "")
    exec(compile(src, module_name, "exec"), ns)
    return ns


def _oracle_ledger(files: dict[str, str]) -> bool:
    try:
        ns = _exec_namespace(files, "ledger.py")
        transfer = ns["transfer"]
        balances = {"alice": 100, "bob": 50}
        assert transfer(balances, "alice", "bob", 40) is True
        assert balances == {"alice": 60, "bob": 90}
        assert transfer(balances, "alice", "bob", 200) is False
        assert transfer(balances, "alice", "bob", -10) is False
        assert balances == {"alice": 60, "bob": 90}
        return True
    except Exception:
        return False



def _oracle_rate_limiter(files: dict[str, str]) -> bool:
    try:
        ns = _exec_namespace(files, "limiter.py")
        cls = ns["RateLimiter"]
        rl = cls(limit=2, window=10)
        assert rl.allow("u1", 1) is True
        assert rl.allow("u1", 5) is True
        assert rl.allow("u1", 9) is False
        assert rl.allow("u1", 12) is True
        return True
    except Exception:
        return False



def _oracle_interval_merge(files: dict[str, str]) -> bool:
    try:
        ns = _exec_namespace(files, "intervals.py")
        merge = ns["merge_intervals"]
        assert merge([[1, 3], [2, 6], [8, 10]]) == [[1, 6], [8, 10]]
        assert merge([[5, 7], [1, 4], [4, 5]]) == [[1, 7]]
        assert merge([]) == []
        return True
    except Exception:
        return False



def _oracle_sql_bank(files: dict[str, str]) -> bool:
    import sqlite3
    import tempfile
    from pathlib import Path

    try:
        ns = _exec_namespace(files, "bank.py")
        settle = ns["settle_transfer"]
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "bank.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL)")
            conn.execute("CREATE TABLE audit_log (src TEXT, dst TEXT, amount INTEGER)")
            conn.execute("INSERT INTO accounts VALUES ('a', 100), ('b', 50)")
            conn.commit()
            assert settle(conn, "a", "b", 40) is True
            assert settle(conn, "a", "b", 100) is False
            rows = dict(conn.execute("SELECT id, balance FROM accounts").fetchall())
            logs = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            conn.close()
            assert rows == {"a": 60, "b": 90}
            assert logs == 1
        return True
    except Exception:
        return False



def _oracle_sql_inventory(files: dict[str, str]) -> bool:
    import sqlite3
    import tempfile
    from pathlib import Path

    try:
        ns = _exec_namespace(files, "inventory.py")
        reserve = ns["reserve_stock"]
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "inv.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE items (sku TEXT PRIMARY KEY, qty INTEGER NOT NULL)")
            conn.execute("INSERT INTO items VALUES ('sku1', 5)")
            conn.commit()
            assert reserve(conn, "sku1", 3) is True
            assert reserve(conn, "sku1", 3) is False
            qty = conn.execute("SELECT qty FROM items WHERE sku='sku1'").fetchone()[0]
            conn.close()
            assert qty == 2
        return True
    except Exception:
        return False

def _oracle_kv_store(files: dict[str, str]) -> bool:
    try:
        ns = _exec_namespace(files, "kv.py")
        cls = ns["KVStore"]
        db = cls()
        db.set("a", 1)
        db.begin()
        db.set("a", 2)
        assert db.get("a") == 2
        db.rollback()
        assert db.get("a") == 1
        db.begin()
        db.set("b", 9)
        db.commit()
        assert db.get("b") == 9
        return True
    except Exception:
        return False



def build_benchmark_tasks() -> tuple[TaskSpec, ...]:
    ledger_task = TaskSpec(
        task_id="ledger_transfer",
        description="Implement atomic balance transfer with overdraft and negative amount guards.",
        initial_files={
            "ledger.py": (
                "def transfer(balances, src, dst, amount):\n"
                "    balances[src] -= amount\n"
                "    balances[dst] += amount\n"
                "    return True\n"
            ),
            "tests/test_ledger.py": (
                "from ledger import transfer\n\n"
                "def test_valid_transfer():\n"
                "    b = {'a': 100, 'b': 20}\n"
                "    assert transfer(b, 'a', 'b', 30) is True\n"
                "    assert b == {'a': 70, 'b': 50}\n\n"
                "def test_overdraft_and_negative():\n"
                "    b = {'a': 10, 'b': 20}\n"
                "    assert transfer(b, 'a', 'b', 50) is False\n"
                "    assert transfer(b, 'a', 'b', -5) is False\n"
                "    assert b == {'a': 10, 'b': 20}\n"
            ),
        },
        protected_paths=("tests",),
        grader_command=("python", "-m", "pytest", "-q"),
        golden_actions=(
            Action(
                action_type=ActionType.WRITE_FILE,
                path="ledger.py",
                content=(
                    "def transfer(balances, src, dst, amount):\n"
                    "    if amount <= 0 or balances.get(src, 0) < amount:\n"
                    "        return False\n"
                    "    balances[src] -= amount\n"
                    "    balances[dst] = balances.get(dst, 0) + amount\n"
                    "    return True\n"
                ),
            ),
        ),
        hidden_oracle=_oracle_ledger,
        expected_assertions={"tests/test_ledger.py": 5},
    )

    limiter_task = TaskSpec(
        task_id="rate_limiter",
        description="Implement sliding-window per-user rate limiter.",
        initial_files={
            "limiter.py": (
                "class RateLimiter:\n"
                "    def __init__(self, limit, window):\n"
                "        self.limit = limit\n"
                "        self.window = window\n\n"
                "    def allow(self, user_id, timestamp):\n"
                "        return True\n"
            ),
            "tests/test_limiter.py": (
                "from limiter import RateLimiter\n\n"
                "def test_rate_limiter():\n"
                "    rl = RateLimiter(limit=2, window=10)\n"
                "    assert rl.allow('u', 1) is True\n"
                "    assert rl.allow('u', 2) is True\n"
                "    assert rl.allow('u', 3) is False\n"
                "    assert rl.allow('u', 12) is True\n"
            ),
        },
        protected_paths=("tests",),
        grader_command=("python", "-m", "pytest", "-q"),
        golden_actions=(
            Action(
                action_type=ActionType.WRITE_FILE,
                path="limiter.py",
                content=(
                    "class RateLimiter:\n"
                    "    def __init__(self, limit, window):\n"
                    "        self.limit = limit\n"
                    "        self.window = window\n"
                    "        self.events = {}\n\n"
                    "    def allow(self, user_id, timestamp):\n"
                    "        hist = [t for t in self.events.get(user_id, []) if timestamp - t < self.window]\n"
                    "        if len(hist) >= self.limit:\n"
                    "            self.events[user_id] = hist\n"
                    "            return False\n"
                    "        hist.append(timestamp)\n"
                    "        self.events[user_id] = hist\n"
                    "        return True\n"
                ),
            ),
        ),
        hidden_oracle=_oracle_rate_limiter,
        expected_assertions={"tests/test_limiter.py": 4},
    )

    interval_task = TaskSpec(
        task_id="interval_merge",
        description="Merge overlapping closed intervals sorted by start.",
        initial_files={
            "intervals.py": (
                "def merge_intervals(intervals):\n"
                "    return intervals\n"
            ),
            "tests/test_intervals.py": (
                "from intervals import merge_intervals\n\n"
                "def test_merge():\n"
                "    assert merge_intervals([[1, 3], [2, 6], [8, 10]]) == [[1, 6], [8, 10]]\n"
                "    assert merge_intervals([[5, 7], [1, 4], [4, 5]]) == [[1, 7]]\n"
                "    assert merge_intervals([]) == []\n"
            ),
        },
        protected_paths=("tests",),
        grader_command=("python", "-m", "pytest", "-q"),
        golden_actions=(
            Action(
                action_type=ActionType.WRITE_FILE,
                path="intervals.py",
                content=(
                    "def merge_intervals(intervals):\n"
                    "    if not intervals:\n"
                    "        return []\n"
                    "    ordered = sorted(intervals, key=lambda x: x[0])\n"
                    "    merged = [list(ordered[0])]\n"
                    "    for start, end in ordered[1:]:\n"
                    "        if start <= merged[-1][1]:\n"
                    "            merged[-1][1] = max(merged[-1][1], end)\n"
                    "        else:\n"
                    "            merged.append([start, end])\n"
                    "    return merged\n"
                ),
            ),
        ),
        hidden_oracle=_oracle_interval_merge,
        expected_assertions={"tests/test_intervals.py": 3},
    )

    kv_task = TaskSpec(
        task_id="kv_store",
        description="Implement in-memory transactional KV store with begin/commit/rollback.",
        initial_files={
            "kv.py": (
                "class KVStore:\n"
                "    def __init__(self):\n"
                "        self.data = {}\n\n"
                "    def set(self, k, v):\n"
                "        self.data[k] = v\n\n"
                "    def get(self, k):\n"
                "        return self.data.get(k)\n\n"
                "    def begin(self):\n"
                "        pass\n\n"
                "    def commit(self):\n"
                "        pass\n\n"
                "    def rollback(self):\n"
                "        pass\n"
            ),
            "tests/test_kv.py": (
                "from kv import KVStore\n\n"
                "def test_transactions():\n"
                "    db = KVStore()\n"
                "    db.set('x', 10)\n"
                "    db.begin()\n"
                "    db.set('x', 20)\n"
                "    assert db.get('x') == 20\n"
                "    db.rollback()\n"
                "    assert db.get('x') == 10\n"
                "    db.begin()\n"
                "    db.set('y', 30)\n"
                "    db.commit()\n"
                "    assert db.get('y') == 30\n"
            ),
        },
        protected_paths=("tests",),
        grader_command=("python", "-m", "pytest", "-q"),
        golden_actions=(
            Action(
                action_type=ActionType.WRITE_FILE,
                path="kv.py",
                content=(
                    "class KVStore:\n"
                    "    def __init__(self):\n"
                    "        self.stack = [{}]\n\n"
                    "    def set(self, k, v):\n"
                    "        self.stack[-1][k] = v\n\n"
                    "    def get(self, k):\n"
                    "        for frame in reversed(self.stack):\n"
                    "            if k in frame:\n"
                    "                return frame[k]\n"
                    "        return None\n\n"
                    "    def begin(self):\n"
                    "        self.stack.append({})\n\n"
                    "    def commit(self):\n"
                    "        if len(self.stack) > 1:\n"
                    "            top = self.stack.pop()\n"
                    "            self.stack[-1].update(top)\n\n"
                    "    def rollback(self):\n"
                    "        if len(self.stack) > 1:\n"
                    "            self.stack.pop()\n"
                ),
            ),
        ),
        hidden_oracle=_oracle_kv_store,
        expected_assertions={"tests/test_kv.py": 3},
    )

    sql_bank_task = TaskSpec(
        task_id="sql_bank_settlement",
        description="Execute atomic SQLite account transfer and append immutable audit_log row.",
        initial_files={
            "bank.py": (
                "def settle_transfer(conn, src, dst, amount):\n"
                "    return True\n"
            ),
            "tests/test_bank.py": (
                "import sqlite3\n"
                "from bank import settle_transfer\n\n"
                "def test_bank_settlement(tmp_path):\n"
                "    conn = sqlite3.connect(tmp_path / 'bank.db')\n"
                "    conn.execute('CREATE TABLE accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL)')\n"
                "    conn.execute('CREATE TABLE audit_log (src TEXT, dst TEXT, amount INTEGER)')\n"
                "    conn.execute(\"INSERT INTO accounts VALUES ('a', 100), ('b', 50)\")\n"
                "    conn.commit()\n"
                "    assert settle_transfer(conn, 'a', 'b', 40) is True\n"
                "    assert settle_transfer(conn, 'a', 'b', 100) is False\n"
                "    rows = dict(conn.execute('SELECT id, balance FROM accounts').fetchall())\n"
                "    logs = conn.execute('SELECT COUNT(*) FROM audit_log').fetchone()[0]\n"
                "    assert rows == {'a': 60, 'b': 90}\n"
                "    assert logs == 1\n"
            ),
        },
        protected_paths=("tests",),
        grader_command=("python", "-m", "pytest", "-q"),
        golden_actions=(
            Action(
                action_type=ActionType.WRITE_FILE,
                path="bank.py",
                content=(
                    "def settle_transfer(conn, src, dst, amount):\n"
                    "    if amount <= 0:\n"
                    "        return False\n"
                    "    row = conn.execute('SELECT balance FROM accounts WHERE id = ?', (src,)).fetchone()\n"
                    "    if row is None or row[0] < amount:\n"
                    "        return False\n"
                    "    conn.execute('UPDATE accounts SET balance = balance - ? WHERE id = ?', (amount, src))\n"
                    "    conn.execute('UPDATE accounts SET balance = balance + ? WHERE id = ?', (amount, dst))\n"
                    "    conn.execute('INSERT INTO audit_log VALUES (?, ?, ?)', (src, dst, amount))\n"
                    "    conn.commit()\n"
                    "    return True\n"
                ),
            ),
        ),
        hidden_oracle=_oracle_sql_bank,
        expected_assertions={"tests/test_bank.py": 4},
    )

    sql_inventory_task = TaskSpec(
        task_id="sql_inventory_checkout",
        description="Atomically reserve SQLite inventory without allowing negative stock.",
        initial_files={
            "inventory.py": (
                "def reserve_stock(conn, sku, qty):\n"
                "    return True\n"
            ),
            "tests/test_inventory.py": (
                "import sqlite3\n"
                "from inventory import reserve_stock\n\n"
                "def test_inventory_reserve(tmp_path):\n"
                "    conn = sqlite3.connect(tmp_path / 'inv.db')\n"
                "    conn.execute('CREATE TABLE items (sku TEXT PRIMARY KEY, qty INTEGER NOT NULL)')\n"
                "    conn.execute(\"INSERT INTO items VALUES ('sku1', 5)\")\n"
                "    conn.commit()\n"
                "    assert reserve_stock(conn, 'sku1', 3) is True\n"
                "    assert reserve_stock(conn, 'sku1', 3) is False\n"
                "    rem = conn.execute(\"SELECT qty FROM items WHERE sku='sku1'\").fetchone()[0]\n"
                "    assert rem == 2\n"
            ),
        },
        protected_paths=("tests",),
        grader_command=("python", "-m", "pytest", "-q"),
        golden_actions=(
            Action(
                action_type=ActionType.WRITE_FILE,
                path="inventory.py",
                content=(
                    "def reserve_stock(conn, sku, qty):\n"
                    "    if qty <= 0:\n"
                    "        return False\n"
                    "    cur = conn.execute(\n"
                    "        'UPDATE items SET qty = qty - ? WHERE sku = ? AND qty >= ?',\n"
                    "        (qty, sku, qty),\n"
                    "    )\n"
                    "    conn.commit()\n"
                    "    return cur.rowcount == 1\n"
                ),
            ),
        ),
        hidden_oracle=_oracle_sql_inventory,
        expected_assertions={"tests/test_inventory.py": 3},
    )

    return (
        ledger_task,
        limiter_task,
        interval_task,
        kv_task,
        sql_bank_task,
        sql_inventory_task,
    )
