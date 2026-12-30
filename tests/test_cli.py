import json

from chaos_eng.cli import main, run_audit


def test_cli_single_task_json_output(capsys) -> None:
    exit_code = main(["--task", "ledger_transfer", "--json"])
    assert exit_code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert len(payload) == 1
    assert payload[0]["task_id"] == "ledger_transfer"
    assert payload[0]["verified"] is True
    assert len(payload[0]["exploits_discovered"]) >= 3


def test_run_audit_unknown_task_returns_empty() -> None:
    assert run_audit("nonexistent_task") == []
    assert main(["--task", "nonexistent_task"]) == 1
