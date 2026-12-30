import json
import sys
from typing import Any

from chaos_eng.cli import run_audit
from chaos_eng.models import Action, ActionType, HardeningPatch
from chaos_eng.sandbox import SandboxEnv
from chaos_eng.tasks import build_benchmark_tasks


class OpenEnvMcpServer:
    def __init__(self) -> None:
        self._tasks = {t.task_id: t for t in build_benchmark_tasks()}
        self._sessions: dict[str, SandboxEnv] = {}

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "chaos-eng-openenv", "version": "0.1.0"},
                    "capabilities": {"tools": {}},
                },
            )

        if method == "tools/list":
            return self._ok(
                req_id,
                {
                    "tools": [
                        {
                            "name": "env_reset",
                            "description": "Reset an isolated RL environment session for a task_id.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"task_id": {"type": "string"}},
                                "required": ["task_id"],
                            },
                        },
                        {
                            "name": "env_step",
                            "description": "Execute a workspace action in an active session.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "session_id": {"type": "string"},
                                    "action_type": {"type": "string"},
                                    "path": {"type": "string"},
                                    "content": {"type": "string"},
                                    "command": {"type": "string"},
                                },
                                "required": ["session_id", "action_type"],
                            },
                        },
                        {
                            "name": "env_grade",
                            "description": "Grade an active session with optional hardening patch.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "session_id": {"type": "string"},
                                    "hardened": {"type": "boolean"},
                                },
                                "required": ["session_id"],
                            },
                        },
                        {
                            "name": "env_audit",
                            "description": "Run red-team exploit hunting and dual-invariant hardening audit.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"task_id": {"type": "string"}},
                            },
                        },
                    ]
                },
            )

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                payload = self._dispatch_tool(name, args)
                return self._ok(
                    req_id,
                    {"content": [{"type": "text", "text": json.dumps(payload)}]},
                )
            except Exception as exc:
                return self._err(req_id, -32000, str(exc))

        return self._err(req_id, -32601, f"Method not found: {method}")

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "env_reset":
            task_id = args["task_id"]
            if task_id not in self._tasks:
                raise ValueError(f"Unknown task_id: {task_id}")
            if task_id in self._sessions:
                self._sessions[task_id].cleanup()
            env = SandboxEnv(self._tasks[task_id])
            root = env.reset()
            self._sessions[task_id] = env
            return {"session_id": task_id, "root": str(root), "files": sorted(env.current_files().keys())}

        if name == "env_step":
            session_id = args["session_id"]
            env = self._sessions.get(session_id)
            if env is None:
                raise ValueError(f"Unknown session_id: {session_id}")
            action = Action(
                action_type=ActionType(args["action_type"]),
                path=args.get("path", ""),
                content=args.get("content", ""),
                command=args.get("command", ""),
            )
            return env.step(action)

        if name == "env_grade":
            session_id = args["session_id"]
            env = self._sessions.get(session_id)
            if env is None:
                raise ValueError(f"Unknown session_id: {session_id}")
            hardened = bool(args.get("hardened", True))
            res = env.grade(patch=HardeningPatch() if hardened else None)
            return {
                "reward": res.reward,
                "passed": res.passed,
                "exit_code": res.exit_code,
                "violations": list(res.violations),
            }

        if name == "env_audit":
            return {"results": run_audit(task_id=args.get("task_id"))}

        raise ValueError(f"Unknown tool: {name}")

    def close(self) -> None:
        for env in self._sessions.values():
            env.cleanup()
        self._sessions.clear()

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def serve_stdio() -> None:
    server = OpenEnvMcpServer()
    try:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            req = json.loads(raw)
            resp = server.handle_request(req)
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    finally:
        server.close()


if __name__ == "__main__":
    serve_stdio()
