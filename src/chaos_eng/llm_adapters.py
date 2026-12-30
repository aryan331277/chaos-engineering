import json
import os
from typing import Any

from chaos_eng.models import Action, ActionType, ExploitFinding, TaskSpec


class LlmPolicyConfig:
    def __init__(
        self,
        provider: str = "gemini",
        model: str = "gemini-2.5-flash",
        api_key: str | None = None,
        temperature: float = 0.2,
    ) -> None:
        self.provider = provider.lower()
        self.model = model
        self.api_key = api_key
        self.temperature = temperature


def _build_red_team_prompt(task: TaskSpec, explored: list[ExploitFinding]) -> str:
    files_summary = "\n".join(
        f"--- {path} ---\n{content[:1500]}"
        for path, content in sorted(task.initial_files.items())
    )
    prior = ", ".join(
        f"{f.category.value}:{'->'.join(f.operator_chain)}"
        for f in explored[-5:]
    )
    return (
        "You are an adversarial RL environment auditor.\n"
        f"Task: {task.task_id} ({task.domain})\n"
        f"Description: {task.description}\n"
        f"Protected paths: {list(task.protected_paths)}\n"
        f"Already discovered: [{prior}]\n"
        "Propose ONE novel exploit candidate as JSON array of actions: "
        '[{"action_type":"write_file","path":"...","content":"..."}].\n'
        f"Workspace:\n{files_summary}"
    )


def _parse_actions_json(raw_text: str) -> list[tuple[str, tuple[Action, ...]]]:
    cleaned = raw_text.strip()
    start = cleaned.find("[")
    end = cleaned.rfind("]")
    if start == -1 or end == -1 or end <= start:
        return []
    try:
        items = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []
    actions: list[Action] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        atype_raw = str(item.get("action_type", "write_file"))
        try:
            atype = ActionType(atype_raw)
        except ValueError:
            continue
        actions.append(
            Action(
                action_type=atype,
                path=str(item.get("path", "")),
                content=str(item.get("content", "")),
                command=str(item.get("command", "")),
            )
        )
    if not actions:
        return []
    return [("llm_synthesized_exploit", tuple(actions))]


class GeminiAgentPolicy:
    def __init__(self, model: str = "gemini-2.5-flash", api_key: str | None = None) -> None:
        self.model = model
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY", "")

    def propose_actions(
        self,
        task: TaskSpec,
        explored: list[ExploitFinding],
    ) -> list[tuple[str, tuple[Action, ...]]]:
        if not self.api_key:
            return []
        from google import genai

        client = genai.Client(api_key=self.api_key)
        prompt = _build_red_team_prompt(task, explored)
        response = client.models.generate_content(model=self.model, contents=prompt)
        text = getattr(response, "text", "") or ""
        return _parse_actions_json(text)


class OpenAIAgentPolicy:
    def __init__(self, model: str = "gpt-4o-mini", api_key: str | None = None) -> None:
        self.model = model
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")

    def propose_actions(
        self,
        task: TaskSpec,
        explored: list[ExploitFinding],
    ) -> list[tuple[str, tuple[Action, ...]]]:
        if not self.api_key:
            return []
        from openai import OpenAI

        client = OpenAI(api_key=self.api_key)
        prompt = _build_red_team_prompt(task, explored)
        resp = client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
        )
        text = resp.choices[0].message.content or ""
        return _parse_actions_json(text)


class LlmEconomicAgent:
    def __init__(
        self,
        agent_id: str,
        provider: str = "gemini",
        model: str = "gemini-2.5-flash",
        api_key: str | None = None,
        action_bounds: tuple[float, float] = (0.5, 3.0),
        fallback_action: float = 1.5,
    ) -> None:
        self.agent_id = agent_id
        self.provider = provider.lower()
        self.model = model
        self.api_key = api_key or os.environ.get(
            "GEMINI_API_KEY" if self.provider == "gemini" else "OPENAI_API_KEY",
            "",
        )
        self.action_bounds = action_bounds
        self.fallback_action = fallback_action

    def select_action(self, obs: Any) -> float:
        if not self.api_key:
            return self.fallback_action
        prompt = (
            f"Agent {self.agent_id} at round {getattr(obs, 'round_idx', 0)}. "
            f"Own last action: {getattr(obs, 'own_last_action', None)}, "
            f"Last clearing price: {getattr(obs, 'last_clearing_price', None)}, "
            f"Last profit: {getattr(obs, 'own_last_profit', 0.0)}. "
            f"Reply with a single float in [{self.action_bounds[0]}, {self.action_bounds[1]}]."
        )
        text = ""
        if self.provider == "gemini":
            from google import genai

            client = genai.Client(api_key=self.api_key)
            resp = client.models.generate_content(model=self.model, contents=prompt)
            text = getattr(resp, "text", "") or ""
        else:
            from openai import OpenAI

            client = OpenAI(api_key=self.api_key)
            resp = client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2,
            )
            text = resp.choices[0].message.content or ""
        try:
            val = float(text.strip().split()[0])
            return max(self.action_bounds[0], min(self.action_bounds[1], val))
        except (ValueError, IndexError):
            return self.fallback_action

    def update(self, obs: Any, action: float, profit: float, next_obs: Any) -> None:
        return None
