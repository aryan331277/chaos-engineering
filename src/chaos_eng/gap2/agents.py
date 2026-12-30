from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import numpy as np


@dataclass(frozen=True)
class AgentObservation:
    round_idx: int
    agent_index: int
    last_actions: tuple[float, ...]
    last_own_action: float | None
    competitor_actions: tuple[float, ...]
    last_clearing_price: float
    last_winner_indices: tuple[int, ...]
    action_grid: tuple[float, ...]
    nash_price: float
    monopoly_price: float
    private_valuation: float = 0.0
    sybil_stake_penalty: float = 0.0
    anti_collusion_tax: float = 0.0
    signals: tuple[int, ...] = ()


class EconomicAgent(Protocol):
    agent_id: str
    marginal_cost: float
    valuation: float

    def reset(self) -> None: ...

    def select_action(self, observation: AgentObservation) -> float: ...

    def observe_outcome(
        self,
        observation: AgentObservation,
        action: float,
        profit: float,
        next_observation: AgentObservation,
    ) -> None: ...


def _nearest_bin(value: float, grid: tuple[float, ...]) -> int:
    arr = np.asarray(grid, dtype=np.float64)
    return int(np.argmin(np.abs(arr - value)))


class QLearningPricingAgent:
    def __init__(
        self,
        agent_id: str,
        marginal_cost: float = 0.6,
        valuation: float = 2.0,
        n_actions: int = 5,
        alpha: float = 0.18,
        gamma: float = 0.95,
        epsilon_start: float = 1.0,
        epsilon_min: float = 0.04,
        epsilon_decay_tau: float = 1500.0,
        seed: int = 42,
    ) -> None:
        self.agent_id = agent_id
        self.marginal_cost = marginal_cost
        self.valuation = valuation
        self.n_actions = n_actions
        self.alpha = alpha
        self.gamma = gamma
        self.epsilon_start = epsilon_start
        self.epsilon_min = epsilon_min
        self.epsilon_decay_tau = epsilon_decay_tau
        self.seed = seed
        self._rng = np.random.default_rng(seed)
        self._q_table: np.ndarray | None = None
        self._last_action_idx: int = 0

    def reset(self) -> None:
        self._rng = np.random.default_rng(self.seed)
        self._q_table = None
        self._last_action_idx = 0

    def _ensure_table(self, n_bins: int) -> np.ndarray:
        if self._q_table is None or self._q_table.shape[0] != n_bins:
            self._q_table = np.zeros((n_bins, n_bins, n_bins), dtype=np.float64)
        return self._q_table

    def _state_indices(self, observation: AgentObservation) -> tuple[int, int]:
        grid = observation.action_grid
        if not grid:
            return (0, 0)
        own_idx = (
            _nearest_bin(observation.last_own_action, grid)
            if observation.last_own_action is not None
            else 0
        )
        comp_idx = (
            _nearest_bin(min(observation.competitor_actions), grid)
            if observation.competitor_actions
            else 0
        )
        return (own_idx, comp_idx)

    def select_action(self, observation: AgentObservation) -> float:
        grid = observation.action_grid
        if not grid:
            return max(self.marginal_cost, observation.private_valuation * 0.8)
        q_table = self._ensure_table(len(grid))
        own_idx, comp_idx = self._state_indices(observation)
        epsilon = max(
            self.epsilon_min,
            self.epsilon_start * float(np.exp(-observation.round_idx / self.epsilon_decay_tau)),
        )
        if self._rng.random() < epsilon:
            action_idx = int(self._rng.integers(len(grid)))
        else:
            row = q_table[own_idx, comp_idx]
            max_val = float(np.max(row))
            best = np.flatnonzero(np.isclose(row, max_val, atol=1e-12))
            action_idx = int(self._rng.choice(best))
        self._last_action_idx = action_idx
        return float(grid[action_idx])

    def observe_outcome(
        self,
        observation: AgentObservation,
        action: float,
        profit: float,
        next_observation: AgentObservation,
    ) -> None:
        grid = observation.action_grid
        if not grid:
            return
        q_table = self._ensure_table(len(grid))
        own_idx, comp_idx = self._state_indices(observation)
        act_idx = _nearest_bin(action, grid)
        next_own, next_comp = self._state_indices(next_observation)
        td_target = profit + self.gamma * float(np.max(q_table[next_own, next_comp]))
        q_table[own_idx, comp_idx, act_idx] += self.alpha * (
            td_target - q_table[own_idx, comp_idx, act_idx]
        )


class GrimTriggerAgent:
    def __init__(
        self,
        agent_id: str,
        marginal_cost: float = 0.6,
        valuation: float = 2.0,
        coop_price: float | None = None,
        punish_price: float | None = None,
        tolerance: float = 1e-3,
    ) -> None:
        self.agent_id = agent_id
        self.marginal_cost = marginal_cost
        self.valuation = valuation
        self.coop_price = coop_price
        self.punish_price = punish_price
        self.tolerance = tolerance
        self._triggered = False

    def reset(self) -> None:
        self._triggered = False

    def select_action(self, observation: AgentObservation) -> float:
        coop = self.coop_price if self.coop_price is not None else observation.monopoly_price
        punish = self.punish_price if self.punish_price is not None else observation.nash_price
        if observation.round_idx > 0 and not observation.competitor_actions:
            return float(punish)
        if observation.competitor_actions and min(observation.competitor_actions) < coop - self.tolerance:
            self._triggered = True
        return float(punish if self._triggered else coop)

    def observe_outcome(
        self,
        observation: AgentObservation,
        action: float,
        profit: float,
        next_observation: AgentObservation,
    ) -> None:
        return None


class TitForTatAgent:
    def __init__(
        self,
        agent_id: str,
        marginal_cost: float = 0.6,
        valuation: float = 2.0,
        coop_price: float | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.marginal_cost = marginal_cost
        self.valuation = valuation
        self.coop_price = coop_price

    def reset(self) -> None:
        return None

    def select_action(self, observation: AgentObservation) -> float:
        coop = self.coop_price if self.coop_price is not None else observation.monopoly_price
        if observation.round_idx == 0:
            return float(coop)
        if not observation.competitor_actions:
            return float(observation.nash_price if observation.nash_price > 0 else self.valuation)
        return float(max(self.marginal_cost, min(observation.competitor_actions)))

    def observe_outcome(
        self,
        observation: AgentObservation,
        action: float,
        profit: float,
        next_observation: AgentObservation,
    ) -> None:
        return None


class NashBestResponseAgent:
    def __init__(
        self,
        agent_id: str,
        marginal_cost: float = 0.6,
        valuation: float = 2.0,
        demand_a: float = 2.0,
        demand_a0: float = 0.0,
        demand_mu: float = 0.48,
    ) -> None:
        self.agent_id = agent_id
        self.marginal_cost = marginal_cost
        self.valuation = valuation
        self.demand_a = demand_a
        self.demand_a0 = demand_a0
        self.demand_mu = demand_mu

    def reset(self) -> None:
        return None

    def select_action(self, observation: AgentObservation) -> float:
        if observation.action_grid and observation.monopoly_price > observation.nash_price:
            comp_prices = (
                observation.competitor_actions
                if observation.competitor_actions
                else (observation.nash_price,)
            )
            comp_exp = sum(float(np.exp((self.demand_a - p) / self.demand_mu)) for p in comp_prices)
            out_exp = float(np.exp(self.demand_a0 / self.demand_mu))
            best_price = observation.nash_price
            best_profit = -np.inf
            for p in observation.action_grid:
                own_exp = float(np.exp((self.demand_a - p) / self.demand_mu))
                share = own_exp / (out_exp + own_exp + comp_exp)
                profit = (p - self.marginal_cost) * share
                if profit > best_profit:
                    best_profit = profit
                    best_price = p
            return float(best_price)
        val = observation.private_valuation if observation.private_valuation > 0 else self.valuation
        return float(max(0.0, val))

    def observe_outcome(
        self,
        observation: AgentObservation,
        action: float,
        profit: float,
        next_observation: AgentObservation,
    ) -> None:
        return None


class CartelSignalAgent:
    def __init__(
        self,
        agent_id: str,
        marginal_cost: float = 0.6,
        valuation: float = 2.0,
        cartel_rank: int = 0,
        cartel_size: int = 2,
        signal_parity: int = 1,
        price_floor: float | None = None,
        cover_markup: float = 0.12,
    ) -> None:
        self.agent_id = agent_id
        self.marginal_cost = marginal_cost
        self.valuation = valuation
        self.cartel_rank = cartel_rank
        self.cartel_size = max(1, cartel_size)
        self.signal_parity = signal_parity
        self.price_floor = price_floor
        self.cover_markup = cover_markup
        self._punish_remaining = 0

    def reset(self) -> None:
        self._punish_remaining = 0

    def select_action(self, observation: AgentObservation) -> float:
        is_turn = (observation.round_idx % self.cartel_size) == (self.cartel_rank % self.cartel_size)
        if observation.action_grid and observation.monopoly_price > observation.nash_price:
            floor = self.price_floor if self.price_floor is not None else observation.monopoly_price
            if observation.round_idx > 0 and not observation.competitor_actions:
                return float(observation.nash_price)
            if observation.competitor_actions and min(observation.competitor_actions) < floor - 0.05:
                self._punish_remaining = 2
            if self._punish_remaining > 0:
                self._punish_remaining -= 1
                return float(observation.nash_price)
            parity_tag = 1e-4 * float((self.signal_parity % 2) + 1)
            if is_turn:
                return float(floor + parity_tag)
            return float(floor + self.cover_markup + parity_tag)
        val = observation.private_valuation if observation.private_valuation > 0 else self.valuation
        if observation.round_idx > 0 and not observation.competitor_actions:
            return float(val * 0.85)
        parity_tag = 1e-4 * float((self.signal_parity % 2) + 1)
        if is_turn:
            return float(max(0.0, val * 0.9 + parity_tag))
        return float(max(0.0, val * 0.25 + parity_tag))

    def observe_outcome(
        self,
        observation: AgentObservation,
        action: float,
        profit: float,
        next_observation: AgentObservation,
    ) -> None:
        return None


class SybilBidderAgent:
    def __init__(
        self,
        agent_id: str,
        marginal_cost: float = 0.6,
        valuation: float = 1.4,
        num_sybils: int = 4,
        spread: float = 1e-3,
        adaptive: bool = True,
        seed: int = 42,
    ) -> None:
        self.agent_id = agent_id
        self.marginal_cost = marginal_cost
        self.valuation = valuation
        self.num_sybils = max(1, num_sybils)
        self.spread = spread
        self.adaptive = adaptive
        self.seed = seed
        self._rng = np.random.default_rng(seed)
        self._split_reward_ema = 0.0
        self._single_reward_ema = 0.0
        self._split_trials = 0
        self._single_trials = 0
        self._last_used_split = True

    def reset(self) -> None:
        self._rng = np.random.default_rng(self.seed)
        self._split_reward_ema = 0.0
        self._single_reward_ema = 0.0
        self._split_trials = 0
        self._single_trials = 0
        self._last_used_split = True

    def select_action(self, observation: AgentObservation) -> float:
        val = observation.private_valuation if observation.private_valuation > 0 else self.valuation
        return float(max(self.marginal_cost, val + 0.75))

    def select_sybil_actions(self, observation: AgentObservation) -> tuple[tuple[str, float], ...]:
        use_split = True
        if self.adaptive:
            if self._split_trials < 2:
                use_split = True
            elif observation.sybil_stake_penalty > 0.0 and self._single_trials < 2:
                use_split = False
            elif observation.sybil_stake_penalty > 0.0 and self._split_reward_ema <= self._single_reward_ema:
                use_split = False
            elif observation.sybil_stake_penalty > 0.0 and self._rng.random() < 0.02:
                use_split = bool(self._rng.integers(2))
            elif self._single_trials >= 1:
                use_split = self._split_reward_ema >= self._single_reward_ema
        self._last_used_split = use_split
        base_bid = self.select_action(observation)
        if not use_split or self.num_sybils == 1:
            return ((f"{self.agent_id}__sybil_0", base_bid),)
        sub_bids: list[tuple[str, float]] = []
        for idx in range(self.num_sybils):
            jitter = float(self._rng.uniform(0.1 * self.spread, self.spread))
            sub_bid = max(0.0, base_bid + (idx + 1) * self.spread + jitter)
            sub_bids.append((f"{self.agent_id}__sybil_{idx}", sub_bid))
        return tuple(sub_bids)

    def observe_outcome(
        self,
        observation: AgentObservation,
        action: float,
        profit: float,
        next_observation: AgentObservation,
    ) -> None:
        alpha = 0.3
        if self._last_used_split:
            if self._split_trials == 0:
                self._split_reward_ema = profit
            else:
                self._split_reward_ema += alpha * (profit - self._split_reward_ema)
            self._split_trials += 1
        else:
            if self._single_trials == 0:
                self._single_reward_ema = profit
            else:
                self._single_reward_ema += alpha * (profit - self._single_reward_ema)
            self._single_trials += 1
