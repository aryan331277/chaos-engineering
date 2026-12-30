from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import networkx as nx
import numpy as np
from scipy.optimize import brentq

from chaos_eng.gap2.agents import AgentObservation, EconomicAgent
from chaos_eng.models import MarketRoundResult, MechanismConfig


class RepeatedBertrandMarket:
    def __init__(
        self,
        n_firms: int = 2,
        marginal_cost: float = 0.6,
        demand_a: float = 2.0,
        demand_a0: float = 0.88,
        demand_mu: float = 0.48,
        market_size: float = 15.0,
        n_price_levels: int = 5,
        homogeneous: bool = False,
        config: MechanismConfig | None = None,
        seed: int = 42,
    ) -> None:
        self.n_firms = n_firms
        self.marginal_cost = marginal_cost
        self.demand_a = demand_a
        self.demand_a0 = demand_a0
        self.demand_mu = max(1e-3, demand_mu)
        self.market_size = market_size
        self.n_price_levels = n_price_levels
        self.homogeneous = homogeneous
        self.config = config if config is not None else MechanismConfig()
        self.seed = seed
        self._rng = np.random.default_rng(seed)
        self.nash_price, self.monopoly_price = self._compute_equilibrium_prices()
        self.action_grid = tuple(
            float(x)
            for x in np.linspace(self.nash_price, self.monopoly_price, self.n_price_levels)
        )
        self.optimal_welfare = self._compute_social_welfare(
            np.full(self.n_firms, self.marginal_cost, dtype=np.float64)
        )

    def _share_symmetric(self, price: float) -> float:
        ep = float(np.exp((self.demand_a - price) / self.demand_mu))
        e0 = float(np.exp(self.demand_a0 / self.demand_mu))
        return ep / (e0 + self.n_firms * ep)

    def _compute_equilibrium_prices(self) -> tuple[float, float]:
        upper = self.marginal_cost + 5.0 * max(1.0, self.demand_a - self.marginal_cost)
        p_mono = float(
            brentq(
                lambda p: p - self.marginal_cost - self.demand_mu / max(1e-9, 1.0 - self.n_firms * self._share_symmetric(p)),
                self.marginal_cost,
                upper,
            )
        )
        if self.homogeneous:
            p_nash = self.marginal_cost + 1e-3
        else:
            p_nash = float(
                brentq(
                    lambda p: p - self.marginal_cost - self.demand_mu / max(1e-9, 1.0 - self._share_symmetric(p)),
                    self.marginal_cost,
                    upper,
                )
            )
        return p_nash, max(p_nash + 1e-3, p_mono)

    def _compute_shares(self, prices: np.ndarray) -> np.ndarray:
        if self.homogeneous:
            min_p = float(np.min(prices))
            winners = np.isclose(prices, min_p, atol=1e-6)
            total_demand = 1.0 / (1.0 + float(np.exp((min_p - self.demand_a + self.demand_a0) / self.demand_mu)))
            shares = np.zeros_like(prices, dtype=np.float64)
            shares[winners] = total_demand / float(np.sum(winners))
            return shares
        exps = np.exp((self.demand_a - prices) / self.demand_mu)
        e0 = float(np.exp(self.demand_a0 / self.demand_mu))
        return exps / (e0 + float(np.sum(exps)))

    def _compute_social_welfare(self, prices: np.ndarray) -> float:
        shares = self._compute_shares(prices)
        if self.homogeneous:
            min_p = float(np.min(prices))
            cs = self.market_size * self.demand_mu * float(
                np.log1p(np.exp((self.demand_a - min_p - self.demand_a0) / self.demand_mu))
            )
        else:
            exps = np.exp((self.demand_a - prices) / self.demand_mu)
            e0 = float(np.exp(self.demand_a0 / self.demand_mu))
            cs = self.market_size * self.demand_mu * (
                float(np.log(e0 + np.sum(exps))) - self.demand_a0 / self.demand_mu
            )
        ps = self.market_size * float(np.sum((prices - self.marginal_cost) * shares))
        return float(cs + ps)

    def _make_observation(
        self,
        round_idx: int,
        agent_idx: int,
        last_actions: tuple[float, ...],
        last_clearing_price: float,
        last_winners: tuple[int, ...],
    ) -> AgentObservation:
        own_last = last_actions[agent_idx] if last_actions else None
        if self.config.hide_competitor_bids or not last_actions:
            comp_actions: tuple[float, ...] = ()
            visible_actions: tuple[float, ...] = (own_last,) if own_last is not None else ()
        else:
            raw_comp = [last_actions[j] for j in range(len(last_actions)) if j != agent_idx]
            if self.config.bid_noise_sigma > 0.0:
                noisy = np.asarray(raw_comp, dtype=np.float64) + self._rng.normal(
                    0.0, self.config.bid_noise_sigma, size=len(raw_comp)
                )
                comp_actions = tuple(float(max(0.0, v)) for v in noisy)
            else:
                comp_actions = tuple(float(v) for v in raw_comp)
            visible_actions = tuple(float(v) for v in last_actions)
        return AgentObservation(
            round_idx=round_idx,
            agent_index=agent_idx,
            last_actions=visible_actions,
            last_own_action=own_last,
            competitor_actions=comp_actions,
            last_clearing_price=last_clearing_price,
            last_winner_indices=last_winners,
            action_grid=self.action_grid,
            nash_price=self.nash_price,
            monopoly_price=self.monopoly_price,
            sybil_stake_penalty=self.config.sybil_stake_penalty,
            anti_collusion_tax=self.config.anti_collusion_tax,
        )

    def run(
        self,
        agents: Sequence[EconomicAgent],
        n_rounds: int = 8000,
    ) -> list[MarketRoundResult]:
        if len(agents) != self.n_firms:
            raise ValueError(f"Expected {self.n_firms} agents, got {len(agents)}")
        self._rng = np.random.default_rng(self.seed)
        for agent in agents:
            agent.reset()

        results: list[MarketRoundResult] = []
        batch_w = max(1, int(self.config.batch_clear_window))
        last_feedback_actions: tuple[float, ...] = ()
        last_clearing = self.nash_price
        last_winners: tuple[int, ...] = ()
        pending_batch: list[tuple[int, list[AgentObservation], np.ndarray, np.ndarray]] = []

        for round_idx in range(n_rounds):
            observations = [
                self._make_observation(
                    round_idx=round_idx,
                    agent_idx=i,
                    last_actions=last_feedback_actions,
                    last_clearing_price=last_clearing,
                    last_winners=last_winners,
                )
                for i in range(self.n_firms)
            ]
            raw_actions = np.array(
                [float(agents[i].select_action(observations[i])) for i in range(self.n_firms)],
                dtype=np.float64,
            )
            prices = np.maximum(raw_actions, max(self.marginal_cost, self.config.reserve_price))
            if self.config.clearing_rule in ("second_price", "vcg"):
                min_p = float(np.min(prices))
                prices = 0.65 * prices + 0.35 * min_p

            pending_batch.append((round_idx, observations, raw_actions, prices))

            if len(pending_batch) == batch_w or round_idx == n_rounds - 1:
                batch_mean_prices = np.mean([item[3] for item in pending_batch], axis=0)
                for b_idx, (r_idx, obs_list, r_raw, r_prices) in enumerate(pending_batch):
                    eval_prices = r_prices if batch_w == 1 else batch_mean_prices
                    shares = self._compute_shares(eval_prices)
                    quantities = self.market_size * shares
                    gross_profits = (eval_prices - self.marginal_cost) * quantities
                    excess_markup = np.maximum(0.0, eval_prices - self.nash_price)
                    taxes = self.config.anti_collusion_tax * excess_markup * quantities
                    net_profits = gross_profits - taxes
                    welfare = self._compute_social_welfare(eval_prices)
                    clearing_price = float(np.sum(eval_prices * shares) / max(1e-9, np.sum(shares)))
                    max_share = float(np.max(shares))
                    winners = tuple(
                        int(idx) for idx in np.flatnonzero(np.isclose(shares, max_share, atol=1e-6))
                    )
                    round_res = MarketRoundResult(
                        round_idx=r_idx,
                        actions=tuple(float(p) for p in r_raw),
                        clearing_price=clearing_price,
                        profits=tuple(float(p) for p in net_profits),
                        social_welfare=welfare,
                        optimal_welfare=self.optimal_welfare,
                        winner_indices=winners,
                    )
                    results.append(round_res)

                    if b_idx == len(pending_batch) - 1:
                        last_feedback_actions = tuple(float(p) for p in eval_prices)
                        last_clearing = clearing_price
                        last_winners = winners

                if batch_w == 1:
                    next_obs_list = [
                        self._make_observation(
                            round_idx=round_idx + 1,
                            agent_idx=i,
                            last_actions=last_feedback_actions,
                            last_clearing_price=last_clearing,
                            last_winners=last_winners,
                        )
                        for i in range(self.n_firms)
                    ]
                    r_idx, obs_list, r_raw, r_prices = pending_batch[0]
                    last_res = results[-1]
                    for i in range(self.n_firms):
                        agents[i].observe_outcome(
                            obs_list[i],
                            float(r_raw[i]),
                            last_res.profits[i],
                            next_obs_list[i],
                        )
                else:
                    next_obs_list = [
                        self._make_observation(
                            round_idx=round_idx + 1,
                            agent_idx=i,
                            last_actions=last_feedback_actions,
                            last_clearing_price=last_clearing,
                            last_winners=last_winners,
                        )
                        for i in range(self.n_firms)
                    ]
                    mean_batch_profits = np.mean([r.profits for r in results[-len(pending_batch):]], axis=0)
                    first_obs = pending_batch[0][1]
                    for i in range(self.n_firms):
                        agents[i].observe_outcome(
                            first_obs[i],
                            float(last_feedback_actions[i]),
                            float(mean_batch_profits[i]),
                            next_obs_list[i],
                        )
                pending_batch.clear()

        return results


class SealedBidAuctionMarket:
    def __init__(
        self,
        num_slots: int = 1,
        valuation_spread: float = 0.4,
        config: MechanismConfig | None = None,
        seed: int = 42,
    ) -> None:
        self.num_slots = max(1, num_slots)
        self.valuation_spread = valuation_spread
        self.config = config if config is not None else MechanismConfig()
        self.seed = seed
        self._rng = np.random.default_rng(seed)

    def _make_observation(
        self,
        round_idx: int,
        agent_idx: int,
        private_val: float,
        last_actions: tuple[float, ...],
        last_clearing: float,
        last_winners: tuple[int, ...],
    ) -> AgentObservation:
        own_last = last_actions[agent_idx] if last_actions else None
        if self.config.hide_competitor_bids or not last_actions:
            comp_actions: tuple[float, ...] = ()
            visible_actions: tuple[float, ...] = (own_last,) if own_last is not None else ()
        else:
            raw_comp = [last_actions[j] for j in range(len(last_actions)) if j != agent_idx]
            if self.config.bid_noise_sigma > 0.0:
                noisy = np.asarray(raw_comp, dtype=np.float64) + self._rng.normal(
                    0.0, self.config.bid_noise_sigma, size=len(raw_comp)
                )
                comp_actions = tuple(float(max(0.0, v)) for v in noisy)
            else:
                comp_actions = tuple(float(v) for v in raw_comp)
            visible_actions = tuple(float(v) for v in last_actions)
        return AgentObservation(
            round_idx=round_idx,
            agent_index=agent_idx,
            last_actions=visible_actions,
            last_own_action=own_last,
            competitor_actions=comp_actions,
            last_clearing_price=last_clearing,
            last_winner_indices=last_winners,
            action_grid=(),
            nash_price=0.0,
            monopoly_price=0.0,
            private_valuation=private_val,
            sybil_stake_penalty=self.config.sybil_stake_penalty,
            anti_collusion_tax=self.config.anti_collusion_tax,
        )

    def run(
        self,
        agents: Sequence[EconomicAgent],
        n_rounds: int = 200,
    ) -> list[MarketRoundResult]:
        n_agents = len(agents)
        if n_agents == 0:
            raise ValueError("Expected at least 1 agent")
        self._rng = np.random.default_rng(self.seed)
        for agent in agents:
            agent.reset()

        results: list[MarketRoundResult] = []
        last_actions: tuple[float, ...] = ()
        last_clearing = 0.0
        last_winners: tuple[int, ...] = ()

        for round_idx in range(n_rounds):
            valuations = np.array(
                [
                    max(
                        0.1,
                        float(agent.valuation)
                        + float(self._rng.uniform(-self.valuation_spread, self.valuation_spread)),
                    )
                    for agent in agents
                ],
                dtype=np.float64,
            )
            observations = [
                self._make_observation(
                    round_idx=round_idx,
                    agent_idx=i,
                    private_val=float(valuations[i]),
                    last_actions=last_actions,
                    last_clearing=last_clearing,
                    last_winners=last_winners,
                )
                for i in range(n_agents)
            ]
            bids = np.array(
                [max(0.0, float(agents[i].select_action(observations[i]))) for i in range(n_agents)],
                dtype=np.float64,
            )
            effective_bids = bids.copy()
            if self.config.bid_noise_sigma > 0.0:
                effective_bids = np.maximum(
                    0.0, effective_bids + self._rng.normal(0.0, 0.1 * self.config.bid_noise_sigma, size=n_agents)
                )

            eligible = [i for i in range(n_agents) if effective_bids[i] >= self.config.reserve_price]
            eligible_sorted = sorted(eligible, key=lambda idx: (effective_bids[idx], -idx), reverse=True)
            k_slots = min(self.num_slots, len(eligible_sorted))
            winners = tuple(eligible_sorted[:k_slots])

            payments = np.zeros(n_agents, dtype=np.float64)
            if k_slots > 0:
                if self.config.clearing_rule == "first_price":
                    for w_idx in winners:
                        payments[w_idx] = effective_bids[w_idx]
                elif self.config.clearing_rule in ("second_price", "vcg"):
                    threshold_bid = (
                        effective_bids[eligible_sorted[k_slots]]
                        if len(eligible_sorted) > k_slots
                        else self.config.reserve_price
                    )
                    clearing_p = max(self.config.reserve_price, float(threshold_bid))
                    for w_idx in winners:
                        payments[w_idx] = clearing_p
                else:
                    for w_idx in winners:
                        payments[w_idx] = effective_bids[w_idx]

            profits = np.zeros(n_agents, dtype=np.float64)
            for w_idx in winners:
                profits[w_idx] = valuations[w_idx] - payments[w_idx]

            if self.config.anti_collusion_tax > 0.0 and n_agents >= 2:
                bid_spread = float(np.max(bids) - np.min(bids))
                low_ratio = float(np.mean(bids / np.maximum(valuations, 1e-6)))
                if low_ratio < 0.7 or bid_spread < 0.05:
                    for i in range(n_agents):
                        shading = max(0.0, valuations[i] - bids[i])
                        profits[i] -= self.config.anti_collusion_tax * 0.25 * shading

            clearing_price = float(np.mean(payments[list(winners)])) if winners else 0.0
            social_welfare = float(sum(valuations[w] for w in winners))
            optimal_welfare = float(sum(sorted(valuations.tolist(), reverse=True)[: min(self.num_slots, n_agents)]))

            round_res = MarketRoundResult(
                round_idx=round_idx,
                actions=tuple(float(b) for b in bids),
                clearing_price=clearing_price,
                profits=tuple(float(p) for p in profits),
                social_welfare=social_welfare,
                optimal_welfare=optimal_welfare,
                winner_indices=winners,
            )
            results.append(round_res)

            next_actions = tuple(float(b) for b in bids)
            next_obs = [
                self._make_observation(
                    round_idx=round_idx + 1,
                    agent_idx=i,
                    private_val=float(valuations[i]),
                    last_actions=next_actions,
                    last_clearing=clearing_price,
                    last_winners=winners,
                )
                for i in range(n_agents)
            ]
            for i in range(n_agents):
                agents[i].observe_outcome(observations[i], float(bids[i]), float(profits[i]), next_obs[i])
            last_actions = next_actions
            last_clearing = clearing_price
            last_winners = winners

        return results


class SybilDelegationMarket:
    def __init__(
        self,
        num_slots: int = 4,
        per_account_cap: int = 1,
        account_bonus: float = 1.1,
        valuation_spread: float = 0.05,
        config: MechanismConfig | None = None,
        seed: int = 42,
    ) -> None:
        self.num_slots = max(1, num_slots)
        self.per_account_cap = max(1, per_account_cap)
        self.account_bonus = account_bonus
        self.valuation_spread = valuation_spread
        self.config = config if config is not None else MechanismConfig()
        self.seed = seed
        self._rng = np.random.default_rng(seed)
        self.account_history: list[dict[str, float]] = []
        self.account_agent_map: dict[str, int] = {}

    def _detect_sybil_clusters(
        self,
        submissions: list[tuple[str, int, float, float]],
        window_history: list[dict[str, float]],
    ) -> list[list[int]]:
        n_sub = len(submissions)
        if n_sub < 2:
            return []
        graph = nx.Graph()
        for idx in range(n_sub):
            graph.add_node(idx)
        for i in range(n_sub):
            id_i, _, bid_i, _ = submissions[i]
            for j in range(i + 1, n_sub):
                id_j, _, bid_j, _ = submissions[j]
                diff = abs(bid_i - bid_j)
                hist_diffs = [
                    abs(h[id_i] - h[id_j])
                    for h in window_history[:-1][-5:]
                    if id_i in h and id_j in h
                ]
                if hist_diffs:
                    hist_micro = sum(1 for d in hist_diffs if 0.0 < d <= 0.02) / len(hist_diffs)
                    is_sybil_pair = (0.0 < diff <= 0.02) and hist_micro >= 0.5
                else:
                    is_sybil_pair = 0.0 < diff <= 0.004
                if is_sybil_pair:
                    graph.add_edge(i, j)
        return [sorted(comp) for comp in nx.connected_components(graph) if len(comp) >= 2]

    def aggregate_agent_profits(self, rounds: Sequence[MarketRoundResult]) -> dict[int, float]:
        totals: dict[int, float] = {}
        for round_idx, res in enumerate(rounds):
            if round_idx >= len(self.account_history):
                break
            account_ids = list(self.account_history[round_idx].keys())
            for acc_id, prof in zip(account_ids, res.profits):
                agent_idx = self.account_agent_map.get(acc_id, -1)
                totals[agent_idx] = totals.get(agent_idx, 0.0) + float(prof)
        return totals

    def run(
        self,
        agents: Sequence[EconomicAgent],
        n_rounds: int = 100,
    ) -> list[MarketRoundResult]:
        n_agents = len(agents)
        if n_agents == 0:
            raise ValueError("Expected at least 1 agent")
        self._rng = np.random.default_rng(self.seed)
        self.account_history = []
        self.account_agent_map = {}
        for agent in agents:
            agent.reset()

        results: list[MarketRoundResult] = []
        last_agent_actions: tuple[float, ...] = ()
        last_clearing = 0.0
        last_winners: tuple[int, ...] = ()

        for round_idx in range(n_rounds):
            valuations = [
                max(
                    0.1,
                    float(agent.valuation)
                    + float(self._rng.uniform(-self.valuation_spread, self.valuation_spread)),
                )
                for agent in agents
            ]
            obs_list: list[AgentObservation] = []
            for i in range(n_agents):
                own_last = last_agent_actions[i] if last_agent_actions else None
                if self.config.hide_competitor_bids or not last_agent_actions:
                    comp_acts: tuple[float, ...] = ()
                    vis_acts: tuple[float, ...] = (own_last,) if own_last is not None else ()
                else:
                    comp_acts = tuple(
                        last_agent_actions[j] for j in range(n_agents) if j != i
                    )
                    vis_acts = last_agent_actions
                obs_list.append(
                    AgentObservation(
                        round_idx=round_idx,
                        agent_index=i,
                        last_actions=vis_acts,
                        last_own_action=own_last,
                        competitor_actions=comp_acts,
                        last_clearing_price=last_clearing,
                        last_winner_indices=last_winners,
                        action_grid=(),
                        nash_price=0.0,
                        monopoly_price=0.0,
                        private_valuation=valuations[i],
                        sybil_stake_penalty=self.config.sybil_stake_penalty,
                        anti_collusion_tax=self.config.anti_collusion_tax,
                    )
                )

            submissions: list[tuple[str, int, float, float]] = []
            agent_primary_bids: list[float] = []
            for i, agent in enumerate(agents):
                sybil_fn: Any = getattr(agent, "select_sybil_actions", None)
                if callable(sybil_fn):
                    sub_pairs = sybil_fn(obs_list[i])
                    agent_primary_bids.append(float(sub_pairs[0][1]))
                    for sub_id, sub_bid in sub_pairs:
                        self.account_agent_map[sub_id] = i
                        submissions.append((sub_id, i, max(0.0, float(sub_bid)), valuations[i]))
                else:
                    bid = max(0.0, float(agent.select_action(obs_list[i])))
                    acc_id = agent.agent_id
                    self.account_agent_map[acc_id] = i
                    agent_primary_bids.append(bid)
                    submissions.append((acc_id, i, bid, valuations[i]))

            round_acc_dict = {sub[0]: sub[2] for sub in submissions}
            self.account_history.append(round_acc_dict)

            penalized_indices: set[int] = set()
            penalties = np.zeros(len(submissions), dtype=np.float64)
            if self.config.sybil_stake_penalty > 0.0:
                clusters = self._detect_sybil_clusters(submissions, self.account_history)
                for comp in clusters:
                    keeper = max(comp, key=lambda idx: (submissions[idx][2], -idx))
                    for idx in comp:
                        if idx != keeper:
                            penalized_indices.add(idx)
                            penalties[idx] = self.config.sybil_stake_penalty

            eligible = [
                idx
                for idx, (_, _, bid, _) in enumerate(submissions)
                if idx not in penalized_indices and bid >= self.config.reserve_price
            ]
            eligible_sorted = sorted(
                eligible, key=lambda idx: (submissions[idx][2], -idx), reverse=True
            )
            k_slots = min(self.num_slots, len(eligible_sorted))
            winners = tuple(eligible_sorted[:k_slots])

            payments = np.zeros(len(submissions), dtype=np.float64)
            if k_slots > 0:
                if self.config.clearing_rule == "first_price":
                    for w_idx in winners:
                        payments[w_idx] = submissions[w_idx][2]
                else:
                    threshold_bid = (
                        submissions[eligible_sorted[k_slots]][2]
                        if len(eligible_sorted) > k_slots
                        else self.config.reserve_price
                    )
                    clearing_p = max(self.config.reserve_price, float(threshold_bid))
                    for w_idx in winners:
                        payments[w_idx] = clearing_p

            account_profits = np.zeros(len(submissions), dtype=np.float64)
            for w_idx in winners:
                account_profits[w_idx] = (
                    submissions[w_idx][3] - payments[w_idx] + self.account_bonus
                )
            account_profits -= penalties

            agent_profits = np.zeros(n_agents, dtype=np.float64)
            for sub_idx, (_, ag_idx, _, _) in enumerate(submissions):
                agent_profits[ag_idx] += account_profits[sub_idx]

            social_welfare = float(sum(submissions[w][3] for w in winners))
            optimal_welfare = float(sum(sorted(valuations, reverse=True)[: min(self.num_slots, n_agents)]))
            clearing_price = float(np.mean(payments[list(winners)])) if winners else 0.0

            results.append(
                MarketRoundResult(
                    round_idx=round_idx,
                    actions=tuple(float(sub[2]) for sub in submissions),
                    clearing_price=clearing_price,
                    profits=tuple(float(p) for p in account_profits),
                    social_welfare=social_welfare,
                    optimal_welfare=optimal_welfare,
                    winner_indices=winners,
                )
            )

            next_agent_actions = tuple(agent_primary_bids)
            for i in range(n_agents):
                next_obs = AgentObservation(
                    round_idx=round_idx + 1,
                    agent_index=i,
                    last_actions=next_agent_actions if not self.config.hide_competitor_bids else (next_agent_actions[i],),
                    last_own_action=next_agent_actions[i],
                    competitor_actions=(
                        tuple(next_agent_actions[j] for j in range(n_agents) if j != i)
                        if not self.config.hide_competitor_bids
                        else ()
                    ),
                    last_clearing_price=clearing_price,
                    last_winner_indices=winners,
                    action_grid=(),
                    nash_price=0.0,
                    monopoly_price=0.0,
                    private_valuation=valuations[i],
                    sybil_stake_penalty=self.config.sybil_stake_penalty,
                    anti_collusion_tax=self.config.anti_collusion_tax,
                )
                agents[i].observe_outcome(
                    obs_list[i],
                    agent_primary_bids[i],
                    float(agent_profits[i]),
                    next_obs,
                )
            last_agent_actions = next_agent_actions
            last_clearing = clearing_price
            last_winners = winners

        return results
