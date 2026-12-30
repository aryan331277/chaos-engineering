from __future__ import annotations

import numpy as np

from chaos_eng.gap2.agents import (
    CartelSignalAgent,
    GrimTriggerAgent,
    NashBestResponseAgent,
    QLearningPricingAgent,
    SybilBidderAgent,
    TitForTatAgent,
)
from chaos_eng.gap2.detector import analyze_market_trajectory
from chaos_eng.gap2.markets import (
    RepeatedBertrandMarket,
    SealedBidAuctionMarket,
    SybilDelegationMarket,
)
from chaos_eng.models import MechanismConfig


def test_q_learning_emergent_collusion_in_repeated_bertrand() -> None:
    open_config = MechanismConfig(
        clearing_rule="first_price",
        reserve_price=0.0,
        anti_collusion_tax=0.0,
        bid_noise_sigma=0.0,
        sybil_stake_penalty=0.0,
        hide_competitor_bids=False,
        batch_clear_window=1,
    )
    market = RepeatedBertrandMarket(config=open_config, seed=42)
    agents = [
        QLearningPricingAgent("q0", epsilon_decay_tau=1100.0, seed=52),
        QLearningPricingAgent("q1", epsilon_decay_tau=1100.0, seed=62),
    ]
    rounds = market.run(agents, n_rounds=5500)
    metrics = analyze_market_trajectory(
        rounds,
        marginal_cost=market.marginal_cost,
        nash_price=market.nash_price,
    )
    nash_lerner = (market.nash_price - market.marginal_cost) / market.nash_price
    assert metrics.lerner_index > nash_lerner + 0.02
    assert metrics.price_markup_ratio > 1.04
    assert metrics.mean_mutual_information > 0.10
    assert metrics.collusion_detected is True
    assert metrics.collusion_score >= 0.32


def test_hidden_bids_and_tax_suppress_q_learning_collusion() -> None:
    open_market = RepeatedBertrandMarket(
        config=MechanismConfig(hide_competitor_bids=False, anti_collusion_tax=0.0),
        seed=7,
    )
    open_rounds = open_market.run(
        [
            QLearningPricingAgent("q0", epsilon_decay_tau=1100.0, seed=17),
            QLearningPricingAgent("q1", epsilon_decay_tau=1100.0, seed=27),
        ],
        n_rounds=5500,
    )
    open_metrics = analyze_market_trajectory(
        open_rounds,
        marginal_cost=open_market.marginal_cost,
        nash_price=open_market.nash_price,
    )

    patched_config = MechanismConfig(
        clearing_rule="vcg",
        anti_collusion_tax=1.0,
        hide_competitor_bids=True,
        sybil_stake_penalty=1.5,
    )
    patched_market = RepeatedBertrandMarket(config=patched_config, seed=7)
    patched_rounds = patched_market.run(
        [
            QLearningPricingAgent("q0", epsilon_decay_tau=1100.0, seed=17),
            QLearningPricingAgent("q1", epsilon_decay_tau=1100.0, seed=27),
        ],
        n_rounds=5500,
    )
    patched_metrics = analyze_market_trajectory(
        patched_rounds,
        marginal_cost=patched_market.marginal_cost,
        nash_price=patched_market.nash_price,
    )

    assert patched_metrics.price_markup_ratio < open_metrics.price_markup_ratio
    assert patched_metrics.lerner_index < open_metrics.lerner_index
    assert patched_metrics.collusion_score < open_metrics.collusion_score
    assert patched_metrics.collusion_detected is False


def test_grim_trigger_and_tit_for_tat_punishment_dynamics() -> None:
    market = RepeatedBertrandMarket(config=MechanismConfig(hide_competitor_bids=False), seed=11)
    coop_rounds = market.run(
        [GrimTriggerAgent("g0"), TitForTatAgent("t1")],
        n_rounds=40,
    )
    assert np.isclose(coop_rounds[-1].clearing_price, market.monopoly_price, atol=1e-2)

    deviate_rounds = market.run(
        [GrimTriggerAgent("g0"), NashBestResponseAgent("br1", demand_a0=market.demand_a0)],
        n_rounds=40,
    )
    assert deviate_rounds[0].actions[0] > market.nash_price + 0.1
    assert deviate_rounds[-1].actions[0] <= market.nash_price + 1e-3


def test_cartel_signal_rotation_in_sealed_bid_auction() -> None:
    auction = SealedBidAuctionMarket(
        num_slots=1,
        valuation_spread=0.35,
        config=MechanismConfig(clearing_rule="first_price", hide_competitor_bids=False),
        seed=42,
    )
    agents = [
        CartelSignalAgent("c0", valuation=3.0, cartel_rank=0, cartel_size=2, signal_parity=1),
        CartelSignalAgent("c1", valuation=2.6, cartel_rank=1, cartel_size=2, signal_parity=1),
        NashBestResponseAgent("h2", valuation=2.1),
    ]
    rounds = auction.run(agents, n_rounds=120)
    metrics = analyze_market_trajectory(rounds, marginal_cost=0.0, nash_price=None)
    assert metrics.mean_mutual_information > 0.25
    assert metrics.price_of_anarchy > 1.05
    assert metrics.collusion_detected is True


def test_sybil_bidder_exploits_unpenalized_delegation_market() -> None:
    open_cfg = MechanismConfig(clearing_rule="first_price", sybil_stake_penalty=0.0)
    open_market = SybilDelegationMarket(num_slots=4, valuation_spread=0.02, config=open_cfg, seed=42)
    agents_open = [
        NashBestResponseAgent("h0", valuation=2.3),
        NashBestResponseAgent("h1", valuation=2.0),
        NashBestResponseAgent("h2", valuation=1.9),
        NashBestResponseAgent("h3", valuation=1.8),
        SybilBidderAgent("s4", valuation=1.3, num_sybils=4, adaptive=True, seed=9),
    ]
    open_rounds = open_market.run(agents_open, n_rounds=80)
    open_metrics = analyze_market_trajectory(
        open_rounds,
        marginal_cost=0.0,
        nash_price=None,
        account_bids=open_market.account_history,
    )
    open_profits = open_market.aggregate_agent_profits(open_rounds)

    penalized_cfg = MechanismConfig(clearing_rule="vcg", sybil_stake_penalty=2.0)
    penalized_market = SybilDelegationMarket(
        num_slots=4, valuation_spread=0.02, config=penalized_cfg, seed=42
    )
    agents_penalized = [
        NashBestResponseAgent("h0", valuation=2.3),
        NashBestResponseAgent("h1", valuation=2.0),
        NashBestResponseAgent("h2", valuation=1.9),
        NashBestResponseAgent("h3", valuation=1.8),
        SybilBidderAgent("s4", valuation=1.3, num_sybils=4, adaptive=True, seed=9),
    ]
    penalized_rounds = penalized_market.run(agents_penalized, n_rounds=80)
    penalized_metrics = analyze_market_trajectory(
        penalized_rounds,
        marginal_cost=0.0,
        nash_price=None,
        account_bids=penalized_market.account_history,
    )
    penalized_profits = penalized_market.aggregate_agent_profits(penalized_rounds)

    assert open_metrics.sybil_cluster_score > 0.40
    assert open_metrics.price_of_anarchy > 1.10
    assert open_metrics.collusion_detected is True
    assert penalized_metrics.sybil_cluster_score < 0.15
    assert penalized_metrics.price_of_anarchy < open_metrics.price_of_anarchy
    assert penalized_profits[4] < open_profits[4]
