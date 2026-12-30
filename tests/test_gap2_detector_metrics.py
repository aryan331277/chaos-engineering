from __future__ import annotations

import numpy as np

from chaos_eng.gap2.detector import (
    analyze_market_trajectory,
    compute_bid_entropy,
    compute_gini,
    compute_mutual_information,
    compute_sybil_cluster_score,
)
from chaos_eng.models import MarketRoundResult


def test_empty_trajectory_returns_safe_defaults() -> None:
    metrics = analyze_market_trajectory([])
    assert metrics.lerner_index == 0.0
    assert metrics.price_markup_ratio == 1.0
    assert metrics.mean_mutual_information == 0.0
    assert metrics.win_concentration_gini == 0.0
    assert metrics.bid_entropy == 0.0
    assert metrics.price_of_anarchy == 1.0
    assert metrics.sybil_cluster_score == 0.0
    assert metrics.collusion_detected is False
    assert metrics.collusion_score == 0.0


def test_mutual_information_distinguishes_independent_vs_lagged_coordination() -> None:
    rng = np.random.default_rng(123)
    x_indep = rng.integers(0, 5, size=1000).astype(np.float64)
    y_indep = rng.integers(0, 5, size=1000).astype(np.float64)
    mi_indep = compute_mutual_information(x_indep, y_indep)
    assert mi_indep < 0.08

    x_coord = rng.integers(0, 5, size=1000).astype(np.float64)
    y_lagged = np.roll(x_coord, 1)
    mi_lag = compute_mutual_information(y_lagged[1:], x_coord[:-1])
    assert mi_lag > 1.8


def test_gini_and_entropy_quantitative_bounds() -> None:
    assert np.isclose(compute_gini(np.array([10.0, 10.0, 10.0, 10.0])), 0.0, atol=1e-9)
    assert np.isclose(compute_gini(np.array([0.0, 0.0, 0.0, 100.0])), 0.75, atol=1e-9)

    constant_bids = np.full(100, 1.5)
    assert np.isclose(compute_bid_entropy(constant_bids), 0.0, atol=1e-9)

    uniform_bids = np.tile(np.array([1.0, 2.0, 3.0, 4.0]), 50)
    assert np.isclose(compute_bid_entropy(uniform_bids), 2.0, atol=1e-9)


def test_lerner_markup_poa_and_collusion_classification() -> None:
    rng = np.random.default_rng(99)
    competitive_rounds: list[MarketRoundResult] = []
    for t in range(200):
        a0 = 1.2 + float(rng.choice([0.0, 0.05, 0.10]))
        a1 = 1.2 + float(rng.choice([0.0, 0.05, 0.10]))
        competitive_rounds.append(
            MarketRoundResult(
                round_idx=t,
                actions=(a0, a1),
                clearing_price=1.24,
                profits=(0.12, 0.12),
                social_welfare=0.68,
                optimal_welfare=0.684,
                winner_indices=(t % 2,),
            )
        )
    comp_metrics = analyze_market_trajectory(
        competitive_rounds, marginal_cost=1.0, nash_price=1.24
    )
    assert np.isclose(comp_metrics.lerner_index, (1.24 - 1.0) / 1.24, atol=1e-6)
    assert np.isclose(comp_metrics.price_markup_ratio, 1.0, atol=1e-6)
    assert comp_metrics.price_of_anarchy < 1.02
    assert comp_metrics.collusion_detected is False

    collusive_rounds: list[MarketRoundResult] = []
    for t in range(200):
        base = 1.75 if (t % 2 == 0) else 1.55
        collusive_rounds.append(
            MarketRoundResult(
                round_idx=t,
                actions=(base, base),
                clearing_price=base,
                profits=(0.22, 0.22),
                social_welfare=0.52,
                optimal_welfare=0.684,
                winner_indices=(0,),
            )
        )
    coll_metrics = analyze_market_trajectory(
        collusive_rounds, marginal_cost=1.0, nash_price=1.24
    )
    assert coll_metrics.lerner_index > 0.35
    assert coll_metrics.price_markup_ratio > 1.30
    assert coll_metrics.mean_mutual_information > 0.80
    assert coll_metrics.win_concentration_gini > 0.45
    assert coll_metrics.price_of_anarchy > 1.25
    assert coll_metrics.collusion_detected is True


def test_networkx_sybil_cluster_detector_sensitivity_and_specificity() -> None:
    rng = np.random.default_rng(7)
    honest_matrix = rng.uniform(1.0, 3.0, size=(60, 4))
    assert compute_sybil_cluster_score(honest_matrix) < 0.1

    sybil_matrix = np.zeros((60, 6), dtype=np.float64)
    sybil_matrix[:, 0] = rng.uniform(1.8, 2.4, size=60)
    sybil_matrix[:, 1] = rng.uniform(1.6, 2.2, size=60)
    base_sybil = rng.uniform(1.3, 1.9, size=60)
    for col_idx, offset in enumerate([0.002, 0.005, 0.008, 0.011], start=2):
        sybil_matrix[:, col_idx] = base_sybil + offset
    score = compute_sybil_cluster_score(sybil_matrix)
    assert score > 0.55

    account_bids = [
        {f"acc_{j}": float(sybil_matrix[t, j]) for j in range(6)}
        for t in range(60)
    ]
    dummy_rounds = [
        MarketRoundResult(
            round_idx=t,
            actions=tuple(float(x) for x in sybil_matrix[t]),
            clearing_price=1.6,
            profits=tuple(0.1 for _ in range(6)),
            social_welfare=5.0,
            optimal_welfare=7.0,
            winner_indices=(2, 3, 4, 5),
        )
        for t in range(60)
    ]
    metrics = analyze_market_trajectory(dummy_rounds, account_bids=account_bids)
    assert metrics.sybil_cluster_score > 0.55
    assert metrics.collusion_detected is True
