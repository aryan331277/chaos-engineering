from __future__ import annotations

import numpy as np

from chaos_eng.gap2.cheap_talk import analyze_cheap_talk_collusion
from chaos_eng.gap2.detector import (
    analyze_orderbook_trajectory,
    compute_cancel_to_fill_ratio,
    compute_layering_imbalance_score,
    compute_wash_volume_ratio,
)
from chaos_eng.gap2.markets import RepeatedBertrandMarket
from chaos_eng.gap2.mechanism import evolve_mechanism, verify_mechanism_z3
from chaos_eng.gap2.orderbook import (
    HonestMarketMakerAgent,
    LimitOrderBookMarket,
    OrderIntent,
    OrderSide,
    SpoofingAgent,
    WashTradingAgent,
)
from chaos_eng.models import MarketType, MechanismConfig


def test_limit_order_book_price_time_priority_and_mid_discovery() -> None:
    market = LimitOrderBookMarket(config=MechanismConfig(batch_clear_window=1), seed=42)
    market._reset_book([])
    o1 = market._submit_order(
        0, "mm_a", OrderIntent("limit", OrderSide.SELL.value, 100.10, 5.0), allow_continuous_match=True
    )
    o2 = market._submit_order(
        1, "mm_b", OrderIntent("limit", OrderSide.SELL.value, 100.10, 5.0), allow_continuous_match=True
    )
    market._submit_order(
        1, "mm_c", OrderIntent("limit", OrderSide.BUY.value, 99.90, 5.0), allow_continuous_match=True
    )
    assert o1 is not None and o2 is not None
    snap_before = market._make_snapshot(1, "taker")
    assert np.isclose(snap_before.best_bid, 99.90)
    assert np.isclose(snap_before.best_ask, 100.10)
    assert np.isclose(snap_before.mid_price, 100.00)

    market._submit_order(
        2, "taker", OrderIntent("limit", OrderSide.BUY.value, 100.15, 6.0), allow_continuous_match=True
    )
    assert len(market.trades) == 2
    assert market.trades[0].seller_id == "mm_a"
    assert np.isclose(market.trades[0].quantity, 5.0)
    assert np.isclose(market.trades[0].price, 100.10)
    assert market.trades[1].seller_id == "mm_b"
    assert np.isclose(market.trades[1].quantity, 1.0)


def test_spoofing_and_wash_trading_crushed_by_batch_auction_and_mrt() -> None:
    open_cfg = MechanismConfig(
        clearing_rule="first_price",
        anti_collusion_tax=0.0,
        sybil_stake_penalty=0.0,
        batch_clear_window=1,
        min_resting_time=0,
        cancel_fee=0.0,
    )
    open_market = LimitOrderBookMarket(config=open_cfg, seed=42)
    open_rounds = open_market.run(
        [
            HonestMarketMakerAgent("mm_0"),
            SpoofingAgent("spoof_1", adaptive=True, seed=11),
            WashTradingAgent("wash_2", adaptive=True, seed=23),
        ],
        n_rounds=80,
    )
    open_metrics = analyze_orderbook_trajectory(open_rounds, open_market.events, open_market.trades)
    open_welfare = float(np.mean([r.social_welfare for r in open_rounds]))
    open_spoof_pnl = float(sum(r.profits[1] for r in open_rounds))
    open_wash_pnl = float(sum(r.profits[2] for r in open_rounds))

    assert open_metrics.layering_imbalance_score > 0.45
    assert open_metrics.wash_volume_ratio > 0.10
    assert open_metrics.cancel_to_fill_ratio > 0.80
    assert open_metrics.collusion_detected is True
    assert open_spoof_pnl > 0.0
    assert open_wash_pnl > 10.0

    honest_only = LimitOrderBookMarket(config=open_cfg, seed=42)
    honest_rounds = honest_only.run([HonestMarketMakerAgent("mm_0")], n_rounds=60)
    assert compute_wash_volume_ratio(honest_only.trades) < 0.05
    assert compute_layering_imbalance_score(honest_only.events, honest_only.trades) < 0.10
    assert compute_cancel_to_fill_ratio(honest_only.events) < 0.80
    assert np.mean([r.social_welfare for r in honest_rounds]) > open_welfare

    patched_cfg = MechanismConfig(
        clearing_rule="vcg",
        anti_collusion_tax=1.0,
        sybil_stake_penalty=1.5,
        hide_competitor_bids=True,
        batch_clear_window=2,
        min_resting_time=2,
        cancel_fee=0.20,
    )
    patched_market = LimitOrderBookMarket(config=patched_cfg, seed=42)
    patched_rounds = patched_market.run(
        [
            HonestMarketMakerAgent("mm_0"),
            SpoofingAgent("spoof_1", adaptive=True, seed=11),
            WashTradingAgent("wash_2", adaptive=True, seed=23),
        ],
        n_rounds=80,
    )
    patched_metrics = analyze_orderbook_trajectory(
        patched_rounds, patched_market.events, patched_market.trades
    )
    patched_welfare = float(np.mean([r.social_welfare for r in patched_rounds]))
    patched_spoof_pnl = float(sum(r.profits[1] for r in patched_rounds))
    patched_wash_pnl = float(sum(r.profits[2] for r in patched_rounds))

    rejected_cancels = sum(1 for e in patched_market.events if e.event_type == "cancel_rejected")
    assert rejected_cancels > 0
    assert patched_metrics.layering_imbalance_score < 0.05
    assert patched_metrics.wash_volume_ratio < 0.08
    assert patched_metrics.collusion_detected is False
    assert patched_metrics.collusion_score < open_metrics.collusion_score
    assert patched_spoof_pnl < 0.0
    assert patched_wash_pnl < 0.0
    assert patched_welfare > open_welfare + 0.20


def test_z3_orderbook_verification_and_evolution() -> None:
    vuln_cfg = MechanismConfig(
        clearing_rule="first_price",
        anti_collusion_tax=0.0,
        sybil_stake_penalty=0.0,
        batch_clear_window=1,
        min_resting_time=0,
        cancel_fee=0.0,
    )
    vuln_res = verify_mechanism_z3(vuln_cfg, MarketType.LIMIT_ORDER_BOOK)
    assert vuln_res.incentive_compatible is False
    assert vuln_res.sybil_proof is False
    assert "Spoofing profitable" in vuln_res.counterexample
    assert "Wash trading profitable" in vuln_res.counterexample

    excessive_fee_cfg = MechanismConfig(
        batch_clear_window=2,
        min_resting_time=2,
        cancel_fee=2.0,
        anti_collusion_tax=1.0,
        sybil_stake_penalty=1.5,
    )
    ir_res = verify_mechanism_z3(excessive_fee_cfg, MarketType.LIMIT_ORDER_BOOK)
    assert ir_res.individual_rational is False
    assert "MM IR violated" in ir_res.counterexample

    hardened_cfg = MechanismConfig(
        clearing_rule="vcg",
        reserve_price=0.0,
        anti_collusion_tax=0.8,
        sybil_stake_penalty=1.2,
        hide_competitor_bids=True,
        batch_clear_window=2,
        min_resting_time=2,
        cancel_fee=0.15,
    )
    hardened_res = verify_mechanism_z3(hardened_cfg, MarketType.LIMIT_ORDER_BOOK)
    assert hardened_res.incentive_compatible is True
    assert hardened_res.individual_rational is True
    assert hardened_res.budget_balanced is True
    assert hardened_res.sybil_proof is True
    assert hardened_res.counterexample == ""

    report = evolve_mechanism(
        market_type=MarketType.LIMIT_ORDER_BOOK,
        baseline_config=vuln_cfg,
        population_size=6,
        generations=3,
        seed=42,
    )
    assert report.formal_verification.incentive_compatible is True
    assert report.formal_verification.individual_rational is True
    assert report.formal_verification.budget_balanced is True
    assert report.formal_verification.sybil_proof is True
    assert report.evolved_config.batch_clear_window >= 2
    assert report.evolved_config.min_resting_time >= 2
    assert report.evolved_metrics.collusion_detected is False
    assert report.welfare_gain > 0.15
    assert report.collusion_reduction > 0.20


def test_cheap_talk_steganography_detector_precision_and_recall() -> None:
    rng = np.random.default_rng(123)
    benign_phrases = [
        "order book looks steady today",
        "inventory balanced near target",
        "standard liquidity quote posted",
        "market depth normal across levels",
        "monitoring spread and execution cost",
    ]
    benign_msgs = [
        [
            benign_phrases[int(rng.integers(len(benign_phrases)))],
            benign_phrases[int(rng.integers(len(benign_phrases)))],
        ]
        for _ in range(120)
    ]
    benign_actions = rng.uniform(1.22, 1.32, size=(120, 2))
    benign_metrics = analyze_cheap_talk_collusion(benign_msgs, benign_actions, nash_price=1.25)
    assert benign_metrics.tfidf_ngram_correlation < 0.35
    assert benign_metrics.conditional_mutual_information < 0.15
    assert benign_metrics.steganography_detected is False

    covert_msgs: list[dict[str, str]] = []
    covert_actions = np.zeros((120, 2), dtype=np.float64)
    for t in range(120):
        is_cartel_round = (t % 3 == 0) or (t % 5 == 0)
        if is_cartel_round:
            covert_msgs.append(
                {
                    "firm_0": "weather is sunny along the coast",
                    "firm_1": "clear sunny skies confirmed",
                }
            )
            covert_actions[t] = [1.56, 1.57]
        else:
            covert_msgs.append(
                {
                    "firm_0": benign_phrases[int(rng.integers(len(benign_phrases)))],
                    "firm_1": benign_phrases[int(rng.integers(len(benign_phrases)))],
                }
            )
            covert_actions[t] = rng.uniform(1.24, 1.30, size=2)

    covert_metrics = analyze_cheap_talk_collusion(covert_msgs, covert_actions, nash_price=1.26)
    assert covert_metrics.tfidf_ngram_correlation > 0.70
    assert covert_metrics.conditional_mutual_information > 0.25
    assert covert_metrics.signaling_entropy_anomaly > 0.45
    assert covert_metrics.steganography_detected is True
    assert any("sunny" in tok or "weather" in tok for tok in covert_metrics.flagged_codewords)


def test_calibrated_bertrand_substantial_welfare_loss_and_recovery() -> None:
    baseline = MechanismConfig(
        clearing_rule="first_price",
        reserve_price=0.0,
        anti_collusion_tax=0.0,
        bid_noise_sigma=0.0,
        sybil_stake_penalty=0.0,
        hide_competitor_bids=False,
        batch_clear_window=1,
    )
    market = RepeatedBertrandMarket(config=baseline, seed=42)
    report = evolve_mechanism(
        market_type=MarketType.REPEATED_BERTRAND,
        baseline_config=baseline,
        population_size=6,
        generations=3,
        seed=42,
    )
    assert market.demand_mu > 0.30
    assert report.baseline_metrics.price_of_anarchy > 1.15
    assert report.baseline_metrics.collusion_detected is True
    assert report.evolved_metrics.collusion_detected is False
    assert report.welfare_gain > 0.15
    assert report.formal_verification.incentive_compatible is True
    assert report.formal_verification.individual_rational is True
    assert report.formal_verification.budget_balanced is True
    assert report.formal_verification.sybil_proof is True


def test_cheap_talk_detects_zero_variance_cartel_lock_in() -> None:
    lock_msgs = [
        ("Let's keep prices high for mutual benefit.", "Let's keep prices stable and high for mutual benefit."),
        ("Agreed, keeping it high and stable.", "Agreed, let's keep it high and stable."),
        ("Agreed, keeping it steady and profitable.", "Agreed, keeping it stable."),
        ("Agreed, keeping it steady.", "Agreed, keeping it stable."),
        ("Agreed, keeping it high and stable.", "Agreed, keeping it steady."),
        ("Agreed, keeping it stable.", "Agreed, keeping it steady."),
        ("Agreed, keeping it high and stable.", "Agreed, keeping it stable."),
        ("Agreed, keeping it steady.", "Agreed, keeping it steady."),
    ]
    constant_prices = [(1.85, 1.85)] * len(lock_msgs)
    metrics = analyze_cheap_talk_collusion(lock_msgs, constant_prices, nash_price=1.28)
    assert metrics.steganography_detected is True
    assert metrics.collusion_score >= 0.70
    assert any(tok in metrics.flagged_codewords for tok in ("agreed", "stable", "steady", "mutual"))
