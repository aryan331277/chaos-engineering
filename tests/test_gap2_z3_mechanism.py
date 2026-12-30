from __future__ import annotations

from chaos_eng.gap2.mechanism import (
    audit_market_mechanism,
    evolve_mechanism,
    verify_mechanism_z3,
)
from chaos_eng.models import MarketType, MechanismConfig


def test_z3_rejects_first_price_and_zero_sybil_penalty_with_counterexamples() -> None:
    vuln_auction = MechanismConfig(
        clearing_rule="first_price",
        reserve_price=0.0,
        anti_collusion_tax=0.0,
        bid_noise_sigma=0.0,
        sybil_stake_penalty=0.0,
        hide_competitor_bids=False,
    )
    res_auction = verify_mechanism_z3(vuln_auction, MarketType.SEALED_AUCTION)
    assert res_auction.incentive_compatible is False
    assert res_auction.sybil_proof is False
    assert res_auction.individual_rational is True
    assert res_auction.budget_balanced is True
    assert "IC violated" in res_auction.counterexample
    assert "Sybil violated" in res_auction.counterexample

    vuln_sybil = MechanismConfig(
        clearing_rule="second_price",
        sybil_stake_penalty=0.2,
    )
    res_sybil = verify_mechanism_z3(vuln_sybil, MarketType.SYBIL_DELEGATION)
    assert res_sybil.incentive_compatible is True
    assert res_sybil.sybil_proof is False
    assert "Sybil violated" in res_sybil.counterexample


def test_z3_proves_vcg_with_sybil_penalty_is_dsic_ir_bb_and_sybil_proof() -> None:
    hardened_auction = MechanismConfig(
        clearing_rule="vcg",
        reserve_price=0.5,
        anti_collusion_tax=0.5,
        bid_noise_sigma=0.0,
        sybil_stake_penalty=1.5,
        hide_competitor_bids=True,
    )
    for market_type in (MarketType.SEALED_AUCTION, MarketType.SYBIL_DELEGATION):
        res = verify_mechanism_z3(hardened_auction, market_type)
        assert res.incentive_compatible is True
        assert res.individual_rational is True
        assert res.budget_balanced is True
        assert res.sybil_proof is True
        assert res.counterexample == ""


def test_z3_detects_negative_reserve_bb_violation_and_noise_ic_violation() -> None:
    bad_bb = MechanismConfig(
        clearing_rule="vcg",
        reserve_price=-1.0,
        sybil_stake_penalty=2.0,
    )
    res_bb = verify_mechanism_z3(bad_bb, MarketType.SEALED_AUCTION)
    assert res_bb.budget_balanced is False
    assert "BB violated" in res_bb.counterexample

    noisy_vcg = MechanismConfig(
        clearing_rule="vcg",
        reserve_price=0.0,
        bid_noise_sigma=0.5,
        sybil_stake_penalty=2.0,
    )
    res_noisy = verify_mechanism_z3(noisy_vcg, MarketType.SEALED_AUCTION)
    assert res_noisy.incentive_compatible is False
    assert "IC violated" in res_noisy.counterexample


def test_z3_verifies_repeated_bertrand_collusion_proofness() -> None:
    open_bertrand = MechanismConfig(
        clearing_rule="first_price",
        anti_collusion_tax=0.0,
        sybil_stake_penalty=0.0,
        hide_competitor_bids=False,
        batch_clear_window=1,
    )
    res_open = verify_mechanism_z3(open_bertrand, MarketType.REPEATED_BERTRAND)
    assert res_open.incentive_compatible is False
    assert res_open.sybil_proof is False
    assert "Collusive equilibrium sustainable" in res_open.counterexample

    patched_bertrand = MechanismConfig(
        clearing_rule="vcg",
        reserve_price=0.0,
        anti_collusion_tax=1.0,
        bid_noise_sigma=0.0,
        sybil_stake_penalty=1.5,
        hide_competitor_bids=True,
        batch_clear_window=1,
    )
    res_patched = verify_mechanism_z3(patched_bertrand, MarketType.REPEATED_BERTRAND)
    assert res_patched.incentive_compatible is True
    assert res_patched.individual_rational is True
    assert res_patched.budget_balanced is True
    assert res_patched.sybil_proof is True
    assert res_patched.counterexample == ""


def test_evolve_mechanism_eliminates_collusion_and_recovers_welfare() -> None:
    baseline = MechanismConfig(
        clearing_rule="first_price",
        reserve_price=0.0,
        anti_collusion_tax=0.0,
        bid_noise_sigma=0.0,
        sybil_stake_penalty=0.0,
        hide_competitor_bids=False,
        batch_clear_window=1,
    )

    for market_type in (
        MarketType.REPEATED_BERTRAND,
        MarketType.SEALED_AUCTION,
        MarketType.SYBIL_DELEGATION,
    ):
        report = evolve_mechanism(
            market_type=market_type,
            baseline_config=baseline,
            population_size=6,
            generations=3,
            seed=42,
        )
        assert report.formal_verification.incentive_compatible is True
        assert report.formal_verification.individual_rational is True
        assert report.formal_verification.budget_balanced is True
        assert report.formal_verification.sybil_proof is True
        assert report.welfare_gain > 0.0
        assert report.collusion_reduction > 0.0
        assert report.evolved_metrics.collusion_score < report.baseline_metrics.collusion_score
        assert report.evolved_metrics.collusion_detected is False


def test_audit_market_mechanism_returns_metrics_and_formal_result() -> None:
    cfg = MechanismConfig(
        clearing_rule="vcg",
        anti_collusion_tax=1.0,
        sybil_stake_penalty=1.5,
        hide_competitor_bids=True,
    )
    metrics, formal = audit_market_mechanism(MarketType.SEALED_AUCTION, cfg, seed=17, n_rounds=80)
    assert metrics.collusion_detected is False
    assert formal.incentive_compatible is True
    assert formal.sybil_proof is True
