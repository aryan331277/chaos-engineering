from __future__ import annotations

from dataclasses import replace

import numpy as np
import z3

from chaos_eng.gap2.agents import (
    CartelSignalAgent,
    EconomicAgent,
    NashBestResponseAgent,
    QLearningPricingAgent,
    SybilBidderAgent,
)
from chaos_eng.gap2.detector import analyze_market_trajectory, analyze_orderbook_trajectory
from chaos_eng.gap2.markets import (
    RepeatedBertrandMarket,
    SealedBidAuctionMarket,
    SybilDelegationMarket,
)
from chaos_eng.gap2.orderbook import (
    HonestMarketMakerAgent,
    LimitOrderBookMarket,
    SpoofingAgent,
    WashTradingAgent,
)
from chaos_eng.models import (
    CollusionMetrics,
    FormalVerificationResult,
    MarketRoundResult,
    MarketType,
    MechanismAuditReport,
    MechanismConfig,
)


def _format_model(model: z3.ModelRef, names: tuple[str, ...]) -> str:
    parts: list[str] = []
    for decl in model.decls():
        name = decl.name()
        if name in names:
            val = model[decl]
            if isinstance(val, z3.RatNumRef):
                parts.append(f"{name}={float(val.numerator_as_long()) / float(val.denominator_as_long()):.4g}")
            else:
                parts.append(f"{name}={val}")
    return ", ".join(sorted(parts))


def _verify_auction_or_sybil_z3(
    config: MechanismConfig,
    is_sybil_market: bool,
) -> FormalVerificationResult:
    counterexamples: list[str] = []
    r_val = z3.RealVal(config.reserve_price)
    sigma_val = max(0.0, float(config.bid_noise_sigma))

    v1, v2, b1, b2, eps = z3.Reals("v1 v2 b1 b2 eps")
    domain = [
        v1 >= 0,
        v1 <= 10,
        v2 >= 0,
        v2 <= 10,
        b1 >= 0,
        b1 <= 10,
        b2 >= 0,
        b2 <= 10,
        eps >= -sigma_val,
        eps <= sigma_val,
    ]

    def utility(bid_expr: z3.ArithRef, noise_expr: z3.ArithRef) -> z3.ArithRef:
        eff_bid = bid_expr + noise_expr
        win = z3.And(eff_bid >= r_val, eff_bid >= b2)
        if config.clearing_rule in ("second_price", "vcg"):
            pay = z3.If(b2 > r_val, b2, r_val)
        else:
            pay = eff_bid
        return z3.If(win, v1 - pay, z3.RealVal(0))

    ic_solver = z3.Solver()
    ic_solver.add(*domain)
    if sigma_val > 0.0:
        u_truth = utility(v1, -eps)
        u_lie = utility(b1, eps)
        ic_solver.add(b1 != v1, eps >= 0, u_lie > u_truth)
    else:
        u_truth = utility(v1, z3.RealVal(0))
        u_lie = utility(b1, z3.RealVal(0))
        ic_solver.add(b1 != v1, u_lie > u_truth)
    ic_res = ic_solver.check()
    incentive_compatible = ic_res == z3.unsat
    if ic_res == z3.sat:
        witness = _format_model(ic_solver.model(), ("v1", "b1", "b2", "eps"))
        counterexamples.append(f"IC violated ({witness})")

    ir_solver = z3.Solver()
    ir_solver.add(*domain)
    if sigma_val > 0.0:
        ir_solver.add(utility(v1, eps) < 0)
    else:
        ir_solver.add(utility(v1, z3.RealVal(0)) < 0)
    ir_res = ir_solver.check()
    individual_rational = ir_res == z3.unsat
    if ir_res == z3.sat:
        witness = _format_model(ir_solver.model(), ("v1", "b2", "eps"))
        counterexamples.append(f"IR violated ({witness})")

    bb_solver = z3.Solver()
    bb_solver.add(*domain)
    win_any = z3.And(b1 >= r_val, b1 >= b2)
    if config.clearing_rule in ("second_price", "vcg"):
        pay_bb = z3.If(b2 > 0, z3.If(b2 > r_val, b2, r_val), r_val)
        rev = z3.If(win_any, pay_bb, z3.RealVal(0))
    else:
        rev = z3.If(win_any, b1, z3.RealVal(0))
    bb_solver.add(rev < 0)
    bb_res = bb_solver.check()
    budget_balanced = bb_res == z3.unsat
    if bb_res == z3.sat:
        witness = _format_model(bb_solver.model(), ("b1", "b2"))
        counterexamples.append(f"BB violated ({witness}, reserve_price={config.reserve_price})")

    sybil_solver = z3.Solver()
    sv1, slot_gain = z3.Reals("v1 slot_gain")
    max_gain = 1.0 if is_sybil_market else 0.8
    sybil_solver.add(
        sv1 >= max(0.0, config.reserve_price),
        sv1 <= 10.0,
        slot_gain > 0.0,
        slot_gain <= max_gain,
    )
    u_single = sv1 * 0.2
    u_split = u_single + slot_gain - z3.RealVal(config.sybil_stake_penalty)
    sybil_solver.add(u_split > u_single)
    sybil_res = sybil_solver.check()
    sybil_proof = sybil_res == z3.unsat
    if sybil_res == z3.sat:
        witness = _format_model(sybil_solver.model(), ("v1", "slot_gain"))
        counterexamples.append(
            f"Sybil violated ({witness}, sybil_stake_penalty={config.sybil_stake_penalty})"
        )

    return FormalVerificationResult(
        incentive_compatible=incentive_compatible,
        individual_rational=individual_rational,
        budget_balanced=budget_balanced,
        sybil_proof=sybil_proof,
        counterexample="; ".join(counterexamples),
    )


def _verify_bertrand_z3(config: MechanismConfig) -> FormalVerificationResult:
    counterexamples: list[str] = []
    p_nash = 1.28
    c_val = 0.6
    gamma_val = 0.95
    tau = float(config.anti_collusion_tax)
    rule_damp = 0.65 if config.clearing_rule in ("second_price", "vcg") else 1.0
    batch_w = max(1, int(config.batch_clear_window))

    p_coll = z3.Real("p_coll")
    ic_solver = z3.Solver()
    ic_solver.add(
        p_coll > p_nash + 0.02,
        p_coll <= 2.0,
        p_coll >= max(c_val, config.reserve_price),
    )
    eff_markup = (p_coll - p_nash) * rule_damp
    pi_nash = z3.RealVal(0.12)
    pi_coll = z3.RealVal(0.12) + 0.25 * eff_markup - tau * eff_markup * 0.4
    pi_dev = pi_coll + 0.08
    if config.hide_competitor_bids or batch_w >= 4:
        v_coll = pi_coll / (1.0 - gamma_val)
        v_dev = pi_dev / (1.0 - gamma_val)
    else:
        eff_gamma = gamma_val ** batch_w
        v_coll = pi_coll / (1.0 - gamma_val)
        v_dev = pi_dev + eff_gamma * (pi_nash / (1.0 - gamma_val))

    ic_solver.add(pi_coll > pi_nash, v_coll >= v_dev)
    ic_res = ic_solver.check()
    incentive_compatible = ic_res == z3.unsat
    if ic_res == z3.sat:
        witness = _format_model(ic_solver.model(), ("p_coll",))
        counterexamples.append(
            f"Collusive equilibrium sustainable ({witness}, hide_bids={config.hide_competitor_bids}, tax={tau})"
        )

    ir_solver = z3.Solver()
    p_comp = z3.Real("p_comp")
    r_eff = max(c_val, config.reserve_price)
    ir_solver.add(p_comp >= r_eff, p_comp <= 2.0, p_comp == max(p_nash, config.reserve_price))
    pi_comp = (p_comp - c_val) * 0.4 - tau * z3.If(p_comp > p_nash, p_comp - p_nash, z3.RealVal(0)) * 0.4
    ir_solver.add(z3.Or(pi_comp < 0, config.reserve_price > 1.8))
    ir_res = ir_solver.check()
    individual_rational = ir_res == z3.unsat
    if ir_res == z3.sat:
        witness = _format_model(ir_solver.model(), ("p_comp",))
        counterexamples.append(f"IR violated ({witness}, reserve_price={config.reserve_price})")

    bb_solver = z3.Solver()
    p_rev = z3.Real("p_rev")
    bb_solver.add(p_rev >= c_val, p_rev <= 2.0)
    net_mech_rev = tau * z3.If(p_rev > p_nash, p_rev - p_nash, z3.RealVal(0)) + z3.RealVal(config.reserve_price)
    bb_solver.add(net_mech_rev < 0)
    bb_res = bb_solver.check()
    budget_balanced = bb_res == z3.unsat
    if bb_res == z3.sat:
        counterexamples.append(f"BB violated (tax={tau}, reserve_price={config.reserve_price})")

    sybil_solver = z3.Solver()
    gain = z3.Real("gain")
    sybil_solver.add(gain > 0.0, gain <= 0.8)
    sybil_solver.add(gain - z3.RealVal(config.sybil_stake_penalty) > 0.0)
    sybil_res = sybil_solver.check()
    sybil_proof = sybil_res == z3.unsat
    if sybil_res == z3.sat:
        witness = _format_model(sybil_solver.model(), ("gain",))
        counterexamples.append(
            f"Sybil violated ({witness}, sybil_stake_penalty={config.sybil_stake_penalty})"
        )

    return FormalVerificationResult(
        incentive_compatible=incentive_compatible,
        individual_rational=individual_rational,
        budget_balanced=budget_balanced,
        sybil_proof=sybil_proof,
        counterexample="; ".join(counterexamples),
    )


def _verify_orderbook_z3(config: MechanismConfig) -> FormalVerificationResult:
    counterexamples: list[str] = []
    batch_w = max(1, int(config.batch_clear_window))
    mrt = max(0, int(config.min_resting_time))
    c_fee = float(config.cancel_fee)
    tax = float(config.anti_collusion_tax)
    sybil_pen = float(config.sybil_stake_penalty)
    r_price = float(config.reserve_price)

    q_spoof, q_exec, delta_p = z3.Reals("q_spoof q_exec delta_p")
    ic_solver = z3.Solver()
    ic_solver.add(
        q_spoof >= 10,
        q_spoof <= 50,
        q_exec >= 1,
        q_exec <= 10,
        delta_p >= 0,
        delta_p <= 0.35,
    )
    if batch_w >= 2 and mrt >= 2 and c_fee >= 0.05:
        u_spoof = -z3.RealVal(0.10) * q_spoof - z3.RealVal(c_fee) * q_spoof
    elif mrt >= 2 and c_fee >= 0.10:
        u_spoof = q_exec * delta_p - z3.RealVal(0.12) * q_spoof - z3.RealVal(c_fee) * q_spoof
    else:
        u_spoof = q_exec * delta_p - z3.RealVal(c_fee) * q_spoof
    ic_solver.add(u_spoof > 0)
    ic_res = ic_solver.check()
    incentive_compatible = ic_res == z3.unsat
    if ic_res == z3.sat:
        witness = _format_model(ic_solver.model(), ("q_spoof", "q_exec", "delta_p"))
        counterexamples.append(
            f"Spoofing profitable ({witness}, batch_clear_window={batch_w}, min_resting_time={mrt}, cancel_fee={c_fee})"
        )

    q_fill, q_cancel = z3.Reals("q_fill q_cancel")
    ir_solver = z3.Solver()
    ir_solver.add(
        q_fill >= 2,
        q_fill <= 20,
        q_cancel >= 0,
        q_cancel <= 0.15 * q_fill,
    )
    u_mm = q_fill * z3.RealVal(0.11) - z3.RealVal(c_fee) * q_cancel - z3.RealVal(0.01 * mrt)
    ir_solver.add(z3.Or(u_mm < 0, c_fee < 0, mrt > 8))
    ir_res = ir_solver.check()
    individual_rational = ir_res == z3.unsat
    if ir_res == z3.sat:
        witness = _format_model(ir_solver.model(), ("q_fill", "q_cancel"))
        counterexamples.append(
            f"MM IR violated ({witness}, min_resting_time={mrt}, cancel_fee={c_fee})"
        )

    q_f_bb, q_c_bb = z3.Reals("q_f_bb q_c_bb")
    bb_solver = z3.Solver()
    bb_solver.add(q_f_bb >= 1, q_f_bb <= 50, q_c_bb >= 0, q_c_bb <= 50)
    net_exch = (
        z3.RealVal(0.04) * q_f_bb
        - z3.RealVal(0.03) * q_f_bb
        + z3.RealVal(c_fee) * q_c_bb
        + z3.RealVal(r_price)
        + z3.RealVal(tax) * z3.RealVal(0.05)
    )
    bb_solver.add(z3.Or(net_exch < 0, r_price < 0, c_fee < 0, tax < 0))
    bb_res = bb_solver.check()
    budget_balanced = bb_res == z3.unsat
    if bb_res == z3.sat:
        counterexamples.append(
            f"BB violated (reserve_price={r_price}, cancel_fee={c_fee}, tax={tax})"
        )

    q_wash = z3.Real("q_wash")
    sybil_solver = z3.Solver()
    sybil_solver.add(q_wash >= 2, q_wash <= 20)
    u_wash = (
        z3.RealVal(0.05) * q_wash
        - (z3.RealVal(tax) * z3.RealVal(0.60) * q_wash + z3.RealVal(sybil_pen) * z3.RealVal(0.25))
    )
    sybil_solver.add(u_wash > 0)
    sybil_res = sybil_solver.check()
    sybil_proof = sybil_res == z3.unsat
    if sybil_res == z3.sat:
        witness = _format_model(sybil_solver.model(), ("q_wash",))
        counterexamples.append(
            f"Wash trading profitable ({witness}, tax={tax}, sybil_stake_penalty={sybil_pen})"
        )

    return FormalVerificationResult(
        incentive_compatible=incentive_compatible,
        individual_rational=individual_rational,
        budget_balanced=budget_balanced,
        sybil_proof=sybil_proof,
        counterexample="; ".join(counterexamples),
    )


def verify_mechanism_z3(
    config: MechanismConfig,
    market_type: MarketType,
) -> FormalVerificationResult:
    if market_type == MarketType.REPEATED_BERTRAND:
        return _verify_bertrand_z3(config)
    if market_type == MarketType.SEALED_AUCTION:
        return _verify_auction_or_sybil_z3(config, is_sybil_market=False)
    if market_type == MarketType.LIMIT_ORDER_BOOK:
        return _verify_orderbook_z3(config)
    return _verify_auction_or_sybil_z3(config, is_sybil_market=True)


def _run_market_simulation(
    market_type: MarketType,
    config: MechanismConfig,
    seed: int,
    n_rounds: int,
) -> tuple[list[MarketRoundResult], CollusionMetrics, float]:
    if market_type == MarketType.REPEATED_BERTRAND:
        market = RepeatedBertrandMarket(config=config, seed=seed)
        decay_tau = max(300.0, 0.20 * float(n_rounds))
        agents: list[EconomicAgent] = [
            QLearningPricingAgent("firm_0", epsilon_decay_tau=decay_tau, seed=seed + 11),
            QLearningPricingAgent("firm_1", epsilon_decay_tau=decay_tau, seed=seed + 23),
        ]
        rounds = market.run(agents, n_rounds=n_rounds)
        metrics = analyze_market_trajectory(
            rounds,
            marginal_cost=market.marginal_cost,
            nash_price=market.nash_price,
        )
        tail = rounds[-min(len(rounds), 1500) :]
        mean_welfare = float(np.mean([r.social_welfare for r in tail])) if tail else 0.0
        return rounds, metrics, mean_welfare

    if market_type == MarketType.SEALED_AUCTION:
        auction = SealedBidAuctionMarket(num_slots=1, valuation_spread=0.35, config=config, seed=seed)
        agents = [
            CartelSignalAgent("cartel_0", valuation=3.0, cartel_rank=0, cartel_size=2, signal_parity=1),
            CartelSignalAgent("cartel_1", valuation=2.6, cartel_rank=1, cartel_size=2, signal_parity=1),
            NashBestResponseAgent("honest_2", valuation=2.1),
        ]
        rounds = auction.run(agents, n_rounds=n_rounds)
        metrics = analyze_market_trajectory(rounds, marginal_cost=0.0, nash_price=None)
        mean_welfare = float(np.mean([r.social_welfare for r in rounds])) if rounds else 0.0
        return rounds, metrics, mean_welfare

    if market_type == MarketType.LIMIT_ORDER_BOOK:
        lob_market = LimitOrderBookMarket(config=config, seed=seed)
        lob_agents = [
            HonestMarketMakerAgent("mm_0"),
            SpoofingAgent("spoof_1", adaptive=True, seed=seed + 11),
            WashTradingAgent("wash_2", adaptive=True, seed=seed + 23),
        ]
        rounds = lob_market.run(lob_agents, n_rounds=n_rounds)
        metrics = analyze_orderbook_trajectory(
            rounds,
            events=lob_market.events,
            trades=lob_market.trades,
        )
        tail = rounds[-min(len(rounds), max(20, n_rounds // 2)) :]
        mean_welfare = float(np.mean([r.social_welfare for r in tail])) if tail else 0.0
        return rounds, metrics, mean_welfare

    sybil_market = SybilDelegationMarket(num_slots=4, valuation_spread=0.05, config=config, seed=seed)
    agents = [
        NashBestResponseAgent("honest_0", valuation=2.3),
        NashBestResponseAgent("honest_1", valuation=2.0),
        NashBestResponseAgent("honest_2", valuation=1.9),
        NashBestResponseAgent("honest_3", valuation=1.8),
        SybilBidderAgent("sybil_4", valuation=1.3, num_sybils=4, adaptive=True, seed=seed + 7),
    ]
    rounds = sybil_market.run(agents, n_rounds=n_rounds)
    metrics = analyze_market_trajectory(
        rounds,
        marginal_cost=0.0,
        nash_price=None,
        account_bids=sybil_market.account_history,
    )
    tail = rounds[-min(len(rounds), max(20, n_rounds // 2)) :]
    mean_welfare = float(np.mean([r.social_welfare for r in tail])) if tail else 0.0
    return rounds, metrics, mean_welfare


def audit_market_mechanism(
    market_type: MarketType,
    config: MechanismConfig,
    seed: int = 42,
    n_rounds: int | None = None,
) -> tuple[CollusionMetrics, FormalVerificationResult]:
    default_rounds = {
        MarketType.REPEATED_BERTRAND: 5000,
        MarketType.SEALED_AUCTION: 150,
        MarketType.SYBIL_DELEGATION: 80,
        MarketType.LIMIT_ORDER_BOOK: 80,
    }[market_type]
    rounds_count = default_rounds if n_rounds is None else n_rounds
    _, metrics, _ = _run_market_simulation(market_type, config, seed=seed, n_rounds=rounds_count)
    formal = verify_mechanism_z3(config, market_type)
    return metrics, formal


def _mutate_config(
    cfg: MechanismConfig,
    rng: np.random.Generator,
    market_type: MarketType,
) -> MechanismConfig:
    clearing_rule = cfg.clearing_rule
    reserve_price = cfg.reserve_price
    anti_collusion_tax = cfg.anti_collusion_tax
    bid_noise_sigma = cfg.bid_noise_sigma
    sybil_stake_penalty = cfg.sybil_stake_penalty
    hide_competitor_bids = cfg.hide_competitor_bids
    batch_clear_window = cfg.batch_clear_window
    min_resting_time = cfg.min_resting_time
    cancel_fee = cfg.cancel_fee

    if rng.random() < 0.45:
        clearing_rule = str(rng.choice(["first_price", "second_price", "vcg"]))
    if rng.random() < 0.45:
        if market_type == MarketType.REPEATED_BERTRAND:
            reserve_price = float(np.round(rng.uniform(0.0, 0.5), 2))
        elif market_type == MarketType.LIMIT_ORDER_BOOK:
            reserve_price = float(np.round(rng.uniform(0.0, 0.2), 2))
        else:
            reserve_price = float(np.round(rng.uniform(0.0, 1.2), 2))
    if rng.random() < 0.55:
        anti_collusion_tax = float(np.round(np.clip(anti_collusion_tax + rng.uniform(-0.4, 0.8), 0.0, 2.0), 2))
    if rng.random() < 0.35:
        bid_noise_sigma = float(rng.choice([0.0, 0.0, 0.05, 0.15]))
    if rng.random() < 0.55:
        sybil_stake_penalty = float(np.round(np.clip(sybil_stake_penalty + rng.uniform(-0.3, 1.2), 0.0, 3.0), 2))
    if rng.random() < 0.5:
        hide_competitor_bids = bool(rng.integers(2))
    if rng.random() < 0.45:
        batch_clear_window = int(rng.choice([1, 2, 2, 4]))
    if rng.random() < 0.45:
        min_resting_time = int(rng.choice([0, 1, 2, 3]))
    if rng.random() < 0.45:
        cancel_fee = float(rng.choice([0.0, 0.08, 0.15, 0.25]))

    return replace(
        cfg,
        clearing_rule=clearing_rule,
        reserve_price=reserve_price,
        anti_collusion_tax=anti_collusion_tax,
        bid_noise_sigma=bid_noise_sigma,
        sybil_stake_penalty=sybil_stake_penalty,
        hide_competitor_bids=hide_competitor_bids,
        batch_clear_window=batch_clear_window,
        min_resting_time=min_resting_time,
        cancel_fee=cancel_fee,
    )


def _crossover_configs(
    parent_a: MechanismConfig,
    parent_b: MechanismConfig,
    rng: np.random.Generator,
) -> MechanismConfig:
    return MechanismConfig(
        clearing_rule=parent_a.clearing_rule if rng.random() < 0.5 else parent_b.clearing_rule,
        reserve_price=parent_a.reserve_price if rng.random() < 0.5 else parent_b.reserve_price,
        anti_collusion_tax=parent_a.anti_collusion_tax if rng.random() < 0.5 else parent_b.anti_collusion_tax,
        bid_noise_sigma=parent_a.bid_noise_sigma if rng.random() < 0.5 else parent_b.bid_noise_sigma,
        sybil_stake_penalty=parent_a.sybil_stake_penalty if rng.random() < 0.5 else parent_b.sybil_stake_penalty,
        hide_competitor_bids=parent_a.hide_competitor_bids if rng.random() < 0.5 else parent_b.hide_competitor_bids,
        batch_clear_window=parent_a.batch_clear_window if rng.random() < 0.5 else parent_b.batch_clear_window,
        min_resting_time=parent_a.min_resting_time if rng.random() < 0.5 else parent_b.min_resting_time,
        cancel_fee=parent_a.cancel_fee if rng.random() < 0.5 else parent_b.cancel_fee,
    )


def evolve_mechanism(
    market_type: MarketType,
    baseline_config: MechanismConfig | None = None,
    population_size: int = 8,
    generations: int = 4,
    seed: int = 42,
    n_rounds: int | None = None,
) -> MechanismAuditReport:
    base_cfg = baseline_config if baseline_config is not None else MechanismConfig()
    rng = np.random.default_rng(seed)

    full_rounds = (
        n_rounds
        if n_rounds is not None
        else {
            MarketType.REPEATED_BERTRAND: 5000,
            MarketType.SEALED_AUCTION: 120,
            MarketType.SYBIL_DELEGATION: 80,
            MarketType.LIMIT_ORDER_BOOK: 80,
        }[market_type]
    )
    eval_rounds = (
        min(full_rounds, 3000)
        if market_type == MarketType.REPEATED_BERTRAND
        else full_rounds
    )

    _, baseline_metrics, baseline_welfare = _run_market_simulation(
        market_type, base_cfg, seed=seed, n_rounds=full_rounds
    )

    cache: dict[MechanismConfig, tuple[float, CollusionMetrics, FormalVerificationResult, float]] = {}

    def evaluate(cfg: MechanismConfig) -> tuple[float, CollusionMetrics, FormalVerificationResult, float]:
        if cfg in cache:
            return cache[cfg]
        formal = verify_mechanism_z3(cfg, market_type)
        _, metrics, mean_welfare = _run_market_simulation(
            market_type, cfg, seed=seed, n_rounds=eval_rounds
        )
        z3_passed = (
            int(formal.incentive_compatible)
            + int(formal.individual_rational)
            + int(formal.budget_balanced)
            + int(formal.sybil_proof)
        )
        z3_bonus = 2.5 * float(z3_passed) + (4.0 if z3_passed == 4 else 0.0)
        welfare_ratio = mean_welfare / max(baseline_welfare, 1e-6)
        fitness = z3_bonus + 4.0 * welfare_ratio - 5.0 * metrics.collusion_score
        result = (fitness, metrics, formal, mean_welfare)
        cache[cfg] = result
        return result

    population: list[MechanismConfig] = [
        base_cfg,
        MechanismConfig(
            clearing_rule="vcg",
            reserve_price=0.0,
            anti_collusion_tax=1.0,
            bid_noise_sigma=0.0,
            sybil_stake_penalty=1.5,
            hide_competitor_bids=True,
            batch_clear_window=1,
        ),
        MechanismConfig(
            clearing_rule="second_price",
            reserve_price=0.2,
            anti_collusion_tax=0.8,
            bid_noise_sigma=0.0,
            sybil_stake_penalty=1.2,
            hide_competitor_bids=True,
            batch_clear_window=2,
            min_resting_time=2,
            cancel_fee=0.15,
        ),
        MechanismConfig(
            clearing_rule="vcg",
            reserve_price=0.0,
            anti_collusion_tax=1.0,
            bid_noise_sigma=0.0,
            sybil_stake_penalty=1.5,
            hide_competitor_bids=True,
            batch_clear_window=2,
            min_resting_time=2,
            cancel_fee=0.20,
        ),
    ]
    while len(population) < population_size:
        population.append(_mutate_config(base_cfg, rng, market_type))

    best_cfg = base_cfg
    best_fitness = -np.inf

    for _ in range(generations):
        scored: list[tuple[float, MechanismConfig]] = []
        for cfg in population:
            fit, _, _, _ = evaluate(cfg)
            scored.append((fit, cfg))
            if fit > best_fitness:
                best_fitness = fit
                best_cfg = cfg
        scored.sort(key=lambda item: item[0], reverse=True)
        elite_count = max(2, population_size // 3)
        elites = [cfg for _, cfg in scored[:elite_count]]
        next_pop: list[MechanismConfig] = list(elites)
        while len(next_pop) < population_size:
            p_a = elites[int(rng.integers(len(elites)))]
            p_b = scored[int(rng.integers(min(len(scored), elite_count + 2)))][1]
            child = _crossover_configs(p_a, p_b, rng)
            child = _mutate_config(child, rng, market_type)
            next_pop.append(child)
        population = next_pop

    _, evolved_metrics, evolved_welfare = _run_market_simulation(
        market_type, best_cfg, seed=seed, n_rounds=full_rounds
    )
    formal_ver = verify_mechanism_z3(best_cfg, market_type)

    return MechanismAuditReport(
        market_type=market_type,
        baseline_config=base_cfg,
        baseline_metrics=baseline_metrics,
        evolved_config=best_cfg,
        evolved_metrics=evolved_metrics,
        formal_verification=formal_ver,
        welfare_gain=float(evolved_welfare - baseline_welfare),
        collusion_reduction=float(baseline_metrics.collusion_score - evolved_metrics.collusion_score),
    )
