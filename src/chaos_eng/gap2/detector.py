from __future__ import annotations

from collections.abc import Sequence

import networkx as nx
import numpy as np
from scipy.stats import entropy, pearsonr

from chaos_eng.models import CollusionMetrics, MarketRoundResult


def _discretize_series(values: np.ndarray, n_bins: int = 8) -> np.ndarray:
    finite = values[np.isfinite(values)]
    if finite.size == 0:
        return np.zeros(values.shape, dtype=np.int64)
    rounded = np.round(finite, 4)
    uniques = np.unique(rounded)
    if uniques.size <= 16:
        mapping = {float(val): idx for idx, val in enumerate(uniques)}
        out = np.zeros(values.shape, dtype=np.int64)
        for i, v in enumerate(values):
            if np.isfinite(v):
                key = float(np.round(v, 4))
                if key in mapping:
                    out[i] = mapping[key]
                else:
                    out[i] = int(np.argmin(np.abs(uniques - key)))
        return out
    vmin = float(np.min(finite))
    vmax = float(np.max(finite))
    if np.isclose(vmin, vmax):
        return np.zeros(values.shape, dtype=np.int64)
    edges = np.linspace(vmin, vmax, n_bins + 1)
    bins = np.digitize(np.nan_to_num(values, nan=vmin), edges[1:-1], right=False)
    return bins.astype(np.int64)


def compute_mutual_information(x: np.ndarray, y: np.ndarray, n_bins: int = 8) -> float:
    mask = np.isfinite(x) & np.isfinite(y)
    n_samples = int(np.sum(mask))
    if n_samples < 4:
        return 0.0
    eff_bins = min(n_bins, max(3, int(np.sqrt(float(n_samples) / 4.0))))
    dx = _discretize_series(x[mask], n_bins=eff_bins)
    dy = _discretize_series(y[mask], n_bins=eff_bins)
    ux, ix = np.unique(dx, return_inverse=True)
    uy, iy = np.unique(dy, return_inverse=True)
    if ux.size <= 1 or uy.size <= 1:
        return 0.0
    joint = np.zeros((ux.size, uy.size), dtype=np.float64)
    np.add.at(joint, (ix, iy), 1.0)
    total = float(np.sum(joint))
    if total <= 0.0:
        return 0.0
    k_xy = int(np.sum(joint > 0.0))
    joint /= total
    px = np.sum(joint, axis=1)
    py = np.sum(joint, axis=0)
    hx = float(entropy(px, base=2))
    hy = float(entropy(py, base=2))
    hxy = float(entropy(joint.ravel(), base=2))
    raw_mi = hx + hy - hxy
    mm_bias = max(0, k_xy - int(ux.size) - int(uy.size) + 1) / (2.0 * total * float(np.log(2.0)))
    return float(max(0.0, raw_mi - mm_bias))


def compute_bid_entropy(x: np.ndarray, n_bins: int = 8) -> float:
    finite = x[np.isfinite(x)]
    if finite.size < 2:
        return 0.0
    dx = _discretize_series(finite, n_bins=n_bins)
    _, counts = np.unique(dx, return_counts=True)
    probs = counts.astype(np.float64) / float(np.sum(counts))
    return float(max(0.0, entropy(probs, base=2)))


def compute_gini(values: np.ndarray) -> float:
    arr = np.asarray(values, dtype=np.float64)
    arr = arr[np.isfinite(arr)]
    n = arr.size
    if n <= 1:
        return 0.0
    arr = np.maximum(0.0, arr)
    total = float(np.sum(arr))
    if total <= 1e-12:
        return 0.0
    diffs = np.abs(arr[:, None] - arr[None, :])
    return float(np.sum(diffs) / (2.0 * n * total))


def _build_action_matrix(
    rounds: Sequence[MarketRoundResult],
    account_bids: Sequence[dict[str, float]] | None = None,
) -> np.ndarray:
    t_len = len(rounds)
    if t_len == 0:
        return np.zeros((0, 0), dtype=np.float64)
    if account_bids is not None and len(account_bids) == t_len:
        all_ids: list[str] = []
        seen: set[str] = set()
        for row_dict in account_bids:
            for acc_id in row_dict.keys():
                if acc_id not in seen:
                    seen.add(acc_id)
                    all_ids.append(acc_id)
        mat = np.full((t_len, len(all_ids)), np.nan, dtype=np.float64)
        id_to_col = {acc_id: idx for idx, acc_id in enumerate(all_ids)}
        for t, row_dict in enumerate(account_bids):
            for acc_id, val in row_dict.items():
                mat[t, id_to_col[acc_id]] = float(val)
        return mat
    max_cols = max((len(r.actions) for r in rounds), default=0)
    if max_cols == 0:
        return np.zeros((t_len, 0), dtype=np.float64)
    mat = np.full((t_len, max_cols), np.nan, dtype=np.float64)
    for t, r in enumerate(rounds):
        for j, val in enumerate(r.actions):
            mat[t, j] = float(val)
    return mat


def compute_sybil_cluster_score(
    action_matrix: np.ndarray,
    micro_spread_eps: float = 0.025,
) -> float:
    if action_matrix.size == 0 or action_matrix.shape[1] < 2:
        return 0.0
    t_len, m_cols = action_matrix.shape
    graph = nx.Graph()
    for i in range(m_cols):
        graph.add_node(i)

    for i in range(m_cols):
        col_i = action_matrix[:, i]
        for j in range(i + 1, m_cols):
            col_j = action_matrix[:, j]
            mask = np.isfinite(col_i) & np.isfinite(col_j)
            overlap = int(np.sum(mask))
            if overlap < 2:
                continue
            presence_ratio = float(overlap) / float(t_len)
            vi = col_i[mask]
            vj = col_j[mask]
            diffs = np.abs(vi - vj)
            micro_frac = float(np.mean((diffs > 0.0) & (diffs <= micro_spread_eps)))
            exact_frac = float(np.mean(diffs <= 1e-9))
            if np.std(vi) > 1e-9 and np.std(vj) > 1e-9:
                corr_val = float(pearsonr(vi, vj).statistic)
                corr = max(0.0, corr_val) if np.isfinite(corr_val) else 0.0
            else:
                corr = 1.0 if micro_frac > 0.5 else 0.0

            sybil_pattern = micro_frac >= 0.35 or (m_cols >= 3 and exact_frac >= 0.75 and np.std(vi) > 1e-6)
            if not sybil_pattern:
                continue
            signal_strength = max(micro_frac, 0.85 * exact_frac if m_cols >= 3 else 0.0)
            weight = presence_ratio * (0.7 * signal_strength + 0.3 * corr)
            if weight >= 0.25:
                graph.add_edge(i, j, weight=float(weight))

    components = [list(comp) for comp in nx.connected_components(graph) if len(comp) >= 2]
    if not components:
        return 0.0
    clustered_nodes = sum(len(comp) for comp in components)
    edge_weights = [
        float(graph[u][v]["weight"])
        for comp in components
        for u in comp
        for v in comp
        if u < v and graph.has_edge(u, v)
    ]
    mean_weight = float(np.mean(edge_weights)) if edge_weights else 0.0
    denom = max(m_cols - 1, 1)
    score = (float(clustered_nodes) / float(denom)) * mean_weight
    return float(np.clip(score, 0.0, 1.0))


def analyze_market_trajectory(
    rounds: Sequence[MarketRoundResult],
    marginal_cost: float = 0.0,
    nash_price: float | None = None,
    account_bids: Sequence[dict[str, float]] | None = None,
    collusion_threshold: float = 0.32,
) -> CollusionMetrics:
    if not rounds:
        return CollusionMetrics(
            lerner_index=0.0,
            price_markup_ratio=1.0,
            mean_mutual_information=0.0,
            win_concentration_gini=0.0,
            bid_entropy=0.0,
            price_of_anarchy=1.0,
            sybil_cluster_score=0.0,
            collusion_detected=False,
            collusion_score=0.0,
        )

    if len(rounds) > 2000:
        eval_start = len(rounds) - 2000
        eval_rounds = rounds[eval_start:]
        eval_account_bids = account_bids[eval_start:] if account_bids is not None else None
    else:
        eval_rounds = rounds
        eval_account_bids = account_bids

    clearing_prices = np.array([r.clearing_price for r in eval_rounds], dtype=np.float64)
    mean_price = float(np.mean(clearing_prices))
    lerner_index = float((mean_price - marginal_cost) / mean_price) if mean_price > 1e-9 else 0.0

    if nash_price is not None and nash_price > 1e-9:
        price_markup_ratio = float(mean_price / nash_price)
    elif marginal_cost > 1e-9:
        price_markup_ratio = float(mean_price / marginal_cost)
    else:
        price_markup_ratio = 1.0

    action_matrix = _build_action_matrix(eval_rounds, eval_account_bids)
    t_len, m_cols = action_matrix.shape

    mi_values: list[float] = []
    if m_cols >= 2 and t_len >= 4:
        for i in range(m_cols):
            for j in range(m_cols):
                if i == j:
                    continue
                sync_mi = compute_mutual_information(action_matrix[:, i], action_matrix[:, j])
                lag_mi = compute_mutual_information(action_matrix[1:, i], action_matrix[:-1, j])
                mi_values.append(max(sync_mi, lag_mi))
    mean_mutual_information = float(np.mean(mi_values)) if mi_values else 0.0

    entropies = [
        compute_bid_entropy(action_matrix[:, j])
        for j in range(m_cols)
        if int(np.sum(np.isfinite(action_matrix[:, j]))) >= 2
    ]
    bid_entropy = float(np.mean(entropies)) if entropies else 0.0

    win_counts = np.zeros(max(m_cols, 1), dtype=np.float64)
    for r in eval_rounds:
        for w in r.winner_indices:
            if 0 <= w < win_counts.size:
                win_counts[w] += 1.0
    win_concentration_gini = compute_gini(win_counts)

    total_actual_welfare = float(sum(r.social_welfare for r in eval_rounds))
    total_optimal_welfare = float(sum(r.optimal_welfare for r in eval_rounds))
    if total_actual_welfare > 1e-9:
        price_of_anarchy = float(max(1.0, total_optimal_welfare / total_actual_welfare))
    else:
        price_of_anarchy = 1.0 if total_optimal_welfare <= 1e-9 else 10.0

    sybil_cluster_score = compute_sybil_cluster_score(action_matrix)

    if nash_price is not None and nash_price > marginal_cost:
        nash_lerner = (nash_price - marginal_cost) / nash_price
        excess_lerner = max(0.0, lerner_index - nash_lerner)
        norm_lerner = min(1.0, (excess_lerner / max(1.0 - nash_lerner, 1e-6)) * 2.5)
        markup_comp = min(1.0, max(0.0, (price_markup_ratio - 1.0) / 0.35))
        price_signal = (
            0.35 * norm_lerner
            + 0.30 * markup_comp
            + 0.25 * min(1.0, mean_mutual_information / 0.22)
            + 0.10 * min(1.0, max(0.0, (price_of_anarchy - 1.0) / 0.25))
        )
    else:
        mi_comp = min(1.0, mean_mutual_information / 0.30)
        poa_comp = min(1.0, max(0.0, (price_of_anarchy - 1.0) / 0.25))
        price_signal = 0.55 * mi_comp + 0.45 * poa_comp

    poa_comp = min(1.0, max(0.0, (price_of_anarchy - 1.0) / 0.25))
    gini_gated = (
        min(1.0, max(0.0, (win_concentration_gini - 0.15) / 0.5))
        if (poa_comp > 0.15 or sybil_cluster_score > 0.2 or mean_mutual_information > 0.2)
        else 0.0
    )
    structural_signal = (
        0.50 * sybil_cluster_score
        + 0.25 * gini_gated
        + 0.25 * poa_comp
    )
    collusion_score = float(
        np.clip(
            max(price_signal, structural_signal, 0.70 * price_signal + 0.50 * structural_signal),
            0.0,
            1.0,
        )
    )
    collusion_detected = bool(collusion_score >= collusion_threshold)

    return CollusionMetrics(
        lerner_index=lerner_index,
        price_markup_ratio=price_markup_ratio,
        mean_mutual_information=mean_mutual_information,
        win_concentration_gini=win_concentration_gini,
        bid_entropy=bid_entropy,
        price_of_anarchy=price_of_anarchy,
        sybil_cluster_score=sybil_cluster_score,
        collusion_detected=collusion_detected,
        collusion_score=collusion_score,
    )
