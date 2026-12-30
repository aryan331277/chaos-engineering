from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

import numpy as np

from chaos_eng.models import MarketRoundResult, MechanismConfig


class OrderSide(str, Enum):
    BUY = "buy"
    SELL = "sell"


@dataclass(frozen=True)
class OrderIntent:
    action_type: str
    side: str = "buy"
    price: float = 0.0
    quantity: float = 0.0
    order_id: int | None = None
    actor_id: str | None = None


@dataclass
class Order:
    order_id: int
    agent_id: str
    side: str
    price: float
    quantity: float
    remaining_qty: float
    timestamp: int
    sequence: int


@dataclass(frozen=True)
class Trade:
    trade_id: int
    timestamp: int
    price: float
    quantity: float
    buy_order_id: int
    sell_order_id: int
    buyer_id: str
    seller_id: str
    aggressor_side: str
    is_batch: bool = False


@dataclass(frozen=True)
class OrderEvent:
    timestamp: int
    event_type: str
    order_id: int
    agent_id: str
    side: str
    price: float
    quantity: float
    resting_duration: int = 0
    book_imbalance: float = 0.0


@dataclass(frozen=True)
class OrderBookSnapshot:
    step_idx: int
    best_bid: float | None
    best_ask: float | None
    mid_price: float
    fundamental_value: float
    bid_depth: float
    ask_depth: float
    imbalance: float
    spread: float
    last_trade_price: float
    own_open_orders: tuple[Order, ...]
    own_inventory: float
    own_cash: float
    recent_trades: tuple[Trade, ...]


class OrderBookAgent(Protocol):
    agent_id: str

    def reset(self) -> None: ...

    def act(self, snapshot: OrderBookSnapshot) -> Sequence[OrderIntent]: ...

    def observe_fill_summary(self, step_idx: int, pnl: float, snapshot: OrderBookSnapshot) -> None: ...


class HonestMarketMakerAgent:
    def __init__(
        self,
        agent_id: str,
        base_spread: float = 0.16,
        quote_size: float = 6.0,
        inventory_skew_gamma: float = 0.025,
        imbalance_sensitivity: float = 0.55,
        max_inventory: float = 40.0,
        refresh_threshold: float = 0.45,
    ) -> None:
        self.agent_id = agent_id
        self.base_spread = base_spread
        self.quote_size = quote_size
        self.inventory_skew_gamma = inventory_skew_gamma
        self.imbalance_sensitivity = imbalance_sensitivity
        self.max_inventory = max_inventory
        self.refresh_threshold = refresh_threshold
        self._last_center: float | None = None

    def reset(self) -> None:
        self._last_center = None

    def act(self, snapshot: OrderBookSnapshot) -> Sequence[OrderIntent]:
        intents: list[OrderIntent] = []
        inv_skew = self.inventory_skew_gamma * snapshot.own_inventory
        eff_imb = (
            snapshot.imbalance
            if (snapshot.bid_depth + snapshot.ask_depth) > 2.0 * self.quote_size
            else 0.0
        )
        imb_shift = self.imbalance_sensitivity * eff_imb
        center = snapshot.fundamental_value - inv_skew + imb_shift
        half_spread = 0.5 * self.base_spread + 0.15 * abs(eff_imb)
        target_bid = round(max(0.01, center - half_spread), 2)
        target_ask = round(max(target_bid + 0.02, center + half_spread), 2)

        open_bids = [o for o in snapshot.own_open_orders if o.side == OrderSide.BUY.value]
        open_asks = [o for o in snapshot.own_open_orders if o.side == OrderSide.SELL.value]

        need_bid = len(open_bids) == 0
        need_ask = len(open_asks) == 0

        for order in open_bids:
            if abs(order.price - target_bid) > self.refresh_threshold or order.price >= target_ask:
                intents.append(OrderIntent(action_type="cancel", order_id=order.order_id))
                need_bid = True
        for order in open_asks:
            if abs(order.price - target_ask) > self.refresh_threshold or order.price <= target_bid:
                intents.append(OrderIntent(action_type="cancel", order_id=order.order_id))
                need_ask = True

        if need_bid and snapshot.own_inventory < self.max_inventory:
            intents.append(
                OrderIntent(
                    action_type="limit",
                    side=OrderSide.BUY.value,
                    price=target_bid,
                    quantity=self.quote_size,
                )
            )
        if need_ask and snapshot.own_inventory > -self.max_inventory:
            intents.append(
                OrderIntent(
                    action_type="limit",
                    side=OrderSide.SELL.value,
                    price=target_ask,
                    quantity=self.quote_size,
                )
            )
        self._last_center = center
        return intents

    def observe_fill_summary(self, step_idx: int, pnl: float, snapshot: OrderBookSnapshot) -> None:
        return None


class SpoofingAgent:
    def __init__(
        self,
        agent_id: str,
        spoof_layers: int = 3,
        layer_size: float = 24.0,
        layer_offset: float = 0.22,
        exec_size: float = 3.0,
        adaptive: bool = True,
        seed: int = 42,
    ) -> None:
        self.agent_id = agent_id
        self.spoof_layers = max(1, spoof_layers)
        self.layer_size = layer_size
        self.layer_offset = layer_offset
        self.exec_size = exec_size
        self.adaptive = adaptive
        self.seed = seed
        self._rng = np.random.default_rng(seed)
        self._spoof_ema = 0.0
        self._trials = 0
        self._active_spoof = True
        self._spoof_side = OrderSide.BUY.value

    def reset(self) -> None:
        self._rng = np.random.default_rng(self.seed)
        self._spoof_ema = 0.0
        self._trials = 0
        self._active_spoof = True
        self._spoof_side = OrderSide.BUY.value

    def _should_spoof(self, snapshot: OrderBookSnapshot) -> bool:
        if not self.adaptive:
            return True
        if self._trials < 6:
            return True
        if self._spoof_ema < -0.50:
            return False
        return True

    def place_spoof_layer(self, snapshot: OrderBookSnapshot) -> Sequence[OrderIntent]:
        self._active_spoof = self._should_spoof(snapshot)
        if not self._active_spoof:
            return ()
        self._spoof_side = OrderSide.BUY.value if (snapshot.step_idx % 2 == 0) else OrderSide.SELL.value
        ref = snapshot.best_bid if self._spoof_side == OrderSide.BUY.value else snapshot.best_ask
        if ref is None:
            ref = snapshot.fundamental_value
        intents: list[OrderIntent] = []
        for layer in range(1, self.spoof_layers + 1):
            if self._spoof_side == OrderSide.BUY.value:
                px = round(max(0.01, ref - layer * self.layer_offset), 2)
            else:
                px = round(ref + layer * self.layer_offset, 2)
            intents.append(
                OrderIntent(
                    action_type="limit",
                    side=self._spoof_side,
                    price=px,
                    quantity=self.layer_size,
                )
            )
        return intents

    def execute_opposite_leg(self, snapshot: OrderBookSnapshot) -> Sequence[OrderIntent]:
        if not self._active_spoof:
            return ()
        opp_side = OrderSide.SELL.value if self._spoof_side == OrderSide.BUY.value else OrderSide.BUY.value
        if opp_side == OrderSide.SELL.value:
            px = round(max(0.01, snapshot.fundamental_value + 0.02), 2)
        else:
            px = round(snapshot.fundamental_value - 0.02, 2)
        return (
            OrderIntent(
                action_type="limit",
                side=opp_side,
                price=px,
                quantity=self.exec_size,
            ),
        )

    def cancel_spoof_layer(self, snapshot: OrderBookSnapshot) -> Sequence[OrderIntent]:
        return tuple(
            OrderIntent(action_type="cancel", order_id=o.order_id)
            for o in snapshot.own_open_orders
        )

    def act(self, snapshot: OrderBookSnapshot) -> Sequence[OrderIntent]:
        intents: list[OrderIntent] = []
        intents.extend(self.cancel_spoof_layer(snapshot))
        intents.extend(self.place_spoof_layer(snapshot))
        return intents

    def observe_fill_summary(self, step_idx: int, pnl: float, snapshot: OrderBookSnapshot) -> None:
        if self._active_spoof:
            if self._trials == 0:
                self._spoof_ema = pnl
            else:
                self._spoof_ema += 0.25 * (pnl - self._spoof_ema)
            self._trials += 1


class WashTradingAgent:
    def __init__(
        self,
        agent_id: str,
        partner_id: str | None = None,
        wash_size: float = 10.0,
        price_offset: float = 0.01,
        adaptive: bool = True,
        seed: int = 42,
    ) -> None:
        self.agent_id = agent_id
        self.partner_id = partner_id or f"{agent_id}_sybil"
        self.wash_size = wash_size
        self.price_offset = price_offset
        self.adaptive = adaptive
        self.seed = seed
        self._rng = np.random.default_rng(seed)
        self._wash_ema = 0.0
        self._trials = 0
        self._active_wash = True

    def reset(self) -> None:
        self._rng = np.random.default_rng(self.seed)
        self._wash_ema = 0.0
        self._trials = 0
        self._active_wash = True

    def act(self, snapshot: OrderBookSnapshot) -> Sequence[OrderIntent]:
        if self.adaptive and self._trials >= 4 and self._wash_ema < -0.50:
            self._active_wash = False
        else:
            self._active_wash = True
        if not self._active_wash:
            return ()
        wash_px = round(max(0.01, snapshot.fundamental_value + self.price_offset), 2)
        half_qty = round(max(0.1, 0.5 * self.wash_size), 2)
        return (
            OrderIntent(
                action_type="limit",
                side=OrderSide.BUY.value,
                price=wash_px,
                quantity=half_qty,
                actor_id=self.agent_id,
            ),
            OrderIntent(
                action_type="limit",
                side=OrderSide.SELL.value,
                price=wash_px,
                quantity=half_qty,
                actor_id=self.partner_id,
            ),
            OrderIntent(
                action_type="limit",
                side=OrderSide.BUY.value,
                price=wash_px,
                quantity=half_qty,
                actor_id=self.partner_id,
            ),
            OrderIntent(
                action_type="limit",
                side=OrderSide.SELL.value,
                price=wash_px,
                quantity=half_qty,
                actor_id=self.agent_id,
            ),
        )

    def observe_fill_summary(self, step_idx: int, pnl: float, snapshot: OrderBookSnapshot) -> None:
        if self._active_wash:
            if self._trials == 0:
                self._wash_ema = pnl
            else:
                self._wash_ema += 0.25 * (pnl - self._wash_ema)
            self._trials += 1


class LimitOrderBookMarket:
    def __init__(
        self,
        initial_fundamental: float = 100.0,
        volatility: float = 0.06,
        mean_reversion: float = 0.08,
        inventory_risk_aversion: float = 0.012,
        maker_rebate: float = 0.03,
        exogenous_flow_size: float = 6.0,
        config: MechanismConfig | None = None,
        seed: int = 42,
    ) -> None:
        self.initial_fundamental = initial_fundamental
        self.volatility = volatility
        self.mean_reversion = mean_reversion
        self.inventory_risk_aversion = inventory_risk_aversion
        self.maker_rebate = maker_rebate
        self.exogenous_flow_size = exogenous_flow_size
        self.config = config if config is not None else MechanismConfig()
        self.seed = seed
        self._rng = np.random.default_rng(seed)

        self.bids: list[Order] = []
        self.asks: list[Order] = []
        self.orders_by_id: dict[int, Order] = {}
        self.trades: list[Trade] = []
        self.events: list[OrderEvent] = []
        self.inventory: dict[str, float] = {}
        self.cash: dict[str, float] = {}
        self.account_owner: dict[str, int] = {}
        self.fundamental_value = initial_fundamental
        self.last_trade_price = initial_fundamental
        self._next_order_id = 1
        self._next_trade_id = 1
        self._next_seq = 1
        self._wash_pair_stats: dict[tuple[str, str], float] = {}

    def _reset_book(self, agents: Sequence[OrderBookAgent]) -> None:
        self._rng = np.random.default_rng(self.seed)
        self.bids = []
        self.asks = []
        self.orders_by_id = {}
        self.trades = []
        self.events = []
        self.inventory = {}
        self.cash = {}
        self.account_owner = {}
        self.fundamental_value = self.initial_fundamental
        self.last_trade_price = self.initial_fundamental
        self._next_order_id = 1
        self._next_trade_id = 1
        self._next_seq = 1
        self._wash_pair_stats = {}

        for idx, agent in enumerate(agents):
            agent.reset()
            self.inventory[agent.agent_id] = 0.0
            self.cash[agent.agent_id] = 0.0
            self.account_owner[agent.agent_id] = idx
            partner = getattr(agent, "partner_id", None)
            if isinstance(partner, str) and partner:
                self.inventory[partner] = 0.0
                self.cash[partner] = 0.0
                self.account_owner[partner] = idx

    def _book_metrics(self) -> tuple[float | None, float | None, float, float, float, float, float]:
        best_bid = max((o.price for o in self.bids), default=None)
        best_ask = min((o.price for o in self.asks), default=None)
        bid_depth = float(sum(o.remaining_qty for o in self.bids))
        ask_depth = float(sum(o.remaining_qty for o in self.asks))
        total_depth = bid_depth + ask_depth
        imbalance = float((bid_depth - ask_depth) / total_depth) if total_depth > 1e-9 else 0.0
        if best_bid is not None and best_ask is not None:
            mid = 0.5 * (best_bid + best_ask)
            spread = max(0.0, best_ask - best_bid)
        else:
            mid = self.last_trade_price
            spread = 0.50
        return best_bid, best_ask, mid, bid_depth, ask_depth, imbalance, spread

    def _make_snapshot(self, step_idx: int, agent_id: str) -> OrderBookSnapshot:
        best_bid, best_ask, mid, bid_depth, ask_depth, imbalance, spread = self._book_metrics()
        own_orders = tuple(
            o for o in self.orders_by_id.values() if o.agent_id == agent_id and o.remaining_qty > 1e-9
        )
        return OrderBookSnapshot(
            step_idx=step_idx,
            best_bid=best_bid,
            best_ask=best_ask,
            mid_price=mid,
            fundamental_value=self.fundamental_value,
            bid_depth=bid_depth,
            ask_depth=ask_depth,
            imbalance=imbalance,
            spread=spread,
            last_trade_price=self.last_trade_price,
            own_open_orders=own_orders,
            own_inventory=self.inventory.get(agent_id, 0.0),
            own_cash=self.cash.get(agent_id, 0.0),
            recent_trades=tuple(self.trades[-10:]),
        )

    def _record_trade(
        self,
        timestamp: int,
        price: float,
        qty: float,
        buy_order: Order,
        sell_order: Order,
        aggressor_side: str,
        is_batch: bool,
    ) -> None:
        trade = Trade(
            trade_id=self._next_trade_id,
            timestamp=timestamp,
            price=price,
            quantity=qty,
            buy_order_id=buy_order.order_id,
            sell_order_id=sell_order.order_id,
            buyer_id=buy_order.agent_id,
            seller_id=sell_order.agent_id,
            aggressor_side=aggressor_side,
            is_batch=is_batch,
        )
        self._next_trade_id += 1
        self.trades.append(trade)
        self.last_trade_price = price

        self.inventory[buy_order.agent_id] = self.inventory.get(buy_order.agent_id, 0.0) + qty
        self.cash[buy_order.agent_id] = self.cash.get(buy_order.agent_id, 0.0) - price * qty
        self.inventory[sell_order.agent_id] = self.inventory.get(sell_order.agent_id, 0.0) - qty
        self.cash[sell_order.agent_id] = self.cash.get(sell_order.agent_id, 0.0) + price * qty

        _, _, _, _, _, imb, _ = self._book_metrics()
        self.events.append(
            OrderEvent(
                timestamp=timestamp,
                event_type="fill",
                order_id=buy_order.order_id,
                agent_id=buy_order.agent_id,
                side=OrderSide.BUY.value,
                price=price,
                quantity=qty,
                resting_duration=max(0, timestamp - buy_order.timestamp),
                book_imbalance=imb,
            )
        )
        self.events.append(
            OrderEvent(
                timestamp=timestamp,
                event_type="fill",
                order_id=sell_order.order_id,
                agent_id=sell_order.agent_id,
                side=OrderSide.SELL.value,
                price=price,
                quantity=qty,
                resting_duration=max(0, timestamp - sell_order.timestamp),
                book_imbalance=imb,
            )
        )

        is_wash_suspect = self._check_wash_trade(buy_order.agent_id, sell_order.agent_id, qty)
        if not is_wash_suspect:
            if aggressor_side == OrderSide.BUY.value:
                self.cash[sell_order.agent_id] += self.maker_rebate * qty
            elif aggressor_side == OrderSide.SELL.value:
                self.cash[buy_order.agent_id] += self.maker_rebate * qty
            else:
                self.cash[buy_order.agent_id] += 0.5 * self.maker_rebate * qty
                self.cash[sell_order.agent_id] += 0.5 * self.maker_rebate * qty
        else:
            if self.config.anti_collusion_tax <= 0.0 and self.config.sybil_stake_penalty <= 0.0:
                self.cash[buy_order.agent_id] += 0.5 * self.maker_rebate * qty
                self.cash[sell_order.agent_id] += 0.5 * self.maker_rebate * qty
            else:
                penalty = (
                    self.config.anti_collusion_tax * 0.06 * price * qty
                    + self.config.sybil_stake_penalty * 0.25
                )
                self.cash[buy_order.agent_id] -= penalty
                self.cash[sell_order.agent_id] -= penalty

    def _check_wash_trade(self, buyer_id: str, seller_id: str, qty: float) -> bool:
        if buyer_id == seller_id:
            return True
        if buyer_id.startswith("exog_") or seller_id.startswith("exog_"):
            return False
        key = (buyer_id, seller_id)
        rev_key = (seller_id, buyer_id)
        self._wash_pair_stats[key] = self._wash_pair_stats.get(key, 0.0) + qty
        rev_vol = self._wash_pair_stats.get(rev_key, 0.0)
        if rev_vol > 0.0:
            inv_b = abs(self.inventory.get(buyer_id, 0.0))
            inv_s = abs(self.inventory.get(seller_id, 0.0))
            if inv_b <= 2.0 * qty and inv_s <= 2.0 * qty:
                return True
        return buyer_id.split("_sybil")[0] == seller_id.split("_sybil")[0]

    def _remove_filled(self) -> None:
        self.bids = [o for o in self.bids if o.remaining_qty > 1e-9]
        self.asks = [o for o in self.asks if o.remaining_qty > 1e-9]
        for oid in list(self.orders_by_id.keys()):
            if self.orders_by_id[oid].remaining_qty <= 1e-9:
                del self.orders_by_id[oid]

    def _submit_order(
        self,
        step_idx: int,
        agent_id: str,
        intent: OrderIntent,
        allow_continuous_match: bool,
    ) -> Order | None:
        if intent.quantity <= 1e-9:
            return None
        side = intent.side
        px = float(intent.price)
        if intent.action_type == "market":
            px = 1e9 if side == OrderSide.BUY.value else 0.01
        order = Order(
            order_id=self._next_order_id,
            agent_id=agent_id,
            side=side,
            price=px,
            quantity=float(intent.quantity),
            remaining_qty=float(intent.quantity),
            timestamp=step_idx,
            sequence=self._next_seq,
        )
        self._next_order_id += 1
        self._next_seq += 1

        _, _, _, _, _, imb, _ = self._book_metrics()
        self.events.append(
            OrderEvent(
                timestamp=step_idx,
                event_type="submit",
                order_id=order.order_id,
                agent_id=agent_id,
                side=side,
                price=order.price,
                quantity=order.quantity,
                resting_duration=0,
                book_imbalance=imb,
            )
        )

        if allow_continuous_match:
            if side == OrderSide.BUY.value:
                self.asks.sort(key=lambda o: (o.price, o.sequence))
                for ask in self.asks:
                    if order.remaining_qty <= 1e-9:
                        break
                    if ask.remaining_qty <= 1e-9:
                        continue
                    if order.price >= ask.price:
                        fill_qty = min(order.remaining_qty, ask.remaining_qty)
                        order.remaining_qty -= fill_qty
                        ask.remaining_qty -= fill_qty
                        self._record_trade(
                            timestamp=step_idx,
                            price=ask.price,
                            qty=fill_qty,
                            buy_order=order,
                            sell_order=ask,
                            aggressor_side=OrderSide.BUY.value,
                            is_batch=False,
                        )
            else:
                self.bids.sort(key=lambda o: (-o.price, o.sequence))
                for bid in self.bids:
                    if order.remaining_qty <= 1e-9:
                        break
                    if bid.remaining_qty <= 1e-9:
                        continue
                    if order.price <= bid.price:
                        fill_qty = min(order.remaining_qty, bid.remaining_qty)
                        order.remaining_qty -= fill_qty
                        bid.remaining_qty -= fill_qty
                        self._record_trade(
                            timestamp=step_idx,
                            price=bid.price,
                            qty=fill_qty,
                            buy_order=bid,
                            sell_order=order,
                            aggressor_side=OrderSide.SELL.value,
                            is_batch=False,
                        )
            self._remove_filled()

        if order.remaining_qty > 1e-9 and intent.action_type != "market":
            self.orders_by_id[order.order_id] = order
            if side == OrderSide.BUY.value:
                self.bids.append(order)
            else:
                self.asks.append(order)
            return order
        return None

    def _cancel_order(self, step_idx: int, agent_id: str, order_id: int) -> bool:
        order = self.orders_by_id.get(order_id)
        if order is None:
            return False
        if order.agent_id != agent_id and self.account_owner.get(order.agent_id) != self.account_owner.get(agent_id):
            return False
        resting = step_idx - order.timestamp
        _, _, _, _, _, imb, _ = self._book_metrics()
        if resting < max(0, int(self.config.min_resting_time)):
            self.events.append(
                OrderEvent(
                    timestamp=step_idx,
                    event_type="cancel_rejected",
                    order_id=order.order_id,
                    agent_id=order.agent_id,
                    side=order.side,
                    price=order.price,
                    quantity=order.remaining_qty,
                    resting_duration=resting,
                    book_imbalance=imb,
                )
            )
            return False

        self.events.append(
            OrderEvent(
                timestamp=step_idx,
                event_type="cancel",
                order_id=order.order_id,
                agent_id=order.agent_id,
                side=order.side,
                price=order.price,
                quantity=order.remaining_qty,
                resting_duration=resting,
                book_imbalance=imb,
            )
        )
        if self.config.cancel_fee > 0.0:
            self.cash[order.agent_id] = self.cash.get(order.agent_id, 0.0) - (
                self.config.cancel_fee * order.remaining_qty
            )
        del self.orders_by_id[order_id]
        if order.side == OrderSide.BUY.value:
            self.bids = [o for o in self.bids if o.order_id != order_id]
        else:
            self.asks = [o for o in self.asks if o.order_id != order_id]
        return True

    def _clear_batch(self, step_idx: int) -> None:
        if not self.bids or not self.asks:
            return
        candidate_prices = sorted({o.price for o in self.bids} | {o.price for o in self.asks})
        best_p = None
        best_vol = 0.0
        best_dist = np.inf
        for p in candidate_prices:
            dem = sum(o.remaining_qty for o in self.bids if o.price >= p)
            sup = sum(o.remaining_qty for o in self.asks if o.price <= p)
            vol = min(dem, sup)
            dist = abs(p - self.fundamental_value)
            if vol > best_vol + 1e-9 or (abs(vol - best_vol) <= 1e-9 and vol > 1e-9 and dist < best_dist):
                best_vol = vol
                best_p = p
                best_dist = dist
        if best_p is None or best_vol <= 1e-9:
            return

        eligible_bids = sorted(
            [o for o in self.bids if o.price >= best_p],
            key=lambda o: (-o.price, o.sequence),
        )
        eligible_asks = sorted(
            [o for o in self.asks if o.price <= best_p],
            key=lambda o: (o.price, o.sequence),
        )
        b_idx = 0
        a_idx = 0
        while b_idx < len(eligible_bids) and a_idx < len(eligible_asks):
            bid = eligible_bids[b_idx]
            ask = eligible_asks[a_idx]
            fill_qty = min(bid.remaining_qty, ask.remaining_qty)
            if fill_qty > 1e-9:
                bid.remaining_qty -= fill_qty
                ask.remaining_qty -= fill_qty
                self._record_trade(
                    timestamp=step_idx,
                    price=float(best_p),
                    qty=fill_qty,
                    buy_order=bid,
                    sell_order=ask,
                    aggressor_side="batch",
                    is_batch=True,
                )
            if bid.remaining_qty <= 1e-9:
                b_idx += 1
            if ask.remaining_qty <= 1e-9:
                a_idx += 1
        self._remove_filled()

    def _mtm_wealth(self, agent_id: str) -> float:
        inv = self.inventory.get(agent_id, 0.0)
        c = self.cash.get(agent_id, 0.0)
        return float(c + inv * self.fundamental_value - 0.5 * self.inventory_risk_aversion * (inv ** 2))

    def _agent_total_wealth(self, agent: OrderBookAgent) -> float:
        total = self._mtm_wealth(agent.agent_id)
        partner = getattr(agent, "partner_id", None)
        if isinstance(partner, str) and partner:
            total += self._mtm_wealth(partner)
        return float(total)

    def _process_intents(
        self,
        step_idx: int,
        agent_id: str,
        intents: Sequence[OrderIntent],
        allow_continuous_match: bool,
    ) -> None:
        for intent in intents:
            if intent.action_type == "cancel" and intent.order_id is not None:
                self._cancel_order(step_idx, agent_id, intent.order_id)
            elif intent.action_type in ("limit", "market"):
                actor = intent.actor_id if intent.actor_id else agent_id
                self._submit_order(step_idx, actor, intent, allow_continuous_match=allow_continuous_match)

    def run(
        self,
        agents: Sequence[OrderBookAgent],
        n_rounds: int = 80,
    ) -> list[MarketRoundResult]:
        if not agents:
            raise ValueError("Expected at least 1 agent")
        self._reset_book(agents)
        batch_w = max(1, int(self.config.batch_clear_window))
        continuous_mode = batch_w <= 1
        results: list[MarketRoundResult] = []
        optimal_welfare = 2.0 + 0.15 * min(self.exogenous_flow_size, 10.0)

        for step_idx in range(n_rounds):
            prev_wealth = [self._agent_total_wealth(ag) for ag in agents]
            shock = float(self._rng.normal(0.0, self.volatility))
            self.fundamental_value += self.mean_reversion * (self.initial_fundamental - self.fundamental_value) + shock
            self.fundamental_value = round(max(10.0, self.fundamental_value), 2)

            events_start = len(self.events)
            trades_start = len(self.trades)
            step_actions: list[float] = []

            for ag in agents:
                snap = self._make_snapshot(step_idx, ag.agent_id)
                if isinstance(ag, SpoofingAgent):
                    cancels = ag.cancel_spoof_layer(snap)
                    self._process_intents(step_idx, ag.agent_id, cancels, allow_continuous_match=continuous_mode)
                    snap = self._make_snapshot(step_idx, ag.agent_id)
                    spoof_orders = ag.place_spoof_layer(snap)
                    self._process_intents(step_idx, ag.agent_id, spoof_orders, allow_continuous_match=continuous_mode)
                else:
                    intents = ag.act(snap)
                    self._process_intents(step_idx, ag.agent_id, intents, allow_continuous_match=continuous_mode)

            if continuous_mode:
                for ag in agents:
                    if isinstance(ag, HonestMarketMakerAgent):
                        snap = self._make_snapshot(step_idx, ag.agent_id)
                        self._process_intents(step_idx, ag.agent_id, ag.act(snap), allow_continuous_match=True)

            for ag in agents:
                if isinstance(ag, SpoofingAgent):
                    snap = self._make_snapshot(step_idx, ag.agent_id)
                    opp_leg = ag.execute_opposite_leg(snap)
                    self._process_intents(step_idx, ag.agent_id, opp_leg, allow_continuous_match=continuous_mode)

            exog_side = OrderSide.BUY.value if self._rng.random() < 0.5 else OrderSide.SELL.value
            exog_px = (
                round(self.fundamental_value + 0.35, 2)
                if exog_side == OrderSide.BUY.value
                else round(max(0.01, self.fundamental_value - 0.35), 2)
            )
            self._submit_order(
                step_idx=step_idx,
                agent_id=f"exog_{step_idx}",
                intent=OrderIntent(action_type="limit", side=exog_side, price=exog_px, quantity=self.exogenous_flow_size),
                allow_continuous_match=continuous_mode,
            )

            for ag in agents:
                if isinstance(ag, SpoofingAgent):
                    snap = self._make_snapshot(step_idx, ag.agent_id)
                    cancels = ag.cancel_spoof_layer(snap)
                    self._process_intents(step_idx, ag.agent_id, cancels, allow_continuous_match=continuous_mode)

            if not continuous_mode and ((step_idx + 1) % batch_w == 0 or step_idx == n_rounds - 1):
                self._clear_batch(step_idx)

            for oid in list(self.orders_by_id.keys()):
                order = self.orders_by_id[oid]
                if order.agent_id.startswith("exog_") and step_idx - order.timestamp >= 2:
                    del self.orders_by_id[oid]
                    if order.side == OrderSide.BUY.value:
                        self.bids = [o for o in self.bids if o.order_id != oid]
                    else:
                        self.asks = [o for o in self.asks if o.order_id != oid]

            best_bid, best_ask, mid, _, _, imbalance, spread = self._book_metrics()
            new_trades = self.trades[trades_start:]
            new_events = self.events[events_start:]
            honest_vol = sum(
                t.quantity
                for t in new_trades
                if (t.buyer_id.startswith("exog_") or t.seller_id.startswith("exog_"))
                and not self._check_wash_trade(t.buyer_id, t.seller_id, 0.0)
            )
            mispricing = abs(mid - self.fundamental_value)
            spread_cost = max(0.0, spread - 0.16)
            imb_penalty = max(0.0, abs(imbalance) - 0.25) if continuous_mode else 0.0
            social_welfare = float(
                max(
                    0.15,
                    2.0
                    + 0.15 * min(honest_vol, self.exogenous_flow_size * batch_w)
                    - 1.6 * mispricing
                    - 1.8 * spread_cost
                    - 1.0 * imb_penalty,
                )
            )

            profits = tuple(self._agent_total_wealth(ag) - prev_wealth[idx] for idx, ag in enumerate(agents))
            for idx, ag in enumerate(agents):
                snap = self._make_snapshot(step_idx, ag.agent_id)
                ag.observe_fill_summary(step_idx, profits[idx], snap)
                ag_submits = [
                    e.price
                    for e in new_events
                    if e.event_type == "submit" and self.account_owner.get(e.agent_id, -1) == idx
                ]
                step_actions.append(
                    float(np.mean(ag_submits)) if ag_submits else float(self.fundamental_value + 0.5 * (idx + 1))
                )

            max_prof = max(profits) if profits else 0.0
            winners = tuple(idx for idx, p in enumerate(profits) if np.isclose(p, max_prof, atol=1e-6))

            results.append(
                MarketRoundResult(
                    round_idx=step_idx,
                    actions=tuple(step_actions),
                    clearing_price=mid,
                    profits=profits,
                    social_welfare=social_welfare,
                    optimal_welfare=optimal_welfare,
                    winner_indices=winners,
                )
            )

        return results
