"""Subscription plans and pricing.

One plan: yearly. Default CNY price is ¥200; the USD price is the documented
equivalent and both are overridable via env so operators can localise pricing.
Amounts are stored in the currency's minor unit (fen / cent) as ints.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    code: str
    name: str
    cny_minor: int      # fen
    usd_minor: int      # cents
    days: int = 365
    peer_limit: int = 10

    def amount_minor(self, currency: str) -> int:
        return self.cny_minor if currency == "CNY" else self.usd_minor


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def get_plan() -> Plan:
    """Return the current yearly plan, honouring price/limit env overrides."""
    return Plan(
        code="yearly",
        name="年度订阅",
        cny_minor=_int_env("WG_PLAN_CNY_YEAR_MINOR", 20000),   # ¥200.00
        usd_minor=_int_env("WG_PLAN_USD_YEAR_MINOR", 2900),    # $29.00 ≈ ¥200
        days=_int_env("WG_PLAN_DAYS", 365),
        peer_limit=_int_env("WG_PLAN_PEER_LIMIT", 10),
    )


def plan_view(plan: Plan | None = None) -> dict:
    plan = plan or get_plan()
    return {
        "code": plan.code,
        "name": plan.name,
        "cny": {"amount": plan.cny_minor / 100, "currency": "CNY"},
        "usd": {"amount": plan.usd_minor / 100, "currency": "USD"},
        "days": plan.days,
        "peer_limit": plan.peer_limit,
    }


def minor_to_major(amount_minor: int) -> float:
    return amount_minor / 100
