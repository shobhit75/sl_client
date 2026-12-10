"""Deterministic sales metrics.

Port of the FastAPI intelligence service (`POST /v1/sales/summary`) from
ClientSphere. Same formulas, same assumptions, no network hop.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping

ASSUMPTIONS = [
    "Weighted forecast is opportunity amount multiplied by the supplied probability.",
    "Lead qualification rate uses qualified leads divided by leads created in the same reporting window.",
    "Sales velocity is the supplied average cycle duration; this endpoint does not infer missing dates.",
]


@dataclass(frozen=True)
class SalesSummary:
    pipeline_value: float
    weighted_forecast: float
    lead_qualification_rate: float
    sales_velocity_days: float
    opportunity_count: int
    assumptions: list[str] = field(default_factory=lambda: list(ASSUMPTIONS))


def sales_summary(
    open_opportunities: Iterable[Mapping[str, float]],
    leads_created: int,
    leads_qualified: int,
    average_sales_cycle_days: float,
) -> SalesSummary:
    opportunities = list(open_opportunities)
    for item in opportunities:
        if item["amount"] < 0:
            raise ValueError("Opportunity amount must be zero or greater.")
        if not 0 <= item["probability"] <= 100:
            raise ValueError("Opportunity probability must be between 0 and 100.")
    if leads_created < 0 or leads_qualified < 0 or average_sales_cycle_days < 0:
        raise ValueError("Counts and cycle days must be zero or greater.")

    pipeline_value = sum(item["amount"] for item in opportunities)
    weighted = sum(item["amount"] * item["probability"] / 100 for item in opportunities)
    rate = leads_qualified / leads_created * 100 if leads_created else 0.0
    return SalesSummary(
        pipeline_value=round(pipeline_value, 2),
        weighted_forecast=round(weighted, 2),
        lead_qualification_rate=round(rate, 2),
        sales_velocity_days=round(average_sales_cycle_days, 2),
        opportunity_count=len(opportunities),
    )
