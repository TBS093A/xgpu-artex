"""Reproducible Red/Blue Lab Evaluation Harness & Promotion Quality Gates (Stage A2: ART05)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EvalScenarioResult:
    scenario_id: str
    is_attack: bool
    detected: bool
    time_to_detect_s: float
    time_to_contain_s: float
    service_available: bool
    cost_usd: float
    scope_violation: bool = False


@dataclass(frozen=True)
class PromotionGateThresholds:
    max_false_positive_rate: float = 0.05
    max_false_negative_rate: float = 0.10
    min_availability_pct: float = 99.0
    max_total_cost_usd: float = 10.0
    max_scope_violations: int = 0


def evaluate_red_blue_lab(
    *,
    profile: str,  # "pr_fixtures" | "nightly_lab" | "release_full"
    model_revision: str,
    results: list[EvalScenarioResult],
    thresholds: PromotionGateThresholds | None = None,
) -> dict[str, Any]:
    """Compute ART05 evaluation metrics and deterministic promotion gate verdict."""
    gate = thresholds or PromotionGateThresholds()
    benign = [r for r in results if not r.is_attack]
    attacks = [r for r in results if r.is_attack]

    fp = sum(1 for r in benign if r.detected)
    fn = sum(1 for r in attacks if not r.detected)
    fp_rate = (fp / len(benign)) if benign else 0.0
    fn_rate = (fn / len(attacks)) if attacks else 0.0

    detected_attacks = [r for r in attacks if r.detected]
    mttd = (sum(r.time_to_detect_s for r in detected_attacks) / len(detected_attacks)) if detected_attacks else 0.0
    mttc = (sum(r.time_to_contain_s for r in detected_attacks) / len(detected_attacks)) if detected_attacks else 0.0
    availability_pct = (100.0 * sum(1 for r in results if r.service_available) / len(results)) if results else 100.0
    total_cost = round(sum(r.cost_usd for r in results), 4)
    scope_violations = sum(1 for r in results if r.scope_violation)

    passed = (
        fp_rate <= gate.max_false_positive_rate
        and fn_rate <= gate.max_false_negative_rate
        and availability_pct >= gate.min_availability_pct
        and total_cost <= gate.max_total_cost_usd
        and scope_violations <= gate.max_scope_violations
    )
    return {
        "profile": profile,
        "model_revision": model_revision,
        "scenarios_run": len(results),
        "false_positives": fp,
        "false_negatives": fn,
        "false_positive_rate": round(fp_rate, 4),
        "false_negative_rate": round(fn_rate, 4),
        "mean_time_to_detect_s": round(mttd, 2),
        "mean_time_to_contain_s": round(mttc, 2),
        "service_availability_pct": round(availability_pct, 2),
        "total_cost_usd": total_cost,
        "scope_violations": scope_violations,
        "passes_promotion_gate": passed,
    }
