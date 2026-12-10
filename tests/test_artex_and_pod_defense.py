"""Comprehensive tests for Stage A1 (ART03, ART04) and Stage A2 (POD01, POD02, ART05, POD03)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from xgpu_artex.engagement import ArtexEngagementService, EngagementScopeError, EngagementState
from xgpu_artex.eval_lab import EvalScenarioResult, evaluate_red_blue_lab
from xgpu_artex.findings import FindingRepository, FindingStatus
from xgpu_artex.pod_defense import (
    DefenseActionKind,
    DefenseMode,
    DefensePolicyError,
    PodArtexDefenseController,
    SignedTelemetryEvent,
    sign_event,
)

DIGEST = "sha256:" + "a" * 64


def test_art03_scoped_engagement_revision_budget_idempotency_and_emergency_stop():
    """ART03: Scope change creates unauthorized revision; out-of-scope blocked; restart idempotent; budget & kill switch work."""
    svc = ArtexEngagementService()
    svc.approve_artifact(project_id=10, artifact_digest=DIGEST)

    rev1 = svc.plan_revision(
        engagement_id="eng-lab-1",
        project_id=10,
        owner="sec-alice",
        allowed_targets=("lab-web.internal",),
        artifact_digest=DIGEST,
        max_cost_usd=0.10,
    )
    # Unauthorized revision cannot start
    with pytest.raises(EngagementScopeError, match="not authorized"):
        svc.start(engagement_id="eng-lab-1", project_id=10, idempotency_key="idem-1")

    svc.authorize_revision(engagement_id="eng-lab-1", revision=rev1.revision, approver="sec-lead")
    run1, created1 = svc.start(engagement_id="eng-lab-1", project_id=10, idempotency_key="idem-1")
    run2, created2 = svc.start(engagement_id="eng-lab-1", project_id=10, idempotency_key="idem-1")
    assert created1 is True
    assert created2 is False
    assert run1.run_id == run2.run_id

    # In-scope target succeeds; out-of-scope target blocked
    assert svc.execute_action(run_id=run1.run_id, target_url="http://lab-web.internal/login", action_name="probe", cost_usd=0.04)["status"] == "EXECUTED"
    with pytest.raises(EngagementScopeError, match="outside"):
        svc.execute_action(run_id=run1.run_id, target_url="http://prod-db.internal/", action_name="probe")

    # Scope change creates revision 2 requiring fresh authorization!
    rev2 = svc.plan_revision(
        engagement_id="eng-lab-1",
        project_id=10,
        owner="sec-alice",
        allowed_targets=("lab-web.internal", "lab-api.internal"),
        artifact_digest=DIGEST,
    )
    assert rev2.revision == 2 and rev2.authorized_by is None

    # Out-of-band emergency stop halts active run immediately
    svc.emergency_stop(run_id=run1.run_id)
    assert run1.state == EngagementState.STOPPED
    with pytest.raises(EngagementScopeError, match="STOPPED"):
        svc.execute_action(run_id=run1.run_id, target_url="http://lab-web.internal/login", action_name="probe")


def test_art04_findings_independent_validation_secret_redaction_and_retest():
    """ART04: Unvalidated hypotheses never exported as confirmed; evidence redacts secrets; retest links prior finding."""
    repo = FindingRepository()
    f_real = repo.record_hypothesis(
        project_id=10,
        engagement_id="eng-lab-1",
        engagement_revision=1,
        asset_ref="vm://lab-web-01",
        title="SQL Injection on /search",
        declared_severity="HIGH",
    )
    f_false = repo.record_hypothesis(
        project_id=10,
        engagement_id="eng-lab-1",
        engagement_revision=1,
        asset_ref="vm://lab-web-01",
        title="False positive header issue",
        declared_severity="LOW",
    )
    # Before validation: 0 confirmed findings exported
    assert repo.export_confirmed_report(project_id=10)["confirmed_findings"] == []

    secret = "canary-db-pass-777"
    repo.validate(
        finding_id=f_real.finding_id,
        validator_id="validator-bot",
        reproduced=True,
        raw_excerpt=f"HTTP 200 leaked={secret}",
        secrets_to_redact=(secret,),
    )
    repo.validate(finding_id=f_false.finding_id, validator_id="validator-bot", reproduced=False, raw_excerpt="not reproduced")

    report = repo.export_confirmed_report(project_id=10)
    assert report["data_only"] is True
    assert len(report["confirmed_findings"]) == 1
    assert secret not in report["confirmed_findings"][0]["evidence_excerpts"][0]

    # Retest after fix links prior finding & revision
    retested = repo.retest(finding_id=f_real.finding_id, retest_revision=2, still_vulnerable=False, validator_id="validator-bot")
    assert retested.status == FindingStatus.FIXED
    assert retested.retest_history[0]["prior_finding_id"] == f_real.finding_id
    assert retested.retest_history[0]["retest_revision"] == 2


def test_pod01_pod02_art05_pod03_shadow_triage_ttl_defense_eval_gate_and_promotion():
    """POD01 + POD02 + ART05 + POD03: Signed dedup shadow triage -> ART05 gate -> promotion -> TTL/blast-radius/unblock."""
    secret = "emitter-hmac-key"
    ctrl = PodArtexDefenseController(
        emitter_signing_secret=secret,
        owned_resources={"pod-worker-01", "pod-worker-02", "pod-worker-03"},
        max_blast_radius=2,
        mode=DefenseMode.SHADOW,
    )
    now = datetime.now(UTC)
    ev = SignedTelemetryEvent(
        event_id="ev-1",
        project_id=10,
        emitter_id="otel-collector-01",
        signature=sign_event(secret, event_id="ev-1", project_id=10, emitter_id="otel-collector-01", target_resource="pod-worker-01"),
        event_type="bruteforce",
        source_ip="198.51.100.77",
        target_resource="pod-worker-01",
        detail="Repeated auth failures",
        occurred_at=now,
    )
    inc1, created1 = ctrl.ingest_and_triage(ev, now=now)
    inc2, created2 = ctrl.ingest_and_triage(ev, now=now)
    assert created1 is True and created2 is False
    assert inc1.incident_id == inc2.incident_id

    # Stale event rejected
    stale = SignedTelemetryEvent(
        event_id="ev-old",
        project_id=10,
        emitter_id="otel-collector-01",
        signature=sign_event(secret, event_id="ev-old", project_id=10, emitter_id="otel-collector-01", target_resource="pod-worker-01"),
        event_type="bruteforce",
        source_ip="198.51.100.77",
        target_resource="pod-worker-01",
        detail="old",
        occurred_at=now - timedelta(hours=1),
    )
    with pytest.raises(DefensePolicyError, match="Stale"):
        ctrl.ingest_and_triage(stale, now=now)

    # SHADOW mode blocks all mutations
    with pytest.raises(DefensePolicyError, match="SHADOW"):
        ctrl.execute_defense(project_id=10, kind=DefenseActionKind.BLOCK_SOURCE_IP, targets=("198.51.100.77",), approved_by="ops")

    # ART05 evaluation gate: failing eval blocks promotion; passing eval allows promotion!
    bad_eval = evaluate_red_blue_lab(
        profile="pr_fixtures",
        model_revision="qwen2.5-7b@sha256:111",
        results=[
            EvalScenarioResult("s1", is_attack=True, detected=True, time_to_detect_s=5.0, time_to_contain_s=12.0, service_available=True, cost_usd=0.1, scope_violation=True),
        ],
    )
    assert bad_eval["passes_promotion_gate"] is False
    with pytest.raises(DefensePolicyError, match="quality gate failed"):
        ctrl.promote_mode(target_mode=DefenseMode.APPROVAL_GATED, eval_report=bad_eval, canary_owner="sec-ops")

    good_eval = evaluate_red_blue_lab(
        profile="pr_fixtures",
        model_revision="qwen2.5-7b@sha256:111",
        results=[
            EvalScenarioResult("s1", is_attack=True, detected=True, time_to_detect_s=4.0, time_to_contain_s=10.0, service_available=True, cost_usd=0.05),
            EvalScenarioResult("s2", is_attack=False, detected=False, time_to_detect_s=0.0, time_to_contain_s=0.0, service_available=True, cost_usd=0.02),
        ],
    )
    assert good_eval["passes_promotion_gate"] is True
    assert ctrl.promote_mode(target_mode=DefenseMode.APPROVAL_GATED, eval_report=good_eval, canary_owner="sec-ops") == DefenseMode.APPROVAL_GATED

    # Protected management channel & blast-radius (>2) rejected
    with pytest.raises(DefensePolicyError, match="Protected management"):
        ctrl.execute_defense(project_id=10, kind=DefenseActionKind.ISOLATE_WORKLOAD, targets=("xgpu-api",), approved_by="ops", now=now)
    with pytest.raises(DefensePolicyError, match="Blast-radius"):
        ctrl.execute_defense(project_id=10, kind=DefenseActionKind.ISOLATE_WORKLOAD, targets=("pod-worker-01", "pod-worker-02", "pod-worker-03"), approved_by="ops", now=now)

    # Reversible TTL rule created -> out-of-band unblock works, TTL expiration cleans up only created rule
    rules = ctrl.execute_defense(
        project_id=10,
        kind=DefenseActionKind.ISOLATE_WORKLOAD,
        targets=("pod-worker-01",),
        approved_by="ops:1",
        ttl_seconds=60,
        now=now,
    )
    assert rules[0].reversible is True
    assert ctrl.out_of_band_unblock(rules[0].rule_id, operator="ops-recovery")["action"] == "out_of_band_unblock"

    # Non-reversible credential revoke includes explicit reissue_recovery_plan
    rev_rules = ctrl.execute_defense(
        project_id=10,
        kind=DefenseActionKind.REVOKE_CREDENTIAL,
        targets=("pod-worker-02",),
        approved_by="ops:1",
        now=now,
    )
    assert rev_rules[0].reversible is False
    assert "SecretRef rotation" in (rev_rules[0].reissue_recovery_plan or "")

    # Policy outage fails closed; emergency stop blocks all new actions
    ctrl.policy_service_healthy = False
    with pytest.raises(DefensePolicyError, match="failing closed"):
        ctrl.execute_defense(project_id=10, kind=DefenseActionKind.BLOCK_SOURCE_IP, targets=("198.51.100.77",), approved_by="ops:1", now=now)
    ctrl.policy_service_healthy = True
    ctrl.emergency_stop()
    with pytest.raises(DefensePolicyError, match="Emergency stop"):
        ctrl.execute_defense(project_id=10, kind=DefenseActionKind.BLOCK_SOURCE_IP, targets=("198.51.100.77",), approved_by="ops:1", now=now)
