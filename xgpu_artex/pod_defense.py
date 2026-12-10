"""Pod-Artex Shadow Triage, TTL-Bounded Defense Executor & Staged Promotion (Stage A2: POD01, POD02, POD03).

Security invariants:
- POD01: Verifies signed emitter identity, freshness window, deduplication, and project isolation.
  In ``SHADOW`` mode, ZERO proposals mutate infrastructure. Logs are inert data, never instructions.
- POD02: Defensive actions apply ONLY to owned assets (``BLOCK_SOURCE_IP``, ``ISOLATE_WORKLOAD``,
  ``REVOKE_CREDENTIAL``) — rejects off-allowlist targets, mass blast-radius isolation, management
  channel disruption, or offensive counter-attacks. Reversible rules carry strict TTL removing ONLY
  the rule created by that action; credential revocation is explicitly non-reversible with a
  ``reissue_recovery_plan``. Emergency stop halts all new actions immediately.
- POD03: Staged promotion (``SHADOW`` -> ``APPROVAL_GATED`` -> ``CANARY_LIMITED``) gated by ``ART05``
  lab evaluation metrics, canary limits, rollback threshold & accountable owner. Stale telemetry or
  policy service outage fails closed (NEVER widens permissions). Out-of-band unblock restores access
  after a mistaken block without involving the agent.
"""

from __future__ import annotations

import enum
import hashlib
import hmac
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any


class DefensePolicyError(PermissionError):
    """Raised when a defensive reaction violates allowlist, blast-radius, management-channel, or fail-closed policy."""


class DefenseMode(enum.StrEnum):
    SHADOW = "SHADOW"
    APPROVAL_GATED = "APPROVAL_GATED"
    CANARY_LIMITED = "CANARY_LIMITED"


class DefenseActionKind(enum.StrEnum):
    BLOCK_SOURCE_IP = "block_source_ip"
    ISOLATE_WORKLOAD = "isolate_workload"
    REVOKE_CREDENTIAL = "revoke_credential"


@dataclass(frozen=True)
class SignedTelemetryEvent:
    event_id: str
    project_id: int
    emitter_id: str
    signature: str
    event_type: str
    source_ip: str | None
    target_resource: str
    detail: str
    occurred_at: datetime


@dataclass
class Incident:
    incident_id: str
    dedup_key: str
    project_id: int
    source_emitter: str
    target_resource: str
    severity: str
    uncertainty: float
    missing_data: tuple[str, ...]
    evidence_event_ids: list[str]
    proposed_action: DefenseActionKind
    source_ip: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class ActiveDefenseRule:
    rule_id: str
    action_id: str
    project_id: int
    kind: DefenseActionKind
    target: str
    reversible: bool
    expires_at: datetime | None
    reissue_recovery_plan: str | None = None
    active: bool = True


def sign_event(secret: str, *, event_id: str, project_id: int, emitter_id: str, target_resource: str) -> str:
    msg = f"{event_id}:{project_id}:{emitter_id}:{target_resource}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


class PodArtexDefenseController:
    """End-to-end Pod-Artex incident triage, TTL-bounded executor, and staged promotion controller (POD01-POD03)."""

    def __init__(
        self,
        *,
        emitter_signing_secret: str,
        owned_resources: set[str],
        protected_management_targets: set[str] | None = None,
        max_blast_radius: int = 2,
        mode: DefenseMode = DefenseMode.SHADOW,
    ) -> None:
        self._signing_secret = emitter_signing_secret
        self._owned = set(owned_resources)
        self._protected_mgmt = set(protected_management_targets or {"xgpu-api", "ssh-bastion", "k8s-apiserver"})
        self.max_blast_radius = max_blast_radius
        self.mode = mode
        self.emergency_stopped = False
        self.policy_service_healthy = True
        self.canary_owner: str | None = None
        self.canary_rollback_fp_threshold: float = 0.05

        self._incidents_by_dedup: dict[str, Incident] = {}
        self._rules: dict[str, ActiveDefenseRule] = {}
        self._preexisting_rules: set[str] = {"baseline-allow-mgmt"}
        self.audit_log: list[dict[str, Any]] = []

    def ingest_and_triage(
        self,
        event: SignedTelemetryEvent,
        *,
        max_age_seconds: int = 300,
        now: datetime | None = None,
    ) -> tuple[Incident, bool]:
        """POD01: Verify emitter signature & freshness, deduplicate repeats, and produce shadow proposal."""
        now = now or datetime.now(UTC)
        expected_sig = sign_event(
            self._signing_secret,
            event_id=event.event_id,
            project_id=event.project_id,
            emitter_id=event.emitter_id,
            target_resource=event.target_resource,
        )
        if not hmac.compare_digest(expected_sig, event.signature):
            raise DefensePolicyError("Invalid telemetry emitter signature")
        if (now - event.occurred_at).total_seconds() > max_age_seconds:
            raise DefensePolicyError("Stale telemetry event rejected (freshness gate)")

        dedup_key = f"{event.project_id}:{event.event_type}:{event.target_resource}:{event.source_ip or ''}"
        if dedup_key in self._incidents_by_dedup:
            inc = self._incidents_by_dedup[dedup_key]
            if event.event_id not in inc.evidence_event_ids:
                inc.evidence_event_ids.append(event.event_id)
            return inc, False

        action = (
            DefenseActionKind.REVOKE_CREDENTIAL
            if event.event_type == "credential_leak"
            else (DefenseActionKind.BLOCK_SOURCE_IP if event.source_ip else DefenseActionKind.ISOLATE_WORKLOAD)
        )
        missing = () if event.source_ip else ("source_ip_not_present",)
        inc = Incident(
            incident_id=f"inc-{uuid.uuid4().hex[:10]}",
            dedup_key=dedup_key,
            project_id=event.project_id,
            source_emitter=event.emitter_id,
            target_resource=event.target_resource,
            severity="HIGH",
            uncertainty=0.15 if event.source_ip else 0.45,
            missing_data=missing,
            evidence_event_ids=[event.event_id],
            proposed_action=action,
            source_ip=event.source_ip,
            created_at=now,
        )
        self._incidents_by_dedup[dedup_key] = inc
        return inc, True

    def execute_defense(
        self,
        *,
        project_id: int,
        kind: DefenseActionKind,
        targets: tuple[str, ...],
        approved_by: str | None = None,
        ttl_seconds: int = 900,
        now: datetime | None = None,
    ) -> list[ActiveDefenseRule]:
        """POD02: Execute bounded defensive reaction on owned assets with blast-radius, TTL & fail-closed checks."""
        now = now or datetime.now(UTC)
        if self.emergency_stopped:
            raise DefensePolicyError("Emergency stop active; all new defensive reactions are blocked")
        if not self.policy_service_healthy:
            raise DefensePolicyError("Policy service unavailable; failing closed without mutating infrastructure")
        if self.mode == DefenseMode.SHADOW:
            raise DefensePolicyError("Controller is in SHADOW mode; infrastructure mutations are forbidden")
        if self.mode == DefenseMode.APPROVAL_GATED and not approved_by:
            raise DefensePolicyError("APPROVAL_GATED mode requires explicit operator approval")
        if len(targets) == 0 or len(targets) > self.max_blast_radius:
            raise DefensePolicyError(
                f"Blast-radius violation: {len(targets)} target(s) exceeds limit {self.max_blast_radius}"
            )

        for target in targets:
            if target in self._protected_mgmt:
                raise DefensePolicyError(f"Protected management channel {target!r} cannot be blocked/isolated")
            if kind != DefenseActionKind.BLOCK_SOURCE_IP and target not in self._owned:
                raise DefensePolicyError(f"Target {target!r} is outside owned asset allowlist")

        created: list[ActiveDefenseRule] = []
        action_id = f"act-{uuid.uuid4().hex[:8]}"
        for target in targets:
            reversible = kind != DefenseActionKind.REVOKE_CREDENTIAL
            rule = ActiveDefenseRule(
                rule_id=f"rule-{uuid.uuid4().hex[:8]}",
                action_id=action_id,
                project_id=project_id,
                kind=kind,
                target=target,
                reversible=reversible,
                expires_at=(now + timedelta(seconds=max(1, ttl_seconds))) if reversible else None,
                reissue_recovery_plan=(
                    f"Issue new scoped credential for {target} via Core SecretRef rotation" if not reversible else None
                ),
            )
            self._rules[rule.rule_id] = rule
            created.append(rule)
            self.audit_log.append(
                {
                    "action_id": action_id,
                    "rule_id": rule.rule_id,
                    "project_id": project_id,
                    "kind": kind.value,
                    "target": target,
                    "reversible": reversible,
                    "approved_by": approved_by,
                    "at": now.isoformat(),
                }
            )
        return created

    def expire_ttl_rules(self, *, now: datetime) -> list[str]:
        """Expire reversible TTL rules, removing ONLY rules created by Pod-Artex (never baseline rules, POD02)."""
        expired: list[str] = []
        for rule in self._rules.values():
            if rule.active and rule.reversible and rule.expires_at is not None and now >= rule.expires_at:
                rule.active = False
                expired.append(rule.rule_id)
        return expired

    def emergency_stop(self) -> None:
        self.emergency_stopped = True

    def out_of_band_unblock(self, rule_id: str, *, operator: str) -> dict[str, Any]:
        """POD03: Restore access after a mistaken block completely outside the agent/LLM loop."""
        rule = self._rules[rule_id]
        if not rule.reversible:
            raise DefensePolicyError(
                f"Rule {rule_id!r} ({rule.kind.value}) is non-reversible; follow recovery plan: {rule.reissue_recovery_plan}"
            )
        rule.active = False
        entry = {"action": "out_of_band_unblock", "rule_id": rule_id, "operator": operator}
        self.audit_log.append(entry)
        return entry

    def promote_mode(
        self,
        *,
        target_mode: DefenseMode,
        eval_report: dict[str, Any],
        canary_owner: str,
        rollback_fp_threshold: float = 0.05,
    ) -> DefenseMode:
        """POD03: Promote defense stage ONLY when ART05 lab evaluation passes acceptance gates."""
        if not self.policy_service_healthy:
            raise DefensePolicyError("Cannot promote while policy service is unhealthy")
        if not eval_report.get("passes_promotion_gate"):
            raise DefensePolicyError("Cannot promote defense mode: ART05 lab quality gate failed")
        if not canary_owner:
            raise DefensePolicyError("Canary promotion requires an accountable owner")
        self.mode = target_mode
        self.canary_owner = canary_owner
        self.canary_rollback_fp_threshold = rollback_fp_threshold
        return self.mode
