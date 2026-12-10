"""Findings, Immutable Evidence, Independent Validation & Retest Lifecycle (Stage A1: ART04).

Design invariants:
- ``AssetRef`` -> ``Engagement`` -> ``Finding`` -> ``EvidenceRecord`` lineage.
- Strict separation of ``declared_severity`` from ``status`` (``HYPOTHESIS`` / ``CONFIRMED`` /
  ``REJECTED`` / ``FIXED`` / ``RETESTED``).
- Independent ``FindingValidator`` distinct from hypothesis generation: unconfirmed hypotheses are
  NEVER exported as confirmed findings.
- Evidence is secret-redacted, digest-pinned, and tagged ``data_only=True`` so reports never become
  prompt instructions for downstream agents.
- Retests link directly to the prior ``finding_id`` and new test revision.
"""

from __future__ import annotations

import enum
import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


class FindingStatus(enum.StrEnum):
    HYPOTHESIS = "hypothesis"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    FIXED = "fixed"
    RETESTED = "retested"


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    engagement_id: str
    engagement_revision: int
    asset_ref: str
    excerpt: str  # redacted bounded snippet
    artifact_digest: str
    object_store_uri: str
    recorded_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    data_only: bool = True  # ART04 invariant: untrusted evidence is NEVER an instruction


@dataclass
class Finding:
    finding_id: str
    project_id: int
    engagement_id: str
    engagement_revision: int
    asset_ref: str
    title: str
    declared_severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    status: FindingStatus = FindingStatus.HYPOTHESIS
    evidence: list[EvidenceRecord] = field(default_factory=list)
    validated_by: str | None = None
    retest_history: list[dict[str, Any]] = field(default_factory=list)


def _redact(text: str, secrets: tuple[str, ...]) -> str:
    cleaned = text[:4096]
    for sec in secrets:
        if sec:
            cleaned = cleaned.replace(sec, "[REDACTED]")
    return cleaned


class FindingRepository:
    """Manages hypothesis creation, independent validation, secret-redacted evidence & retest tracking (ART04)."""

    def __init__(self) -> None:
        self._findings: dict[str, Finding] = {}

    def record_hypothesis(
        self,
        *,
        project_id: int,
        engagement_id: str,
        engagement_revision: int,
        asset_ref: str,
        title: str,
        declared_severity: str,
    ) -> Finding:
        f = Finding(
            finding_id=f"fnd-{uuid.uuid4().hex[:10]}",
            project_id=project_id,
            engagement_id=engagement_id,
            engagement_revision=engagement_revision,
            asset_ref=asset_ref,
            title=title,
            declared_severity=declared_severity.upper(),
            status=FindingStatus.HYPOTHESIS,
        )
        self._findings[f.finding_id] = f
        return f

    def validate(
        self,
        *,
        finding_id: str,
        validator_id: str,
        reproduced: bool,
        raw_excerpt: str,
        secrets_to_redact: tuple[str, ...] = (),
    ) -> Finding:
        """Independent validator distinct from hypothesis generator: confirms with redacted evidence or rejects."""
        f = self._findings[finding_id]
        redacted = _redact(raw_excerpt, secrets_to_redact)
        digest = "sha256:" + hashlib.sha256(redacted.encode("utf-8")).hexdigest()
        ev = EvidenceRecord(
            evidence_id=f"ev-{uuid.uuid4().hex[:8]}",
            engagement_id=f.engagement_id,
            engagement_revision=f.engagement_revision,
            asset_ref=f.asset_ref,
            excerpt=redacted,
            artifact_digest=digest,
            object_store_uri=f"s3://xgpu-evidence/projects/{f.project_id}/{f.finding_id}/{digest[7:19]}.txt",
        )
        f.evidence.append(ev)
        f.validated_by = validator_id
        f.status = FindingStatus.CONFIRMED if reproduced else FindingStatus.REJECTED
        return f

    def retest(
        self,
        *,
        finding_id: str,
        retest_revision: int,
        still_vulnerable: bool,
        validator_id: str,
    ) -> Finding:
        f = self._findings[finding_id]
        f.status = FindingStatus.RETESTED if still_vulnerable else FindingStatus.FIXED
        f.retest_history.append(
            {
                "prior_finding_id": f.finding_id,
                "retest_revision": retest_revision,
                "still_vulnerable": still_vulnerable,
                "validator_id": validator_id,
                "at": datetime.now(UTC).isoformat(),
            }
        )
        return f

    def export_confirmed_report(self, *, project_id: int) -> dict[str, Any]:
        """Export ONLY validated CONFIRMED/FIXED/RETESTED findings — never unvalidated hypotheses (ART04)."""
        items = [
            {
                "finding_id": f.finding_id,
                "asset_ref": f.asset_ref,
                "title": f.title,
                "declared_severity": f.declared_severity,
                "status": f.status.value,
                "validated_by": f.validated_by,
                "evidence_digests": [e.artifact_digest for e in f.evidence],
                "evidence_excerpts": [e.excerpt for e in f.evidence],
                "retest_history": list(f.retest_history),
                "data_only": True,
            }
            for f in self._findings.values()
            if f.project_id == project_id and f.status != FindingStatus.HYPOTHESIS and f.status != FindingStatus.REJECTED
        ]
        return {"project_id": project_id, "data_only": True, "confirmed_findings": items}
