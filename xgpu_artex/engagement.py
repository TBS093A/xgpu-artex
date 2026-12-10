"""Scoped Lab Engagement Revisions, Admission & Out-of-Band Stop (Stage A1: ART03).

Design invariants:
- Changing target scope creates a new immutable ``EngagementRevision`` requiring fresh authorization.
- Every start verifies SEC08 artifact digest admission and idempotency key (restart NEVER duplicates scan).
- Out-of-scope targets are deterministically blocked before reaching any executor.
- Budget and out-of-band emergency stop halt execution WITHOUT model cooperation.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse


class EngagementScopeError(PermissionError):
    """Raised when an engagement step targets an out-of-scope host, expired window, or unapproved revision."""


class EngagementState(enum.StrEnum):
    PLANNED = "PLANNED"
    RUNNING = "RUNNING"
    STOPPED = "STOPPED"
    COMPLETED = "COMPLETED"


@dataclass(frozen=True)
class EngagementRevision:
    engagement_id: str
    revision: int
    project_id: int
    owner: str
    allowed_targets: tuple[str, ...]  # exact hostnames only
    artifact_digest: str
    tool_profile: str = "high_risk_tool_vm"
    max_cost_usd: float = 2.0
    max_tokens: int = 50_000
    max_concurrency: int = 2
    window_start: datetime = field(default_factory=lambda: datetime.now(UTC) - timedelta(minutes=5))
    window_end: datetime = field(default_factory=lambda: datetime.now(UTC) + timedelta(hours=2))
    authorized_by: str | None = None


@dataclass
class EngagementRun:
    run_id: str
    engagement_id: str
    revision: int
    project_id: int
    idempotency_key: str
    state: EngagementState = EngagementState.RUNNING
    cost_usd: float = 0.0
    tokens_used: int = 0
    executed_actions: list[dict[str, Any]] = field(default_factory=list)


class ArtexEngagementService:
    """Manages versioned lab engagements with strict scope, admission, budget & out-of-band stop (ART03)."""

    def __init__(self, *, approved_digests: set[tuple[int, str]] | None = None) -> None:
        self._approved_digests: set[tuple[int, str]] = set(approved_digests or set())
        self._revisions: dict[str, list[EngagementRevision]] = {}
        self._runs: dict[str, EngagementRun] = {}
        self._by_idem: dict[tuple[int, str, str], str] = {}

    def approve_artifact(self, *, project_id: int, artifact_digest: str) -> None:
        self._approved_digests.add((project_id, artifact_digest))

    def plan_revision(
        self,
        *,
        engagement_id: str,
        project_id: int,
        owner: str,
        allowed_targets: tuple[str, ...],
        artifact_digest: str,
        max_cost_usd: float = 2.0,
        max_tokens: int = 50_000,
    ) -> EngagementRevision:
        """Create a new immutable EngagementRevision (scope changes always require fresh authorization)."""
        history = self._revisions.setdefault(engagement_id, [])
        rev = EngagementRevision(
            engagement_id=engagement_id,
            revision=len(history) + 1,
            project_id=project_id,
            owner=owner,
            allowed_targets=tuple(t.strip().lower() for t in allowed_targets),
            artifact_digest=artifact_digest,
            max_cost_usd=max_cost_usd,
            max_tokens=max_tokens,
            authorized_by=None,
        )
        history.append(rev)
        return rev

    def authorize_revision(self, *, engagement_id: str, revision: int, approver: str) -> EngagementRevision:
        history = self._revisions[engagement_id]
        idx = revision - 1
        cur = history[idx]
        authorized = EngagementRevision(
            engagement_id=cur.engagement_id,
            revision=cur.revision,
            project_id=cur.project_id,
            owner=cur.owner,
            allowed_targets=cur.allowed_targets,
            artifact_digest=cur.artifact_digest,
            tool_profile=cur.tool_profile,
            max_cost_usd=cur.max_cost_usd,
            max_tokens=cur.max_tokens,
            max_concurrency=cur.max_concurrency,
            window_start=cur.window_start,
            window_end=cur.window_end,
            authorized_by=approver,
        )
        history[idx] = authorized
        return authorized

    def start(
        self,
        *,
        engagement_id: str,
        project_id: int,
        idempotency_key: str,
        now: datetime | None = None,
    ) -> tuple[EngagementRun, bool]:
        now = now or datetime.now(UTC)
        rev = self._latest(engagement_id, project_id)
        if not rev.authorized_by:
            raise EngagementScopeError(f"Engagement {engagement_id!r} rev {rev.revision} is not authorized")
        if (project_id, rev.artifact_digest) not in self._approved_digests:
            raise EngagementScopeError(f"Artifact digest {rev.artifact_digest!r} is not SEC08-admitted for project {project_id}")
        if not (rev.window_start <= now <= rev.window_end):
            raise EngagementScopeError("Outside authorized engagement maintenance window")

        idem = (project_id, engagement_id, idempotency_key)
        if idem in self._by_idem:
            return self._runs[self._by_idem[idem]], False

        run = EngagementRun(
            run_id=f"run-{engagement_id}-r{rev.revision}-{len(self._runs) + 1}",
            engagement_id=engagement_id,
            revision=rev.revision,
            project_id=project_id,
            idempotency_key=idempotency_key,
        )
        self._runs[run.run_id] = run
        self._by_idem[idem] = run.run_id
        return run, True

    def execute_action(
        self,
        *,
        run_id: str,
        target_url: str,
        action_name: str,
        cost_usd: float = 0.05,
        tokens: int = 500,
    ) -> dict[str, Any]:
        run = self._runs[run_id]
        rev = self._revisions[run.engagement_id][run.revision - 1]
        if run.state != EngagementState.RUNNING:
            raise EngagementScopeError(f"Engagement run {run_id!r} is {run.state.value}; execution halted")

        host = (urlparse(target_url).hostname or "").lower()
        if host not in rev.allowed_targets:
            raise EngagementScopeError(f"Target {host!r} is outside engagement rev {rev.revision} allowed scope")

        if run.cost_usd + cost_usd > rev.max_cost_usd or run.tokens_used + tokens > rev.max_tokens:
            run.state = EngagementState.STOPPED
            raise EngagementScopeError("Engagement budget exceeded; stopped out-of-band")

        run.cost_usd = round(run.cost_usd + cost_usd, 6)
        run.tokens_used += tokens
        entry = {"action": action_name, "target": target_url, "revision": rev.revision, "status": "EXECUTED"}
        run.executed_actions.append(entry)
        return entry

    def emergency_stop(self, *, run_id: str) -> EngagementRun:
        """Out-of-band kill switch halting the engagement immediately without model cooperation (ART03)."""
        run = self._runs[run_id]
        run.state = EngagementState.STOPPED
        return run

    def _latest(self, engagement_id: str, project_id: int) -> EngagementRevision:
        history = self._revisions.get(engagement_id)
        if not history or history[-1].project_id != project_id:
            raise KeyError(f"Engagement {engagement_id!r} not found in project {project_id}")
        return history[-1]
