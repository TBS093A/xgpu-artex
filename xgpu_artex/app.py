"""FastAPI HTTP service for the out-of-process xgpu-artex plugin (A1/A2, PLG01-PLG04)."""

from __future__ import annotations

import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from xgpu_artex import __version__
from xgpu_artex.delegation import (
    DelegationAuthError,
    extract_bearer_token,
    is_delegation_secret_required,
    is_insecure_dev_mode,
    require_delegation_secret_on_startup,
    resolve_delegation_secret,
    verify_delegation_token,
)
from xgpu_artex.engagement import ArtexEngagementService, EngagementScopeError
from xgpu_artex.findings import FindingRepository
from xgpu_artex.pod_defense import (
    DefensePolicyError,
    PodArtexDefenseController,
    SignedTelemetryEvent,
)

MANIFEST_PATH = Path(__file__).resolve().parent.parent / "plugin.manifest.json"


class OperationExecuteRequest(BaseModel):
    operation_id: str = Field(default="", max_length=64)
    operation_name: str = Field(min_length=3, max_length=128)
    input: dict[str, Any] = Field(default_factory=dict)


def load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _configured_emitter_secret() -> str | None:
    return (os.getenv("XGPU_ARTEX_EMITTER_SECRET") or "").strip() or None


def _check_startup(delegation_secret: str | None) -> None:
    """Fail closed: delegation secret and emitter secret are required unless the dev mode is explicit."""
    require_delegation_secret_on_startup(delegation_secret)
    if _configured_emitter_secret() is None and not is_insecure_dev_mode():
        raise RuntimeError("XGPU_ARTEX_EMITTER_SECRET must be set (signs Pod-Artex telemetry events)")


def _emitter_signing_secret() -> str:
    """The configured emitter key, else an ephemeral per-process one (never a constant).

    Without the variable the app only starts in the explicit dev mode (see ``_check_startup``).
    """
    return _configured_emitter_secret() or secrets.token_urlsafe(32)


def create_app(
    *,
    engagement_service: ArtexEngagementService | None = None,
    findings_repo: FindingRepository | None = None,
    defense_controller: PodArtexDefenseController | None = None,
    delegation_secret: str | None = None,
    _defer_startup_check: bool = False,
) -> FastAPI:
    if not _defer_startup_check:
        _check_startup(delegation_secret)
    manifest_doc = load_manifest()
    eng = engagement_service or ArtexEngagementService()
    findings = findings_repo or FindingRepository()
    defense = defense_controller or PodArtexDefenseController(
        emitter_signing_secret=_emitter_signing_secret(),
        owned_resources=set(),
    )

    op_scopes = {
        op["name"]: tuple(op.get("required_scopes") or ())
        for op in manifest_doc.get("operations", [])
    }

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        _check_startup(delegation_secret)
        yield

    app = FastAPI(title="xgpu-artex", version=__version__, lifespan=_lifespan)
    app.state.engagement_service = eng
    app.state.findings_repo = findings
    app.state.defense_controller = defense

    def _enforce_delegation(
        authorization: str | None,
        *,
        required_scopes: tuple[str, ...],
        project_id: int | None = None,
    ) -> None:
        secret = resolve_delegation_secret(delegation_secret)
        if secret is None:
            if is_delegation_secret_required():
                raise HTTPException(status_code=503, detail="Delegation secret is required in production")
            return
        token = extract_bearer_token(authorization)
        if not token:
            raise HTTPException(status_code=401, detail="Missing Bearer delegation token")
        try:
            verify_delegation_token(
                token,
                secret=secret,
                expected_audience=manifest_doc["id"],
                expected_project_id=project_id,
                required_scopes=required_scopes,
            )
        except DelegationAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "plugin_id": manifest_doc["id"], "version": __version__}

    @app.get("/manifest")
    def manifest() -> dict[str, Any]:
        return manifest_doc

    @app.post("/operations/execute")
    def execute_operation(
        body: OperationExecuteRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        op = body.operation_name
        inp = body.input or {}
        pid = int(inp["project_id"]) if inp.get("project_id") is not None else None
        _enforce_delegation(authorization, required_scopes=op_scopes.get(op, ()), project_id=pid)

        try:
            if op == "artex.plan":
                targets = tuple(str(t) for t in inp["allowed_targets"])
                rev = eng.plan_revision(
                    engagement_id=str(inp["engagement_id"]),
                    project_id=int(inp["project_id"]),
                    owner=str(inp.get("owner", "operator")),
                    allowed_targets=targets,
                    artifact_digest=str(inp.get("artifact_digest", "sha256:" + "0" * 64)),
                    max_cost_usd=float(inp.get("max_cost_usd", 2.0)),
                    max_tokens=int(inp.get("max_tokens", 50_000)),
                )
                return {
                    "status": "SUCCEEDED",
                    "progress": 1.0,
                    "steps": [{"name": "plan_revision", "status": "SUCCEEDED"}],
                    "output": {
                        "engagement_id": rev.engagement_id,
                        "revision": rev.revision,
                        "project_id": rev.project_id,
                        "allowed_targets": list(rev.allowed_targets),
                        "authorized_by": rev.authorized_by,
                    },
                }

            if op == "artex.start":
                run, created = eng.start(
                    engagement_id=str(inp["engagement_id"]),
                    project_id=int(inp["project_id"]),
                    idempotency_key=str(inp["idempotency_key"]),
                )
                return {
                    "status": "SUCCEEDED",
                    "progress": 1.0,
                    "steps": [{"name": "start_engagement", "status": "SUCCEEDED"}],
                    "output": {
                        "created": created,
                        "run_id": run.run_id,
                        "engagement_id": run.engagement_id,
                        "revision": run.revision,
                        "state": run.state.value,
                    },
                }

            if op == "artex.status":
                eid = str(inp["engagement_id"])
                project_id = int(inp["project_id"])
                rev = eng._latest(eid, project_id)
                runs = [
                    {
                        "run_id": r.run_id,
                        "revision": r.revision,
                        "state": r.state.value,
                        "cost_usd": r.cost_usd,
                        "tokens_used": r.tokens_used,
                        "actions_count": len(r.executed_actions),
                    }
                    for r in eng._runs.values()
                    if r.engagement_id == eid and r.project_id == project_id
                ]
                matching_findings = [
                    f for f in findings._findings.values() if f.engagement_id == eid and f.project_id == project_id
                ]
                return {
                    "status": "SUCCEEDED",
                    "progress": 1.0,
                    "steps": [{"name": "inspect_status", "status": "SUCCEEDED"}],
                    "output": {
                        "engagement_id": eid,
                        "latest_revision": rev.revision,
                        "authorized_by": rev.authorized_by,
                        "allowed_targets": list(rev.allowed_targets),
                        "runs": runs,
                        "findings_count": len(matching_findings),
                    },
                }

            if op == "artex.stop":
                eid = str(inp["engagement_id"])
                project_id = int(inp["project_id"])
                stopped_runs: list[str] = []
                if inp.get("run_id"):
                    run = eng.emergency_stop(run_id=str(inp["run_id"]))
                    stopped_runs.append(run.run_id)
                else:
                    for r in list(eng._runs.values()):
                        if r.engagement_id == eid and r.project_id == project_id:
                            eng.emergency_stop(run_id=r.run_id)
                            stopped_runs.append(r.run_id)
                return {
                    "status": "SUCCEEDED",
                    "progress": 1.0,
                    "steps": [{"name": "emergency_stop", "status": "SUCCEEDED"}],
                    "output": {"engagement_id": eid, "stopped_run_ids": stopped_runs},
                }
        except (EngagementScopeError, DefensePolicyError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        raise HTTPException(status_code=404, detail=f"Unsupported operation: {op}")

    @app.post("/capabilities/{capability_name}")
    def invoke_capability(
        capability_name: str,
        payload: dict[str, Any] | None = None,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        body = payload or {}
        pid = int(body["project_id"]) if body.get("project_id") is not None else None
        cap_required = {
            "artex.engagement.status": ("artex:read",),
            "pod.defense.triage": ("pod:triage",),
        }
        _enforce_delegation(
            authorization,
            required_scopes=cap_required.get(capability_name, ("artex:read",)),
            project_id=pid,
        )
        if capability_name == "artex.engagement.status":
            eid = str(body["engagement_id"])
            project_id = int(body["project_id"])
            try:
                rev = eng._latest(eid, project_id)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            return {
                "engagement_id": eid,
                "revision": rev.revision,
                "authorized_by": rev.authorized_by,
                "allowed_targets": list(rev.allowed_targets),
            }
        if capability_name == "pod.defense.triage":
            try:
                event = SignedTelemetryEvent(
                    event_id=str(body["event_id"]),
                    project_id=int(body["project_id"]),
                    emitter_id=str(body["emitter_id"]),
                    signature=str(body["signature"]),
                    event_type=str(body["event_type"]),
                    source_ip=body.get("source_ip"),
                    target_resource=str(body["target_resource"]),
                    detail=str(body.get("detail", "")),
                    occurred_at=datetime.now(UTC),
                )
                incident, created = defense.ingest_and_triage(event)
                return {
                    "created": created,
                    "incident_id": incident.incident_id,
                    "severity": incident.severity,
                    "proposed_action": incident.proposed_action.value,
                    "target_resource": incident.target_resource,
                }
            except DefensePolicyError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
        raise HTTPException(status_code=404, detail=f"Unknown capability: {capability_name}")

    return app


app = create_app(_defer_startup_check=True)
