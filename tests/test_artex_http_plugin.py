"""HTTP plugin contract conformance & Core delegation verification tests for xgpu-plugin-artex."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from fastapi.testclient import TestClient

from xgpu_artex.app import create_app
from xgpu_artex.engagement import ArtexEngagementService
from xgpu_artex.pod_defense import PodArtexDefenseController, sign_event


def _mint_core_delegation_token(
    *,
    secret: str,
    audience: str,
    scopes: list[str],
    project_id: int | None = 5,
    ttl_seconds: int = 60,
    now_ts: int | None = None,
) -> str:
    iat = int(time.time()) if now_ts is None else int(now_ts)
    payload = {
        "iss": "xgpu-core",
        "aud": audience,
        "actor_type": "user",
        "actor_id": "11",
        "caller_plugin_id": None,
        "project_id": project_id,
        "scopes": sorted(set(scopes)),
        "correlation_id": "corr-artex-test",
        "iat": iat,
        "exp": iat + ttl_seconds,
    }
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).rstrip(b"=").decode("ascii")
    key = hashlib.sha256(f"xgpu-plugin-delegation-v1:{secret}".encode()).digest()
    sig = base64.urlsafe_b64encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest()).rstrip(b"=").decode("ascii")
    return f"xgpu_dlg_v1.{body}.{sig}"


def test_artex_http_plugin_contract_lifecycle_and_delegation() -> None:
    secret = "shared-core-artex-secret"
    emitter_secret = "pod-emitter-secret"
    digest = "sha256:" + "a" * 64
    eng = ArtexEngagementService(approved_digests={(5, digest)})
    defense = PodArtexDefenseController(
        emitter_signing_secret=emitter_secret,
        owned_resources={"svc-lab-1"},
    )
    client = TestClient(create_app(engagement_service=eng, defense_controller=defense, delegation_secret=secret))

    # Discovery & health
    assert client.get("/health").json()["plugin_id"] == "xgpu-artex"
    assert client.get("/manifest").json()["id"] == "xgpu-artex"

    # Missing Bearer token -> 401
    r_missing = client.post(
        "/operations/execute",
        json={
            "operation_id": "op-1",
            "operation_name": "artex.plan",
            "input": {"engagement_id": "eng-1", "project_id": 5, "allowed_targets": ["lab.local"]},
        },
    )
    assert r_missing.status_code == 401

    # Wrong scope (artex:read cannot run artex.plan requiring artex:plan) -> 403
    read_tok = _mint_core_delegation_token(secret=secret, audience="xgpu-artex", scopes=["artex:read"], project_id=5)
    r_denied = client.post(
        "/operations/execute",
        json={
            "operation_id": "op-2",
            "operation_name": "artex.plan",
            "input": {"engagement_id": "eng-1", "project_id": 5, "allowed_targets": ["lab.local"]},
        },
        headers={"Authorization": f"Bearer {read_tok}"},
    )
    assert r_denied.status_code == 403

    # Full authorized engagement lifecycle: plan -> authorize -> start -> status -> emergency stop
    full_tok = _mint_core_delegation_token(
        secret=secret,
        audience="xgpu-artex",
        scopes=["artex:plan", "artex:run", "artex:read", "artex:stop", "pod:triage"],
        project_id=5,
    )
    headers = {"Authorization": f"Bearer {full_tok}"}

    r_plan = client.post(
        "/operations/execute",
        json={
            "operation_id": "op-plan",
            "operation_name": "artex.plan",
            "input": {
                "engagement_id": "eng-1",
                "project_id": 5,
                "allowed_targets": ["lab.local"],
                "artifact_digest": digest,
            },
        },
        headers=headers,
    )
    assert r_plan.status_code == 200
    assert r_plan.json()["output"]["revision"] == 1

    # Authorize revision out-of-band before starting
    eng.authorize_revision(engagement_id="eng-1", revision=1, approver="sec-lead")

    r_start = client.post(
        "/operations/execute",
        json={
            "operation_id": "op-start",
            "operation_name": "artex.start",
            "input": {"engagement_id": "eng-1", "project_id": 5, "idempotency_key": "idem-1"},
        },
        headers=headers,
    )
    assert r_start.status_code == 200
    run_id = r_start.json()["output"]["run_id"]
    assert r_start.json()["output"]["state"] == "RUNNING"

    r_status = client.post(
        "/operations/execute",
        json={"operation_id": "op-status", "operation_name": "artex.status", "input": {"engagement_id": "eng-1", "project_id": 5}},
        headers=headers,
    )
    assert r_status.status_code == 200
    assert r_status.json()["output"]["runs"][0]["run_id"] == run_id

    r_stop = client.post(
        "/operations/execute",
        json={"operation_id": "op-stop", "operation_name": "artex.stop", "input": {"engagement_id": "eng-1", "project_id": 5}},
        headers=headers,
    )
    assert r_stop.status_code == 200
    assert run_id in r_stop.json()["output"]["stopped_run_ids"]

    # Capability endpoint: pod.defense.triage with signed telemetry event
    sig = sign_event(emitter_secret, event_id="ev-1", project_id=5, emitter_id="ebpf-1", target_resource="svc-lab-1")
    r_cap = client.post(
        "/capabilities/pod.defense.triage",
        json={
            "event_id": "ev-1",
            "project_id": 5,
            "emitter_id": "ebpf-1",
            "signature": sig,
            "event_type": "suspicious_egress",
            "source_ip": "198.51.100.22",
            "target_resource": "svc-lab-1",
            "detail": "burst egress detected",
        },
        headers=headers,
    )
    assert r_cap.status_code == 200
    assert r_cap.json()["target_resource"] == "svc-lab-1"


def test_production_startup_requires_delegation_secret(monkeypatch):
    import pytest

    monkeypatch.delenv("XGPU_DELEGATION_SECRET", raising=False)
    monkeypatch.setenv("XGPU_ENV", "production")
    with pytest.raises(RuntimeError, match="XGPU_DELEGATION_SECRET"):
        create_app()

    deferred = create_app(_defer_startup_check=True)
    with pytest.raises(RuntimeError, match="XGPU_DELEGATION_SECRET"), TestClient(deferred):
        pass

    with pytest.raises(RuntimeError, match="XGPU_ARTEX_EMITTER_SECRET"):
        create_app(delegation_secret="programmatic-secret")

    monkeypatch.setenv("XGPU_ARTEX_EMITTER_SECRET", "emitter-secret")
    injected = create_app(delegation_secret="programmatic-secret")
    with TestClient(injected) as c:
        assert c.get("/health").status_code == 200


