# xgpu-plugin-artex

Out-of-process **XGPU Artex** (Stage **A1**: `ART03`, `ART04`) & **Pod-Artex** (Stage **A2**: `POD01`, `POD02`, `ART05`, `POD03`) security plugin.

- Requires `xgpu-infra` (`inherit_permissions: false`) — never inherits `infra:destroy`, and has zero mandatory dependency on `xgpu-harness`.
- Enforces target scope revisions, SEC08 digest-pinned admission, out-of-band budget & emergency stop, separate hypothesis vs confirmed finding validation, shadow-mode triage, blast-radius/TTL-bounded defensive actions, and reproducible red/blue quality gates.

## Delegation and signing keys (fail-closed)

- `XGPU_DELEGATION_SECRET` is **required**: the plugin refuses to start without it. It must equal `XGPU_DELEGATION_SECRET` of XGPU Core (a key used only for delegation, never Core's `SECRET_KEY`).
- `XGPU_ARTEX_EMITTER_SECRET` (signs Pod-Artex telemetry events) is required too; there is no built-in default.
- `XGPU_PLUGIN_INSECURE_DEV_MODE=true` skips token verification and uses an ephemeral emitter key, for local development only; it is ignored when `XGPU_ENV=production`.

## Running as a container

Every release publishes `ghcr.io/tbs093a/xgpu-plugin-artex:<version>` (and `:latest`). The service
listens on port 8000. Environment:

- `XGPU_DELEGATION_SECRET`: the backend's delegation key (required).
- `XGPU_ARTEX_EMITTER_SECRET`: signs emitted reactions (required outside dev mode).

```bash
docker run -d -p 8000:8000 -e XGPU_DELEGATION_SECRET=... ghcr.io/tbs093a/xgpu-plugin-artex:latest
```

Then install it in xgpu: Plugins -> Available on GitHub -> Install, with the service URL the
backend reaches (in docker compose: `http://xgpu-plugin-artex:8000`).
