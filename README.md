# xgpu-plugin-artex

Out-of-process **XGPU Artex** (Stage **A1**: `ART03`, `ART04`) & **Pod-Artex** (Stage **A2**: `POD01`, `POD02`, `ART05`, `POD03`) security plugin.

- Requires `xgpu-infra` (`inherit_permissions: false`) — never inherits `infra:destroy`, and has zero mandatory dependency on `xgpu-harness`.
- Enforces target scope revisions, SEC08 digest-pinned admission, out-of-band budget & emergency stop, separate hypothesis vs confirmed finding validation, shadow-mode triage, blast-radius/TTL-bounded defensive actions, and reproducible red/blue quality gates.
