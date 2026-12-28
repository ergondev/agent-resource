<p align="center">
  <img src="favicon.svg" alt="agent-resource icon" width="96" height="96">
</p>

# agent-resource

Standalone, pluggable Rust workspace for agent cgroup management, memory and CPU headroom governance, brokered capability grants, and host resource safety under [Agent Foundry](https://github.com/ergondev/agent-foundry).

## Workspace Crates

| Crate | Path | Purpose |
| --- | --- | --- |
| `agent-resource-core` | `crates/core` | Linux cgroup v2 readers, systemd limit validation, host memory/CPU headroom policies, `/proc` telemetry, Kubernetes API helpers, and optional SQLite state readers. |
| `agent-resource-broker` | `crates/broker` | Generic broker subsystems: pod resize ledger, thread-scoped grants, SSH certificate leases and local signer, delegation admissions, network access grants, LAN egress grants, exec brokerage, approval failover, and pluggable trait boundaries. |
| `agent-resource` | `crates/agent-resource` | Reusable library (`agent_resource`) and CLI/server binary (`agent-resource`) exposing `agent`, `collector`, `host-field-reader`, `approval-reader`, `approval-reader-db`, `ssh-signer`, and `broker` tiers with Axum router extension hooks. |

## Pluggable Traits

`agent-resource-broker` defines trait boundaries so downstream deployments can attach custom storage, policy, telemetry, or secret backends without forking the workspace:

- `ApprovalBackend` (`agent_resource_broker::approval_backend`): Pluggable interactive approval submission (`ApprovalCardSink`) and owner decision lookup (`ApprovalDecisionSource`) using the `agent_resource_core::approval_contract` wire schema. Ships with `NoopApprovalBackend`, `InMemoryApprovalBackend`, and `HttpApprovalBackend`.
- `HostMemoryProvider` (`agent_resource::broker_server`): Pluggable per-node host memory snapshot provider on `BrokerExtensions::host_memory_provider`, allowing multi-node deployments to supply live memory telemetry for remote nodes instead of failing closed.
- `ApprovalMirror` (`agent_resource_broker::approval_mirror`): Mirror answered owner approvals from an external database or state store. Ships with `NoopApprovalMirror`.
- `ExternalNodePolicy` (`agent_resource_broker::ssh_policy`): Authorize external SSH nodes outside Kubernetes and map allowed principals. Ships with `StaticExternalNodePolicy` (configurable via `SSH_EXTERNAL_NODES_JSON`).
- `SecretGateClient` (`agent_resource_broker::secret_gate`): Forward authenticated pod `/secrets/request` calls to a secret gate service. Ships with `DisabledSecretGate` (returns `503 Service Unavailable`).
- `TelemetrySink` (`agent_resource_broker::telemetry`): Record choice-hook and compaction events and render Prometheus exposition lines. Ships with `PodTelemetry`.

## Axum Router Extension Hooks

`agent_resource` exports builder and runner functions that let downstream binaries mount custom HTTP routes, custom `/secrets/request` handlers, extra Prometheus metrics, and custom approval-reader endpoints on top of the generic servers:

- `broker_server::broker_router_with_extensions(state, extra_routes)` and `broker_server::run_broker_with_extensions(BrokerExtensions { ... })`: Merge custom Axum routes onto the broker router, inject pluggable trait implementations, and append custom metrics via `BrokerState::extra_metrics`. When `BrokerState::secret_gate` is `None`, `/secrets/request` is left unmounted so downstream callers can supply their own route.
- `approval_reader::approval_db_router_with_extensions(state, extra_routes)` and `approval_reader::run_approval_reader_with_extensions(...)`: Mount custom read-only approval endpoints on the `approval-reader-db` tier and register additional proxy paths on the `approval-reader` tier.
- `run_ssh_signer_with_policy(policy)`: Start the SSH certificate signer with a custom `ExternalNodePolicy`.

## CLI and Server Tiers

The `agent-resource` binary dispatches by CLI subcommand or `AGENT_TIER`:

- Subcommands: `approval-reader-probe` (`approval-reader-probe (live|ready) <service>`), `ssh-signer-health`.
- Server tiers (`AGENT_TIER`): `agent` (default when unset), `collector`, `host-field-reader`, `approval-reader`, `approval-reader-db`, `ssh-signer`, `broker`.

## Structured Interactive Approvals (v0.3)

`agent-resource-core::approval_contract` defines a generic, `snake_case` JSON contract (`schema_version: 1`) for interactive owner approval cards with parameter handback:

- **Controls & strict bounds**: `duration_select` (SSH lease/extend, network access, LAN egress, pod exec timeout), `memory_slider` (with live `MemoryHeadroomHint`), and `cpu_slider` (pod and host raises). Unrequested granted parameters and unexpected `extra` keys are rejected (`403 policy_ceiling_exceeded`), and every applied memory/CPU value is re-clamped to server policy maximums.
- **Tamper resistance & expiry**: `compute_request_hash` hashes the canonical JSON of `(schema_version, action, grant_scope, subject, target, controls)` with SHA-256. Each submitted request receives a server-generated random `approval_id` (`appr-<32 hex>`, validated against `^[A-Za-z0-9_-]{1,128}$`, `400 invalid_approval_id`) stored in a bounded request store. Decisions are validated against the stored request's original `request_hash` and `expires_at` (`403 approval_unknown`, `403 approval_mismatch`, `403 approval_pending`, `403 approval_expired`), enforcing `actor_kind == "owner"`, `settled == true`, matching `approval_id`, `decided_at <= now + 60s`, and action-scoped lineage decline checks.
- **Owner-modified handback & live headroom**: Handlers apply the owner's granted duration (rounded down with a 1-minute minimum for minute-granular grants), exact-byte systemd `MemoryMax`/`MemoryHigh`, or CPU limit rather than the agent's original request. On every pod and host memory raise path (including `GET /self` and durable grant re-application), the server recomputes live `HostMemorySnapshot` headroom (reading real unit `MemoryMax` from systemd/cgroup on the host agent, never trusting caller-supplied current limits), clamps to live headroom (returning `grantedBytes`, `appliedBytes`, and `clamped`), and fails closed with `503 host_telemetry_unavailable` when live telemetry is missing or zero, `503 unit_memory_unavailable` when the host unit's current limit cannot be read, or `409 headroom_exhausted` when live headroom cannot satisfy the minimum raise. Durable `ThreadGrant` state is persisted only after the resize succeeds.
- **Fail-closed exec & single-use enforcement**: `/exec/run` fails closed with `503 approval_unsupported` unless a structured approval backend or callback verifier is configured and a validated grant exists. All privileged actions (`ssh_lease`, `ssh_extend`, `access_grant`, `lan_egress`, `pod_exec`, `pod_raise`, `host_raise`) atomically claim `<use_kind>:<approval_id>` in the broker or file-backed host `Ledger` (`409 approval_spent` on replay). Signed callbacks reject replays (`409 callback_replay`), stale older timestamps (`409 stale_callback_decision`), and approvals attempting to overwrite a terminal decline (`409 decline_is_final`). Backend errors are logged server-side and returned as sanitized `502 approval_backend_error` responses.

### Approval Backend Configuration

Configure the generic HTTP backend or inject a custom `Arc<dyn ApprovalBackend>` via `BrokerExtensions::approval_backend`:

| Environment Variable | Applies To | Description |
| --- | --- | --- |
| `APPROVAL_BACKEND_URL` | `broker`, `agent` | Base URL for `HttpApprovalBackend` (`POST /v1/approvals/requests`, `GET /v1/approvals/requests/{id}/decision`, `GET /v1/approvals/decisions/{id}`, `GET /v1/approvals/lineage`, `POST /v1/approvals/requests/{id}/cancel`). Requires `https://` except loopback (`127.0.0.1`, `localhost`, `::1`). |
| `APPROVAL_BACKEND_ALLOW_INSECURE_HTTP` | `broker`, `agent` | Optional boolean (`true`/`1`) allowing non-loopback `http://` URLs for `HttpApprovalBackend` (default `false`). |
| `APPROVAL_BACKEND_TOKEN_FILE` | `broker`, `agent` | Optional path to a non-empty bearer token file (re-read on each request to support secret rotation). |
| `APPROVAL_CALLBACK_HMAC_SECRET_FILE` | `broker` | Optional path to a shared HMAC-SHA256 secret file. When set, mounts `POST /v1/approvals/callback`, verifying `X-Approval-Timestamp` (RFC 3339, +-5 minute skew), replay protection (`409 callback_replay`), and constant-time `X-Approval-Signature: sha256=<hex>` over `<timestamp>.<raw_body>`. |
| `APPROVAL_SELF_TEST_REQUIRED` | `broker`, `agent` | Optional boolean (`true`/`1`, default `true`) controlling whether startup runs approval reader, approval backend, and HMAC secret self-tests. On `broker`, local misconfigurations fail fast and transient reader/backend network outages degrade with metrics when another approval source is healthy. On `agent`, any backend outage stops startup. |
| `OWNER_DENY_RETENTION_TTL` | `broker` | Retention TTL for cached `Declined` owner decisions in `CallbackDecisionCache` (default `7d` / `604800s`, matching max grant lifetime). |
| `AGENT_RESOURCE_HOST_LEDGER_PATH` | `agent` | Path to the persistent JSON `FileLedger` for single-use host raise approval claims (defaults to `$XDG_STATE_HOME/agent-resource/host-ledger.json`, `$HOME/.local/state/agent-resource/host-ledger.json`, or `/var/lib/agent-resource/host-ledger.json`). |
| `RESOURCE_SEAL_STATE_PATH` | `broker` | Optional path to the durable JSON `FileResourceSealStore` file (with sibling `.lock` file) so resource seals and budgets survive broker restarts. When unset, the broker logs a warning and falls back to an in-memory store. |

## Resource Sealing & MCP Server (v0.4)

- **Multi-dimensional resource sealing** (`agent_resource_core::resource_seal`, `agent_resource_broker::resource_seal`): Seal resource usage across nested scopes (`Project`, `Thread`, `MicroTask`) with durable state persistence via `FileResourceSealStore` (`RESOURCE_SEAL_STATE_PATH`), strict ceiling enforcement, and budget tracking across broker restarts.
- **Stateless Streamable HTTP MCP server with fail-closed ACLs** (`agent_resource_broker::mcp_server`, `agent_resource_broker::mcp_acl`): Expose broker capabilities over stateless Streamable HTTP MCP with multi-layer, fail-closed access control lists.

## Autonomous Project Access & Storage Contracts (v0.5)

- **`project-access-v1`** (`agent_resource_core::project_access`, `agent_resource_broker::project_access`): Autonomous project-scoped secret and bucket access policy contract (`schemas/project-access-v1.schema.json`).
- **`storage-mount-v1` and `external-mounts-v1`** (`agent_resource_core::storage_mount`): Canonical Draft 2020-12 JSON Schema (`schemas/storage-mount-v1.schema.json`) covering host-managed XFS mounts, ephemeral scratch contracts, XFS snapshot manifests, and repair events. External mounts (`class: "external"`) reserve `/external/{mount_id}` with lowercase IDs matching `^[a-z0-9][a-z0-9._-]{0,63}$` aligned with `agent-depot`'s `external-mounts-v1`.
- **Compatibility manifest** (`compatibility.json`): Declares `agent-foundry.compatibility.v1` metadata, repository version, exported contract schemas (`storage-mount-v1`, `approval-contract-v1`, `project-access-v1`), and peer compatibility ranges (`agent-foundry`, `agent-depot`, `agent-toolset`).
- **XFS mount lifecycle** (`agent_resource_core::xfs_mount`): Validates block devices, enforces `nosuid`/`nodev` and access-mode options, guards against symlinks with `O_NOFOLLOW` traversal, verifies `/proc/self/mountinfo` entries, and distinguishes confirmed kernel corruption rejections (`Structure needs cleaning` / `Bad message`) from transient failures.
- **Live XFS snapshots** (`agent_resource_core::xfs_snapshot`): Point-in-time volume snapshots with `lvm_thin` (atomic via filesystem freeze, `clean_freeze: true`) or `xfs_reflink` (best-effort via `syncfs` + `cp --reflink`, `clean_freeze: false`), emitting validated `XfsSnapshotManifestV1` records.
- **Automated offline `xfs_repair` self-healing** (`agent_resource_core::xfs_repair`): Safety-gated corruption detection and offline `xfs_repair` orchestration with structured `XfsRepairEventV1` audit events.

### Reliability & Shutdown Configuration

| Environment Variable | Applies To | Description |
| --- | --- | --- |
| `DRAIN_GRACE_PERIOD` | `broker`, `agent` | Pre-stop readiness propagation window after `SIGTERM`/`SIGINT` during which `/readyz` returns `503 Service Unavailable` while new connections are still accepted so load balancers can drain endpoints (default `500ms`). |
| `DRAIN_TIMEOUT` | `broker`, `agent`, `approval-reader`, `approval-reader-db`, `ssh-signer` | Maximum time to wait for in-flight HTTP, mTLS, or Unix-socket connections and background loops to drain after stopping accept (default `30s` for HTTP/mTLS and Unix socket). |
| `EXPIRY_REAP_INTERVAL` | `broker` | Interval between periodic expiry-reaper sweeps for LAN egress grants, thread grants, and SSH leases (default `15s`, maximum `1h`). |
| `SOCKET_LOCK_TIMEOUT` | `ssh-signer` | Maximum time to wait when acquiring the exclusive Unix-socket lock file during restart handoff (default `5s`). |

## Core Feature Flags

`agent-resource-core` enables all features by default. Disable default features for a minimal Linux cgroup, policy, and approval contract crate.

| Feature | Default | Modules | Extra Dependencies |
| --- | --- | --- | --- |
| `kube` | Yes | `kube`, `podstorage`, `hostfield`, `tls` | `base64`, `reqwest`, `rustls`, `rustls-pemfile`, `tokio`, `x509-parser` |
| `t3-state` | Yes | `t3state` | `rusqlite` (bundled), `url` |
| `herdr` | Yes | `herdr` | None |

## Quick Usage

Add the crates you need to `Cargo.toml`:

```toml
[dependencies]
agent-resource-core = { git = "https://github.com/ergondev/agent-resource", package = "agent-resource-core" }
agent-resource-broker = { git = "https://github.com/ergondev/agent-resource", package = "agent-resource-broker" }
agent-resource = { git = "https://github.com/ergondev/agent-resource", package = "agent-resource" }

# Minimal core without Kubernetes or SQLite dependencies:
# agent-resource-core = { git = "https://github.com/ergondev/agent-resource", package = "agent-resource-core", default-features = false }
```

Validate a systemd limit request and evaluate an auto-raise policy:

```rust
use agent_resource_core::limits::{LimitRequest, Policy};
use agent_resource_core::memory_policy::{AutoRaisePolicy, HostMemorySnapshot};
use agent_resource_core::units::{cpu_reserve, parse_limit};

fn example() -> Result<(), String> {
    let policy = Policy {
        total_ram_bytes: 64 << 30,
        ..Default::default()
    };
    let req = LimitRequest {
        unit: "agents-build.slice".into(),
        memory_high: "8G".into(),
        memory_max: "12G".into(),
        cpu_quota: "400%".into(),
        ..Default::default()
    };
    let props = policy.validate(&req)?;
    assert!(props.contains_key("MemoryHigh"));

    let target = parse_limit("12G").map_err(|e| e.to_string())?;
    let host = HostMemorySnapshot::read_local();
    let _decision = AutoRaisePolicy::default().evaluate(8 << 30, target.v, &host);
    let _reserved_cpus = cpu_reserve(16);
    Ok(())
}
```

## Development

Run formatting, lints, and unit tests for both full and minimal feature sets:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets --no-default-features -- -D warnings
cargo test --workspace --all-features
cargo test --workspace --no-default-features
```

## License

Licensed under the [MIT License](LICENSE).
