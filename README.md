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

- **Controls**: `duration_select` (SSH lease/extend, network access, LAN egress, pod exec timeout), `memory_slider` (with live `MemoryHeadroomHint`), and `cpu_slider` (pod and host raises).
- **Tamper resistance**: `compute_request_hash` hashes the canonical JSON of `(schema_version, action, grant_scope, subject, target, controls)` with SHA-256. `validate_structured_decision` enforces `actor_kind == "owner"`, `settled == true`, matching `request_hash`, freshness/expiry windows, and `[min, max]` parameter bounds.
- **Owner-modified handback**: Handlers apply the owner's granted duration, memory, or CPU value rather than the agent's original request. For memory raises, the broker and host agent recompute live `HostMemorySnapshot` headroom at apply time, clamp to live headroom (returning `grantedBytes`, `appliedBytes`, and `clamped`), and fail closed with `409 headroom_exhausted` when live headroom cannot satisfy the minimum raise.
- **Single-use enforcement**: One-shot actions (`ssh_lease`, `ssh_extend`, `access_grant`, `lan_egress`, `pod_exec`, `host_raise`) atomically claim `<use_kind>:<approval_id>` in the broker/host `Ledger` before executing the privileged side effect.

### Approval Backend Configuration

Configure the generic HTTP backend or inject a custom `Arc<dyn ApprovalBackend>` via `BrokerExtensions::approval_backend`:

| Environment Variable | Applies To | Description |
| --- | --- | --- |
| `APPROVAL_BACKEND_URL` | `broker`, `agent` | Base URL for `HttpApprovalBackend` (`POST /v1/approvals/requests`, `GET /v1/approvals/requests/{id}/decision`, `GET /v1/approvals/decisions/{id}`, `GET /v1/approvals/lineage`, `POST /v1/approvals/requests/{id}/cancel`). |
| `APPROVAL_BACKEND_TOKEN_FILE` | `broker`, `agent` | Optional path to a bearer token file (re-read on each request to support secret rotation). |
| `APPROVAL_CALLBACK_HMAC_SECRET_FILE` | `broker` | Optional path to a shared HMAC-SHA256 secret file. When set, mounts `POST /v1/approvals/callback`, verifying `X-Approval-Timestamp` (RFC 3339, +-5 minute skew) and constant-time `X-Approval-Signature: sha256=<hex>` over `<timestamp>.<raw_body>`. |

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
