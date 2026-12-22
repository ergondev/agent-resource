<p align="center">
  <img src="favicon.svg" alt="agent-resource icon" width="96" height="96">
</p>

# agent-resource

Standalone, pluggable Rust crate for agent cgroup management, memory and CPU headroom governance, and host resource safety under [Agent Foundry](https://github.com/ergondev/agent-foundry).

## Overview

`agent-resource-core` provides deterministic resource guardrails for autonomous agent workloads on shared Linux hosts:

- **Cgroup v2 governance:** Read cgroup memory, CPU, and PSI counters, and validate or apply systemd resource limits via D-Bus or drop-in files.
- **Headroom policies:** Evaluate host RAM, swap, PSI pressure, and CPU reserves before admitting or raising limits on heavy workloads.
- **Process and node telemetry:** Walk `/proc` process trees and host cgroup hierarchies, and export Prometheus metrics (`agent_resource_*`).
- **Pluggable integrations:** Enable or disable Kubernetes, SQLite orchestrator state, and Unix-socket enrichers with Cargo feature flags.

## Feature Flags

`agent-resource-core` enables all features by default. Disable default features for a minimal Linux cgroup and policy crate.

| Feature | Default | Modules | Extra Dependencies |
| --- | --- | --- | --- |
| `kube` | Yes | `kube`, `podstorage`, `hostfield`, `tls` | `base64`, `reqwest`, `rustls`, `rustls-pemfile`, `tokio`, `x509-parser` |
| `t3-state` | Yes | `t3state` | `rusqlite` (bundled), `sha2`, `url` |
| `herdr` | Yes | `herdr` | None |

## Quick Usage

Add `agent-resource-core` to your `Cargo.toml`:

```toml
[dependencies]
# Full feature set (default)
agent-resource-core = { git = "https://github.com/ergondev/agent-resource", package = "agent-resource-core" }

# Minimal core without Kubernetes or SQLite dependencies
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
