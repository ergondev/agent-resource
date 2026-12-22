<p align="center">
  <img src="favicon.svg" alt="agent-resource icon" width="96" height="96">
</p>

# agent-resource

Standalone, pluggable Rust crate for agent cgroup management, memory and CPU headroom governance, and host resource safety under [Agent Foundry](https://github.com/ergondev/agent-foundry).

## Overview

`agent-resource` provides deterministic resource guardrails for autonomous agent workloads running on shared hosts:

- **Cgroup governance:** Isolate builds, tests, and tool runs with explicit memory and CPU limits.
- **Headroom checks:** Measure available memory, swap, and load before admitting heavy jobs.
- **Host safety:** Prevent runaway processes and out-of-memory cascades from affecting neighbouring workloads.

## Status

This repository is newly bootstrapped. Implementation and crate releases will follow.

## License

Licensed under the [MIT License](LICENSE).
