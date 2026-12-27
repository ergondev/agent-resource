pub mod agent;
pub mod alerts;
pub mod approval;
pub mod approval_contract;
pub mod cgroup;
pub mod cpu;
pub mod cpulimits;
pub mod dbus;
pub mod defaults;
pub mod defaultsync;
#[cfg(feature = "herdr")]
pub mod herdr;
#[cfg(feature = "kube")]
pub mod hostfield;
pub mod icon;
#[cfg(feature = "kube")]
pub mod kube;
pub mod limits;
pub mod lock;
pub mod memory_policy;
pub mod metrics;
pub mod nodetree;
pub mod orchestrator;
pub mod panealert;
pub mod persist;
pub mod pods;
#[cfg(feature = "kube")]
pub mod podstorage;
pub mod procgroups;
pub mod proctree;
pub mod project_access;
pub mod resource_seal;
pub mod storage_mount;
#[cfg(feature = "t3-state")]
pub mod t3state;
pub mod text;
#[cfg(feature = "kube")]
pub mod tls;
pub mod units;
pub mod warner;
pub mod window;
pub mod xfs_mount;
pub mod xfs_repair;
pub mod xfs_snapshot;

use std::net::SocketAddr;

/// Parses a TCP listen address, accepting both full `ip:port` (including IPv6 `[::]:port`)
/// and Go-style `:port` (normalized to `0.0.0.0:port`).
pub fn parse_listen_addr(s: &str) -> Result<SocketAddr, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty listen address".to_string());
    }
    let normalized = if trimmed.starts_with(':') {
        format!("0.0.0.0{trimmed}")
    } else {
        trimmed.to_string()
    };
    normalized
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid socket address {trimmed:?}: {e}"))
}

#[cfg(test)]
mod listen_addr_tests {
    use super::parse_listen_addr;

    #[test]
    fn parses_go_style_and_explicit_socket_addrs() {
        assert_eq!(
            parse_listen_addr(":8080").unwrap().to_string(),
            "0.0.0.0:8080"
        );
        assert_eq!(
            parse_listen_addr(" :8081 ").unwrap().to_string(),
            "0.0.0.0:8081"
        );
        assert_eq!(
            parse_listen_addr("127.0.0.1:8082").unwrap().to_string(),
            "127.0.0.1:8082"
        );
        assert_eq!(
            parse_listen_addr("[::]:8083").unwrap().to_string(),
            "[::]:8083"
        );
        assert!(parse_listen_addr("").is_err());
        assert!(parse_listen_addr(":notaport").is_err());
    }
}
