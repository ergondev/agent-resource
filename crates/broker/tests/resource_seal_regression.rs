use std::sync::Arc;

use agent_resource_broker::resource_seal::*;
use agent_resource_core::cgroup::Pressure;
use agent_resource_core::memory_policy::HostMemorySnapshot;
use agent_resource_core::resource_seal::*;
use chrono::Utc;

const GIB: u64 = 1 << 30;

fn mem(b: u64) -> ResourceBudget {
    ResourceBudget {
        memory_max_bytes: Some(b),
        ..Default::default()
    }
}

fn seal(b: ResourceBudget) -> ResourceSeal {
    ResourceSeal::sealed(b, "owner", "cap", Utc::now())
}

fn calm_host() -> HostResourceSnapshot {
    HostResourceSnapshot {
        memory: HostMemorySnapshot {
            total_bytes: 128 * GIB,
            available_bytes: 96 * GIB,
            swap_total_bytes: 16 * GIB,
            swap_free_bytes: 16 * GIB,
            psi_some: Pressure::default(),
            psi_full: Pressure::default(),
            psi_available: true,
        },
        cpu_total_milli: 32_000,
        cpu_available_milli: 28_000,
        cpu_psi_some: Pressure::default(),
        cpu_psi_full: Pressure::default(),
        cpu_psi_available: true,
        storage_total_bytes: 1000 * GIB,
        storage_available_bytes: 800 * GIB,
        storage_total_inodes: 10_000_000,
        storage_available_inodes: 9_000_000,
        io_psi_some: Pressure::default(),
        io_psi_full: Pressure::default(),
        io_psi_available: true,
    }
}

fn mk() -> (ResourceSealBroker, Arc<RecordingResourceSealEnforcer>) {
    let e = Arc::new(RecordingResourceSealEnforcer::new());
    (
        ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            e.clone(),
            ExtensionHeadroomPolicy::default(),
        ),
        e,
    )
}

#[tokio::test]
async fn h2_unsealed_set_seal_cannot_install_child_budget_above_parent() {
    let (b, e) = mk();
    let n = Utc::now();
    b.seal_scope(ResourceScope::project("p"), seal(mem(16 * GIB)), n)
        .await
        .unwrap();
    let err = b
        .seal_scope(
            ResourceScope::thread("p", "t"),
            ResourceSeal::unsealed(mem(900 * GIB)),
            n,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::ParentSealViolation(_)));
    assert_eq!(e.applied().len(), 1);
    assert!(
        b.get_scope(&ResourceScope::thread("p", "t"))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn h2_sealing_clamps_self_and_children_and_enforces() {
    let (b, e) = mk();
    let n = Utc::now();
    let (p, t) = (ResourceScope::project("p"), ResourceScope::thread("p", "t"));
    b.set_budget(p.clone(), mem(64 * GIB), n).await.unwrap();
    b.set_budget(t.clone(), mem(64 * GIB), n).await.unwrap();

    let r = b.seal_scope(p.clone(), seal(mem(GIB)), n).await.unwrap();
    assert_eq!(r.budget.memory_max_bytes, Some(GIB));

    let child = b.get_scope(&t).await.unwrap().unwrap();
    assert_eq!(child.budget.memory_max_bytes, Some(GIB));

    let applied = e.applied();
    let last_p = applied.iter().rev().find(|(s, _)| s == &p).unwrap();
    let last_t = applied.iter().rev().find(|(s, _)| s == &t).unwrap();
    assert_eq!(last_p.1.memory_max_bytes, Some(GIB));
    assert_eq!(last_t.1.memory_max_bytes, Some(GIB));
}

#[tokio::test]
async fn h3_omitted_dimensions_inherit_sealed_limits() {
    let (b, _) = mk();
    let n = Utc::now();
    let t = ResourceScope::thread("p", "t");
    b.seal_scope(ResourceScope::project("p"), seal(mem(GIB)), n)
        .await
        .unwrap();
    b.seal_scope(t.clone(), seal(mem(GIB)), n).await.unwrap();

    let r = b.set_budget(t, ResourceBudget::default(), n).await.unwrap();
    assert!(r.seal.sealed);
    assert_eq!(r.budget.memory_max_bytes, Some(GIB));
}

#[tokio::test]
async fn h3_h4_pressure_caps_cannot_be_stripped_without_approval() {
    let (b, _) = mk();
    let n = Utc::now();
    let t = ResourceScope::thread("p", "t");
    let c = ResourceBudget {
        pressure: Some(PressureThresholds::conservative_default()),
        ..Default::default()
    };
    b.seal_scope(t.clone(), seal(c), n).await.unwrap();

    // Stripping via empty PressureThresholds::default() must preserve existing caps
    // (merge field-by-field, never wipe).
    let out = b
        .extend_scope(
            ScopeExtendRequest {
                scope: t.clone(),
                requested: ResourceBudget {
                    pressure: Some(PressureThresholds::default()),
                    ..Default::default()
                },
                reason: "attempt strip".into(),
                approval_id: None,
                owner_approved: false,
            },
            &calm_host(),
            n,
        )
        .await
        .unwrap();
    let rec = out.record.unwrap();
    assert_eq!(
        rec.budget.pressure,
        Some(PressureThresholds::conservative_default())
    );

    // Relaxing an explicit pressure threshold must require owner approval.
    let relaxed = ResourceBudget {
        pressure: Some(PressureThresholds {
            memory: Some(PressureCap {
                some_avg60: Some(90.0),
                full_avg60: Some(90.0),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let out2 = b
        .extend_scope(
            ScopeExtendRequest {
                scope: t,
                requested: relaxed,
                reason: "relax psi".into(),
                approval_id: None,
                owner_approved: false,
            },
            &calm_host(),
            n,
        )
        .await
        .unwrap();
    assert!(matches!(
        out2.evaluation,
        ExtensionEvaluation::RequiresOwnerApproval { .. }
    ));
}

#[tokio::test]
async fn h4_no_telemetry_denies_cpu_io_swap_memory_high() {
    let (b, _) = mk();
    let req = ResourceBudget {
        cpu_milli: Some(4000),
        io_read_bps: Some(u64::MAX),
        io_write_iops: Some(u64::MAX),
        swap_max_bytes: Some(u64::MAX),
        memory_high_bytes: Some(u64::MAX),
        ..Default::default()
    };
    let out = b
        .extend_scope(
            ScopeExtendRequest {
                scope: ResourceScope::project("p"),
                requested: req,
                reason: "x".into(),
                approval_id: None,
                owner_approved: false,
            },
            &HostResourceSnapshot::unavailable(),
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(matches!(
        out.evaluation,
        ExtensionEvaluation::Denied { ref code, .. }
            if code.starts_with("host_")
                && (code.ends_with("_unknown") || code.ends_with("_unavailable"))
    ));
}

#[tokio::test]
async fn m1_dotdot_scope_rejected_before_cgroup_write() {
    assert!(ResourceScope::parse_path("project/..").is_err());
    assert!(ResourceScope::parse_path("project/.").is_err());
    assert!(ResourceScope::parse_path("project/victim/thread/..").is_err());
    assert!(ResourceScope::parse_path("project/.hidden").is_err());
    assert!(ResourceScope::parse_path("project/-leading-dash").is_err());

    // Even if constructed manually, set_budget validates before touching cgroups.
    let d = tempfile::tempdir().unwrap();
    let b = ResourceSealBroker::new(
        Arc::new(MemResourceSealStore::new()),
        Arc::new(CgroupV2ResourceSealEnforcer::new(d.path(), None)),
        ExtensionHeadroomPolicy::default(),
    );
    let err = b
        .set_budget(ResourceScope::project(".."), mem(4096), Utc::now())
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::Validation(_)));
    assert!(!d.path().join("memory.max").exists());
}

#[tokio::test]
async fn h5_capacity_and_history_bounds_enforced() {
    let limits = ResourceSealLimits {
        max_total_scopes: 10,
        max_scopes_per_project: 4,
        max_history_per_scope: 5,
        max_reason_len: 64,
    };
    let store = Arc::new(MemResourceSealStore::with_limits(limits));
    let b = ResourceSealBroker::new(
        store,
        Arc::new(NoopResourceSealEnforcer),
        ExtensionHeadroomPolicy::default(),
    );
    let n = Utc::now();

    // Per-project cap (4 scopes: project + 3 threads; 4th thread fails closed).
    b.set_budget(ResourceScope::project("p0"), mem(GIB), n)
        .await
        .unwrap();
    for i in 0..3 {
        b.set_budget(
            ResourceScope::thread("p0", format!("t{i}")),
            mem(GIB / 8),
            n,
        )
        .await
        .unwrap();
    }
    let per_proj_err = b
        .set_budget(ResourceScope::thread("p0", "t-overflow"), mem(GIB / 8), n)
        .await
        .unwrap_err();
    assert!(matches!(per_proj_err, ScopeStoreError::CapacityExceeded(_)));

    // Total cap (10 scopes total: 4 in p0, 6 more projects; 7th fails closed).
    for i in 1..=6 {
        b.set_budget(ResourceScope::project(format!("p{i}")), mem(GIB), n)
            .await
            .unwrap();
    }
    let total_err = b
        .set_budget(ResourceScope::project("p-overflow"), mem(GIB), n)
        .await
        .unwrap_err();
    assert!(matches!(total_err, ScopeStoreError::CapacityExceeded(_)));

    // Extension history ring buffer capped at 5.
    let s = ResourceScope::project("p1");
    for _ in 0..12 {
        b.extend_scope(
            ScopeExtendRequest {
                scope: s.clone(),
                requested: mem(GIB),
                reason: "noop".into(),
                approval_id: None,
                owner_approved: false,
            },
            &calm_host(),
            n,
        )
        .await
        .unwrap();
    }
    let rec = b.get_scope(&s).await.unwrap().unwrap();
    assert_eq!(rec.extensions.len(), 5);

    // Reason length cap enforced.
    let long_reason = "a".repeat(65);
    let reason_err = b
        .seal_scope(
            s,
            ResourceSeal::sealed(mem(GIB), "owner", long_reason, n),
            n,
        )
        .await
        .unwrap_err();
    assert!(matches!(reason_err, ScopeStoreError::Validation(_)));
}

#[tokio::test]
async fn m4_enforcer_failure_rolls_back_store_commit() {
    let b = ResourceSealBroker::new(
        Arc::new(MemResourceSealStore::new()),
        Arc::new(CgroupV2ResourceSealEnforcer::new("/proc/nope", None)),
        ExtensionHeadroomPolicy::default(),
    );
    let s = ResourceScope::project("p");
    assert!(
        b.set_budget(s.clone(), mem(4096), Utc::now())
            .await
            .is_err()
    );
    assert!(b.get_scope(&s).await.unwrap().is_none());
}

#[tokio::test]
async fn c3_store_blocks_unseal_and_relaxation_without_approval_and_keeps_history() {
    let (b, _) = mk();
    let n = Utc::now();
    let p = ResourceScope::project("p");

    // Initial seal succeeds without owner approval.
    let r1 = b
        .seal_scope(p.clone(), seal(mem(4 * GIB)), n)
        .await
        .unwrap();
    assert_eq!(r1.seal_history.len(), 1);

    // Tightening seal succeeds without owner approval.
    let r2 = b
        .seal_scope(p.clone(), seal(mem(2 * GIB)), n)
        .await
        .unwrap();
    assert_eq!(r2.seal.ceiling.memory_max_bytes, Some(2 * GIB));
    assert_eq!(r2.seal_history.len(), 2);

    // Raising ceiling without approval is rejected inside the store.
    let raise_err = b
        .seal_scope(p.clone(), seal(mem(8 * GIB)), n)
        .await
        .unwrap_err();
    assert!(matches!(raise_err, ScopeStoreError::ApprovalRequired(_)));

    // Unsealing without approval is rejected inside the store.
    let unseal_err = b
        .seal_scope(p.clone(), ResourceSeal::unsealed(mem(2 * GIB)), n)
        .await
        .unwrap_err();
    assert!(matches!(unseal_err, ScopeStoreError::ApprovalRequired(_)));

    // Unsealing WITH verified owner approval succeeds and preserves append-only seal_history.
    let r3 = b
        .seal_scope_with_approval(
            p.clone(),
            ResourceSeal::unsealed(mem(2 * GIB)),
            true,
            Some("appr-verified-1".to_string()),
            n,
        )
        .await
        .unwrap();
    assert!(!r3.seal.sealed);
    assert_eq!(r3.seal_history.len(), 3);
    assert_eq!(
        r3.seal_history.last().unwrap().approval_id.as_deref(),
        Some("appr-verified-1")
    );
}

#[tokio::test]
async fn h3_empty_sealed_ceiling_rejected() {
    let (b, _) = mk();
    let err = b
        .seal_scope(
            ResourceScope::project("p"),
            seal(ResourceBudget::default()),
            Utc::now(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::Validation(_)));
}

#[tokio::test]
async fn m5_unenforced_dimensions_reported_and_removed_cgroup_limits_reset() {
    let d = tempfile::tempdir().unwrap();
    let enforcer = Arc::new(CgroupV2ResourceSealEnforcer::new(d.path(), None));
    let b = ResourceSealBroker::new(
        Arc::new(MemResourceSealStore::new()),
        enforcer,
        ExtensionHeadroomPolicy::default(),
    );
    let s = ResourceScope::project("p");
    let n = Utc::now();

    // Apply memory + CPU + storage (storage is unenforced by cgroup v2).
    let out = b
        .extend_scope(
            ScopeExtendRequest {
                scope: s.clone(),
                requested: ResourceBudget {
                    cpu_milli: Some(1000),
                    memory_max_bytes: Some(GIB),
                    storage_bytes: Some(2 * GIB),
                    ..Default::default()
                },
                reason: "init".into(),
                approval_id: None,
                owner_approved: false,
            },
            &calm_host(),
            n,
        )
        .await
        .unwrap();
    assert!(
        out.unenforced_dimensions
            .contains(&"storage_bytes".to_string())
    );
    assert_eq!(
        std::fs::read_to_string(d.path().join("project/p/cpu.max"))
            .unwrap()
            .trim(),
        "100000 100000"
    );

    // Removing cpu_milli resets cpu.max to "max 100000".
    b.set_budget(s, mem(GIB), n).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(d.path().join("project/p/cpu.max"))
            .unwrap()
            .trim(),
        "max 100000"
    );
}

#[tokio::test]
async fn m6_file_store_persists_across_restart_and_enforces_sibling_sum() {
    let d = tempfile::tempdir().unwrap();
    let state_path = d.path().join("seals.json");
    let n = Utc::now();

    {
        let store = Arc::new(
            FileResourceSealStore::open(&state_path, ResourceSealLimits::default()).unwrap(),
        );
        let b = ResourceSealBroker::new(
            store,
            Arc::new(NoopResourceSealEnforcer),
            ExtensionHeadroomPolicy::default(),
        );
        b.seal_scope(ResourceScope::project("p"), seal(mem(10 * GIB)), n)
            .await
            .unwrap();
        b.set_budget(ResourceScope::thread("p", "t1"), mem(6 * GIB), n)
            .await
            .unwrap();
        // Sibling t2 requesting 6 GiB exceeds 10 GiB parent ceiling (6 + 6 = 12 > 10).
        let err = b
            .set_budget(ResourceScope::thread("p", "t2"), mem(6 * GIB), n)
            .await
            .unwrap_err();
        assert!(matches!(err, ScopeStoreError::ParentSealViolation(_)));
        // 4 GiB fits (6 + 4 = 10 <= 10).
        b.set_budget(ResourceScope::thread("p", "t2"), mem(4 * GIB), n)
            .await
            .unwrap();
    }

    // Reopen from disk and verify state survived restart.
    let store2 =
        Arc::new(FileResourceSealStore::open(&state_path, ResourceSealLimits::default()).unwrap());
    let b2 = ResourceSealBroker::new(
        store2,
        Arc::new(NoopResourceSealEnforcer),
        ExtensionHeadroomPolicy::default(),
    );
    let p_rec = b2
        .get_scope(&ResourceScope::project("p"))
        .await
        .unwrap()
        .expect("project seal persisted");
    assert!(p_rec.seal.sealed);
    assert_eq!(p_rec.seal.ceiling.memory_max_bytes, Some(10 * GIB));
    let t1_rec = b2
        .get_scope(&ResourceScope::thread("p", "t1"))
        .await
        .unwrap()
        .expect("t1 persisted");
    assert_eq!(t1_rec.budget.memory_max_bytes, Some(6 * GIB));
}

#[test]
fn l2_io_psi_missing_full_line_rejected() {
    let only_some = b"some avg10=1.00 avg60=2.00 avg300=0.50 total=100\n";
    // CPU PSI allows missing `full`.
    assert!(parse_psi_reader(&only_some[..], false).is_some());
    // I/O PSI rejects missing `full`.
    assert!(parse_psi_reader(&only_some[..], true).is_none());
}

#[test]
fn l3_sub_10m_cpu_rejected_without_rounding_above_ceiling() {
    let b = ResourceBudget {
        cpu_milli: Some(5),
        ..Default::default()
    };
    assert!(b.validate().is_err());
}
