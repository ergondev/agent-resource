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
    let h = calm_host();
    b.seal_scope_with_host(ResourceScope::project("p"), seal(mem(16 * GIB)), &h, n)
        .await
        .unwrap();
    let err = b
        .seal_scope_with_host(
            ResourceScope::thread("p", "t"),
            ResourceSeal::unsealed(mem(900 * GIB)),
            &h,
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
    let h = calm_host();
    let (p, t) = (ResourceScope::project("p"), ResourceScope::thread("p", "t"));
    b.extend_scope(
        ScopeExtendRequest {
            scope: p.clone(),
            requested: mem(64 * GIB),
            reason: "initial owner grant".into(),
            approval_id: Some("appr-p".into()),
            owner_approved: true,
        },
        &h,
        n,
    )
    .await
    .unwrap();
    b.extend_scope(
        ScopeExtendRequest {
            scope: t.clone(),
            requested: mem(64 * GIB),
            reason: "initial owner grant".into(),
            approval_id: Some("appr-t".into()),
            owner_approved: true,
        },
        &h,
        n,
    )
    .await
    .unwrap();

    // Sealing project below existing child budget clamps both self and child atomically
    // and enforces both (since post-clamp aggregate fits within the ceiling).
    let r = b
        .seal_scope_with_host(p.clone(), seal(mem(GIB)), &h, n)
        .await
        .unwrap();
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
    let (b, e) = mk();
    let n = Utc::now();
    let h = calm_host();
    let t = ResourceScope::thread("p", "t");
    b.seal_scope_with_host(ResourceScope::project("p"), seal(mem(GIB)), &h, n)
        .await
        .unwrap();
    b.seal_scope_with_host(t.clone(), seal(mem(GIB)), &h, n)
        .await
        .unwrap();

    // An empty budget update never inflates `record.budget` with the sealed ceiling,
    // while the enforcer still receives the effective sealed ceiling.
    let r = b
        .set_budget_with_host(t.clone(), ResourceBudget::default(), &h, n)
        .await
        .unwrap();
    assert!(r.seal.sealed);
    assert_eq!(r.budget.memory_max_bytes, None);
    let last_t = e
        .applied()
        .into_iter()
        .rev()
        .find(|(s, _)| s == &t)
        .unwrap();
    assert_eq!(last_t.1.memory_max_bytes, Some(GIB));
}

#[tokio::test]
async fn h3_h4_pressure_caps_cannot_be_stripped_without_approval() {
    let (b, enf) = mk();
    let n = Utc::now();
    let t = ResourceScope::thread("p", "t");
    let c = ResourceBudget {
        pressure: Some(PressureThresholds::conservative_default()),
        ..Default::default()
    };
    b.set_budget_with_host(t.clone(), c.clone(), &calm_host(), n)
        .await
        .unwrap();
    b.seal_scope(t.clone(), seal(c), n).await.unwrap();

    // Stripping via empty PressureThresholds::default() must preserve existing caps
    // (merge field-by-field, never wipe) in both stored budget and enforced budget.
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
    let last_enforced = enf
        .applied()
        .into_iter()
        .rev()
        .find(|(s, _)| s == &t)
        .unwrap();
    assert_eq!(
        last_enforced.1.pressure,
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
        max_scopes_per_thread: 4,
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
    let h = calm_host();

    // Per-project cap (4 scopes: project + 3 threads; 4th thread fails closed).
    b.set_budget_with_host(ResourceScope::project("p0"), mem(GIB), &h, n)
        .await
        .unwrap();
    for i in 0..3 {
        b.set_budget_with_host(
            ResourceScope::thread("p0", format!("t{i}")),
            mem(GIB / 8),
            &h,
            n,
        )
        .await
        .unwrap();
    }
    let per_proj_err = b
        .set_budget_with_host(
            ResourceScope::thread("p0", "t-overflow"),
            mem(GIB / 8),
            &h,
            n,
        )
        .await
        .unwrap_err();
    assert!(matches!(per_proj_err, ScopeStoreError::CapacityExceeded(_)));

    // Total cap (10 scopes total: 4 in p0, 6 more projects; 7th fails closed).
    for i in 1..=6 {
        b.set_budget_with_host(ResourceScope::project(format!("p{i}")), mem(GIB), &h, n)
            .await
            .unwrap();
    }
    let total_err = b
        .set_budget_with_host(ResourceScope::project("p-overflow"), mem(GIB), &h, n)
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
    let h = calm_host();
    let p = ResourceScope::project("p");

    // Initial seal succeeds without owner approval.
    let r1 = b
        .seal_scope_with_host(p.clone(), seal(mem(4 * GIB)), &h, n)
        .await
        .unwrap();
    assert_eq!(r1.seal_history.len(), 1);

    // Tightening seal succeeds without owner approval.
    let r2 = b
        .seal_scope_with_host(p.clone(), seal(mem(2 * GIB)), &h, n)
        .await
        .unwrap();
    assert_eq!(r2.seal.ceiling.memory_max_bytes, Some(2 * GIB));
    assert_eq!(r2.seal_history.len(), 2);

    // Raising ceiling without approval is rejected inside the store.
    let raise_err = b
        .seal_scope_with_host(p.clone(), seal(mem(8 * GIB)), &h, n)
        .await
        .unwrap_err();
    assert!(matches!(raise_err, ScopeStoreError::ApprovalRequired(_)));

    // Unsealing without approval is rejected inside the store.
    let unseal_err = b
        .seal_scope_with_host(p.clone(), ResourceSeal::unsealed(mem(2 * GIB)), &h, n)
        .await
        .unwrap_err();
    assert!(matches!(unseal_err, ScopeStoreError::ApprovalRequired(_)));

    // Unsealing WITH verified owner approval succeeds and preserves append-only seal_history.
    let r3 = b
        .seal_scope_checked(
            p.clone(),
            ResourceSeal::unsealed(mem(2 * GIB)),
            true,
            Some("appr-verified-1".to_string()),
            None,
            &h,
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

    // Omitting cpu_milli via set_budget is rejected fail-closed (R3 F1).
    let err = b.set_budget(s.clone(), mem(GIB), n).await.unwrap_err();
    assert!(matches!(err, ScopeStoreError::ApprovalRequired(_)));

    // Direct enforcer reset when removing cpu_milli still resets cpu.max to "max 100000".
    let enforcer = CgroupV2ResourceSealEnforcer::new(d.path(), None);
    enforcer.apply_budget(&s, &mem(GIB)).await.unwrap();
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
    let h = calm_host();

    {
        let store = Arc::new(
            FileResourceSealStore::open(&state_path, ResourceSealLimits::default()).unwrap(),
        );
        let b = ResourceSealBroker::new(
            store,
            Arc::new(NoopResourceSealEnforcer),
            ExtensionHeadroomPolicy::default(),
        );
        b.seal_scope_with_host(ResourceScope::project("p"), seal(mem(10 * GIB)), &h, n)
            .await
            .unwrap();
        b.set_budget_with_host(ResourceScope::thread("p", "t1"), mem(6 * GIB), &h, n)
            .await
            .unwrap();
        // Sibling t2 requesting 6 GiB exceeds 10 GiB parent ceiling (6 + 6 = 12 > 10).
        let err = b
            .set_budget_with_host(ResourceScope::thread("p", "t2"), mem(6 * GIB), &h, n)
            .await
            .unwrap_err();
        assert!(matches!(err, ScopeStoreError::ParentSealViolation(_)));
        // 4 GiB fits (6 + 4 = 10 <= 10).
        b.set_budget_with_host(ResourceScope::thread("p", "t2"), mem(4 * GIB), &h, n)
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

fn cpu(m: u64) -> ResourceBudget {
    ResourceBudget {
        cpu_milli: Some(m),
        ..Default::default()
    }
}

#[tokio::test]
async fn r2_p1_set_budget_enforces_headroom_and_unavailable_telemetry() {
    let (b, _) = mk();
    let n = Utc::now();
    let h = calm_host();
    let t = ResourceScope::thread("p", "t");
    b.seal_scope_with_host(ResourceScope::project("p"), seal(mem(32 * GIB)), &h, n)
        .await
        .unwrap();
    b.set_budget_with_host(t.clone(), mem(2 * GIB), &h, n)
        .await
        .unwrap();

    // Unavailable telemetry must deny budget increase via set_budget.
    let err = b
        .set_budget_with_host(
            t.clone(),
            mem(4 * GIB),
            &HostResourceSnapshot::unavailable(),
            n,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::HeadroomDenied { .. }));

    // Tightening without telemetry still succeeds.
    let tightened = b
        .set_budget_with_host(t, mem(GIB), &HostResourceSnapshot::unavailable(), n)
        .await
        .unwrap();
    assert_eq!(tightened.budget.memory_max_bytes, Some(GIB));
}

#[tokio::test]
async fn r2_p2_skip_level_tasks_cannot_escape_project_aggregate() {
    let (b, _) = mk();
    let n = Utc::now();
    let h = calm_host();
    b.seal_scope_with_host(ResourceScope::project("p"), seal(cpu(4000)), &h, n)
        .await
        .unwrap();
    // First task consuming 4000m succeeds.
    b.set_budget_with_host(ResourceScope::micro_task("p", "t", "k0"), cpu(4000), &h, n)
        .await
        .unwrap();
    // Second task under unsealed thread "t" would exceed project ceiling 4000m -> rejected.
    let err = b
        .set_budget_with_host(ResourceScope::micro_task("p", "t", "k1"), cpu(100), &h, n)
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::ParentSealViolation(_)));
}

#[tokio::test]
async fn r2_p3_seal_time_aggregate_rejected_when_children_exceed_ceiling() {
    let (b, _) = mk();
    let n = Utc::now();
    let h = calm_host();
    let p = ResourceScope::project("p");
    for t in ["a", "b", "c"] {
        b.set_budget_with_host(ResourceScope::thread("p", t), cpu(4000), &h, n)
            .await
            .unwrap();
    }
    let err = b
        .seal_scope_with_host(p, seal(cpu(4000)), &h, n)
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::ParentSealViolation(_)));
}

#[tokio::test]
async fn r2_p4_owner_extend_preserves_other_ceilings_and_child_invariant() {
    let (b, _) = mk();
    let n = Utc::now();
    let h = calm_host();
    let p = ResourceScope::project("p");
    let t = ResourceScope::thread("p", "t");
    b.set_budget_with_host(
        p.clone(),
        ResourceBudget {
            cpu_milli: Some(1000),
            memory_max_bytes: Some(4 * GIB),
            ..Default::default()
        },
        &h,
        n,
    )
    .await
    .unwrap();
    b.seal_scope_with_host(
        p.clone(),
        seal(ResourceBudget {
            cpu_milli: Some(1000),
            memory_max_bytes: Some(16 * GIB),
            ..Default::default()
        }),
        &h,
        n,
    )
    .await
    .unwrap();
    b.extend_scope(
        ScopeExtendRequest {
            scope: t.clone(),
            requested: mem(12 * GIB),
            reason: "owner child grant".into(),
            approval_id: Some("appr-child".into()),
            owner_approved: true,
        },
        &h,
        n,
    )
    .await
    .unwrap();

    let out = b
        .extend_scope(
            ScopeExtendRequest {
                scope: p,
                requested: cpu(2000),
                reason: "cpu boost".into(),
                approval_id: Some("appr-cpu".into()),
                owner_approved: true,
            },
            &h,
            n,
        )
        .await
        .unwrap();
    let mem_ceiling = out.record.unwrap().seal.ceiling.memory_max_bytes.unwrap();
    let child_mem = b
        .get_scope(&t)
        .await
        .unwrap()
        .unwrap()
        .budget
        .memory_max_bytes
        .unwrap();
    assert_eq!(mem_ceiling, 16 * GIB);
    assert!(child_mem <= mem_ceiling);
}

#[tokio::test]
async fn r2_p5_rollback_restores_kernel_limits_and_marks_drift_on_double_failure() {
    let d = tempfile::tempdir().unwrap();
    let n = Utc::now();
    let h = calm_host();
    let p = ResourceScope::project("p");
    let b = ResourceSealBroker::new(
        Arc::new(MemResourceSealStore::new()),
        Arc::new(CgroupV2ResourceSealEnforcer::new(d.path(), None)),
        ExtensionHeadroomPolicy::default(),
    );
    b.set_budget_with_host(
        p.clone(),
        ResourceBudget {
            cpu_milli: Some(1000),
            memory_max_bytes: Some(GIB),
            ..Default::default()
        },
        &h,
        n,
    )
    .await
    .unwrap();

    // Replace memory.max with a directory so cpu.max writes succeed and memory.max fails.
    let mm = d.path().join("project/p/memory.max");
    std::fs::remove_file(&mm).unwrap();
    std::fs::create_dir(&mm).unwrap();

    let r = b
        .set_budget_with_host(
            p.clone(),
            ResourceBudget {
                cpu_milli: Some(1500),
                memory_max_bytes: Some(GIB),
                ..Default::default()
            },
            &h,
            n,
        )
        .await;
    assert!(r.is_err());

    // Kernel cpu.max must be rolled back to 100000 100000 (1000m).
    let k = std::fs::read_to_string(d.path().join("project/p/cpu.max")).unwrap();
    assert_eq!(k.trim(), "100000 100000");

    // Because memory.max rollback itself failed, record must be marked drifted.
    let rec = b.get_scope(&p).await.unwrap().unwrap();
    assert_eq!(rec.budget.cpu_milli, Some(1000));
    assert!(rec.enforcer_drifted);
    assert!(rec.drift_reason.is_some());
}

#[tokio::test]
async fn r2_p6_fresh_seal_does_not_grant_budget_without_headroom() {
    let (b, _) = mk();
    let n = Utc::now();
    let t = ResourceScope::thread("p", "t");
    // A seal sets a ceiling only and does NOT auto-grant a live budget.
    let rec = b
        .seal_scope_with_host(t.clone(), seal(mem(u64::MAX)), &calm_host(), n)
        .await
        .unwrap();
    assert!(rec.budget.is_empty());
    // Attempting to grant the budget without headroom fails closed.
    let err = b
        .set_budget_with_host(t, mem(u64::MAX), &calm_host(), n)
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::HeadroomDenied { .. }));
}

#[tokio::test]
async fn r2_la_concurrent_seal_revision_mismatch_rejected() {
    let (b, _) = mk();
    let n = Utc::now();
    let h = calm_host();
    let p = ResourceScope::project("p");
    let r1 = b
        .seal_scope_with_host(p.clone(), seal(mem(8 * GIB)), &h, n)
        .await
        .unwrap();
    let stale_rev = r1.revision;
    // Concurrent tighter seal advances revision.
    let _r2 = b
        .seal_scope_with_host(p.clone(), seal(mem(4 * GIB)), &h, n)
        .await
        .unwrap();
    // Stale approval trying to apply with stale_rev must fail with Conflict.
    let err = b
        .seal_scope_checked(
            p,
            seal(mem(16 * GIB)),
            true,
            Some("appr-stale".into()),
            Some(stale_rev),
            &h,
            n,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::Conflict(_)));
}

#[test]
fn r2_lc_scope_ident_allows_colon_and_percent_safely() {
    let s = ResourceScope::parse_path("project/acme/thread/t%3A1:sub/task/k%201:x").unwrap();
    assert_eq!(s.thread_id(), Some("t%3A1:sub"));
    assert_eq!(s.task_id(), Some("k%201:x"));
    // Traversal and unsafe chars remain rejected.
    assert!(ResourceScope::parse_path("project/acme/thread/../task/k").is_err());
    assert!(ResourceScope::parse_path("project/acme/thread/./task/k").is_err());
    assert!(ResourceScope::parse_path("project/acme/thread/:lead").is_err());
    assert!(ResourceScope::parse_path("project/acme/thread/%lead").is_err());
    assert!(ResourceScope::parse_path("project/acme/thread/a b").is_err());
    assert!(ResourceScope::parse_path("project/acme/thread/a\0b").is_err());
}

#[tokio::test]
async fn r2_hb_per_thread_scope_cap_enforced() {
    let limits = ResourceSealLimits {
        max_total_scopes: 100,
        max_scopes_per_project: 100,
        max_scopes_per_thread: 3,
        max_history_per_scope: 8,
        max_reason_len: 64,
    };
    let b = ResourceSealBroker::new(
        Arc::new(MemResourceSealStore::with_limits(limits)),
        Arc::new(NoopResourceSealEnforcer),
        ExtensionHeadroomPolicy::default(),
    );
    let n = Utc::now();
    let h = calm_host();
    b.set_budget_with_host(ResourceScope::thread("p", "t1"), cpu(100), &h, n)
        .await
        .unwrap();
    b.set_budget_with_host(ResourceScope::micro_task("p", "t1", "k1"), cpu(50), &h, n)
        .await
        .unwrap();
    b.set_budget_with_host(ResourceScope::micro_task("p", "t1", "k2"), cpu(50), &h, n)
        .await
        .unwrap();
    let err = b
        .set_budget_with_host(ResourceScope::micro_task("p", "t1", "k3"), cpu(50), &h, n)
        .await
        .unwrap_err();
    assert!(matches!(err, ScopeStoreError::CapacityExceeded(_)));
}
