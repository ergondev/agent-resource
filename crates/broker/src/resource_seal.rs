use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use agent_resource_core::resource_seal::{
    ExtensionEvaluation, ExtensionHeadroomPolicy, HostResourceSnapshot, ResourceBudget,
    ResourceScope, ResourceSeal, ResourceSealError, validate_budget_within_ceiling,
    validate_child_within_parent, validate_extension_against_seal_and_headroom,
};

/// Record of an active or applied extension on a scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeExtensionRecord {
    pub scope: ResourceScope,
    pub previous_budget: ResourceBudget,
    pub new_budget: ResourceBudget,
    pub reason: String,
    pub applied_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    pub owner_approved: bool,
}

/// Persisted state for a single hierarchical resource scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeRecord {
    pub scope: ResourceScope,
    pub budget: ResourceBudget,
    pub seal: ResourceSeal,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ScopeExtensionRecord>,
}

/// Errors produced by [`ResourceSealStore`] or [`ResourceSealEnforcer`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeStoreError {
    #[error("scope validation failed: {0}")]
    Validation(#[from] ResourceSealError),
    #[error("scope not found: {0}")]
    NotFound(String),
    #[error("parent seal violation: {0}")]
    ParentSealViolation(String),
    #[error("scope is sealed: {0}")]
    Sealed(String),
    #[error("enforcer error: {0}")]
    Enforcer(String),
    #[error("store backend error: {0}")]
    Backend(String),
}

/// Pluggable persistence backend for nested `Project -> Thread -> MicroTask` budgets,
/// seals, and extension history.
#[async_trait]
pub trait ResourceSealStore: Send + Sync {
    async fn get_scope(
        &self,
        scope: &ResourceScope,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError>;

    async fn list_scopes(
        &self,
        prefix: Option<&ResourceScope>,
    ) -> Result<Vec<ScopeRecord>, ScopeStoreError>;

    async fn upsert_budget(
        &self,
        scope: ResourceScope,
        budget: ResourceBudget,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError>;

    async fn set_seal(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError>;

    async fn record_extension(
        &self,
        extension: ScopeExtensionRecord,
    ) -> Result<ScopeRecord, ScopeStoreError>;
}

/// Thread-safe in-memory [`ResourceSealStore`] implementation.
#[derive(Debug, Default, Clone)]
pub struct MemResourceSealStore {
    inner: Arc<Mutex<BTreeMap<String, ScopeRecord>>>,
}

impl MemResourceSealStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn ancestor_seals_locked(
        map: &BTreeMap<String, ScopeRecord>,
        scope: &ResourceScope,
    ) -> Vec<(ResourceScope, ResourceSeal)> {
        let mut out = Vec::new();
        for anc in scope.ancestors() {
            if let Some(rec) = map.get(&anc.path()) {
                out.push((anc, rec.seal.clone()));
            }
        }
        out
    }

    fn validate_against_ancestors_locked(
        map: &BTreeMap<String, ScopeRecord>,
        scope: &ResourceScope,
        budget: &ResourceBudget,
    ) -> Result<(), ScopeStoreError> {
        for (anc_scope, anc_seal) in Self::ancestor_seals_locked(map, scope) {
            validate_child_within_parent(scope, budget, &anc_scope, &anc_seal)
                .map_err(|e| ScopeStoreError::ParentSealViolation(e.to_string()))?;
        }
        Ok(())
    }
}

#[async_trait]
impl ResourceSealStore for MemResourceSealStore {
    async fn get_scope(
        &self,
        scope: &ResourceScope,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError> {
        scope.validate()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        Ok(guard.get(&scope.path()).cloned())
    }

    async fn list_scopes(
        &self,
        prefix: Option<&ResourceScope>,
    ) -> Result<Vec<ScopeRecord>, ScopeStoreError> {
        if let Some(p) = prefix {
            p.validate()?;
        }
        let guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        let out = guard
            .values()
            .filter(|rec| match prefix {
                None => true,
                Some(p) => &rec.scope == p || rec.scope.is_descendant_of(p),
            })
            .cloned()
            .collect();
        Ok(out)
    }

    async fn upsert_budget(
        &self,
        scope: ResourceScope,
        budget: ResourceBudget,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        scope.validate()?;
        budget.validate()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;

        Self::validate_against_ancestors_locked(&guard, &scope, &budget)?;

        let key = scope.path();
        if let Some(existing) = guard.get(&key)
            && existing.seal.sealed
            && let Err(e) = validate_budget_within_ceiling(&key, &budget, &existing.seal.ceiling)
        {
            return Err(ScopeStoreError::Sealed(e.to_string()));
        }

        let entry = guard.entry(key).or_insert_with(|| ScopeRecord {
            scope: scope.clone(),
            budget: budget.clone(),
            seal: ResourceSeal::unsealed(budget.clone()),
            updated_at: now,
            extensions: Vec::new(),
        });
        entry.budget = budget.clone();
        if !entry.seal.sealed {
            entry.seal.ceiling = budget;
        }
        entry.updated_at = now;
        Ok(entry.clone())
    }

    async fn set_seal(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        scope.validate()?;
        seal.ceiling.validate()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;

        if seal.sealed {
            Self::validate_against_ancestors_locked(&guard, &scope, &seal.ceiling)?;
        }

        let key = scope.path();
        let entry = guard.entry(key).or_insert_with(|| ScopeRecord {
            scope: scope.clone(),
            budget: seal.ceiling.clone(),
            seal: seal.clone(),
            updated_at: now,
            extensions: Vec::new(),
        });
        entry.seal = seal.clone();
        if entry.budget.is_empty() {
            entry.budget = seal.ceiling;
        }
        entry.updated_at = now;
        Ok(entry.clone())
    }

    async fn record_extension(
        &self,
        extension: ScopeExtensionRecord,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        extension.scope.validate()?;
        extension.new_budget.validate()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;

        Self::validate_against_ancestors_locked(&guard, &extension.scope, &extension.new_budget)?;

        let key = extension.scope.path();
        let entry = guard.entry(key).or_insert_with(|| ScopeRecord {
            scope: extension.scope.clone(),
            budget: extension.new_budget.clone(),
            seal: ResourceSeal::unsealed(extension.new_budget.clone()),
            updated_at: extension.applied_at,
            extensions: Vec::new(),
        });
        entry.budget = extension.new_budget.clone();
        if entry.seal.sealed && extension.owner_approved {
            // Owner-approved extension raises the scope's own ceiling to the new budget
            // while remaining bounded by ancestor seals (validated above).
            entry.seal.ceiling = entry.seal.ceiling.merged_with(&extension.new_budget);
        } else if !entry.seal.sealed {
            entry.seal.ceiling = extension.new_budget.clone();
        }
        entry.updated_at = extension.applied_at;
        entry.extensions.push(extension);
        Ok(entry.clone())
    }
}

/// Pluggable enforcer that applies a scope's [`ResourceBudget`] to an underlying
/// runtime (cgroup v2, container runtime, filesystem quota, or no-op/recording stub).
#[async_trait]
pub trait ResourceSealEnforcer: Send + Sync {
    async fn apply_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
    ) -> Result<(), ScopeStoreError>;
}

/// Default recording / no-op [`ResourceSealEnforcer`] for tests and broker-only deployments.
#[derive(Debug, Default, Clone)]
pub struct RecordingResourceSealEnforcer {
    applied: Arc<Mutex<Vec<(ResourceScope, ResourceBudget)>>>,
}

impl RecordingResourceSealEnforcer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn applied(&self) -> Vec<(ResourceScope, ResourceBudget)> {
        self.applied.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl ResourceSealEnforcer for RecordingResourceSealEnforcer {
    async fn apply_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
    ) -> Result<(), ScopeStoreError> {
        let mut guard = self
            .applied
            .lock()
            .map_err(|_| ScopeStoreError::Enforcer("lock poisoned".to_string()))?;
        guard.push((scope.clone(), budget.clone()));
        Ok(())
    }
}

/// Rendered cgroup v2 control file writes for a [`ResourceBudget`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupV2ControlPlan {
    pub cpu_max: Option<String>,
    pub cpu_weight: Option<String>,
    pub memory_high: Option<String>,
    pub memory_max: Option<String>,
    pub memory_swap_max: Option<String>,
    pub io_max: Option<String>,
}

/// Builds a cgroup v2 control-file plan from a [`ResourceBudget`] and optional
/// block device `major:minor` identifier (e.g. `"259:0"` for NVMe) for `io.max`.
pub fn render_cgroup_v2_plan(
    budget: &ResourceBudget,
    io_device_maj_min: Option<&str>,
) -> CgroupV2ControlPlan {
    const CPU_PERIOD_US: u64 = 100_000;
    let cpu_max = budget.cpu_milli.map(|milli| {
        let quota = milli.saturating_mul(CPU_PERIOD_US) / 1_000;
        format!("{} {CPU_PERIOD_US}", quota.max(1_000))
    });
    let cpu_weight = budget.cpu_weight.map(|w| w.to_string());
    let memory_high = budget.memory_high_bytes.map(|b| b.to_string());
    let memory_max = budget.memory_max_bytes.map(|b| b.to_string());
    let memory_swap_max = budget.swap_max_bytes.map(|b| b.to_string());

    let io_max = io_device_maj_min.and_then(|dev| {
        let mut parts = Vec::new();
        if let Some(v) = budget.io_read_bps {
            parts.push(format!("rbps={v}"));
        }
        if let Some(v) = budget.io_write_bps {
            parts.push(format!("wbps={v}"));
        }
        if let Some(v) = budget.io_read_iops {
            parts.push(format!("riops={v}"));
        }
        if let Some(v) = budget.io_write_iops {
            parts.push(format!("wiops={v}"));
        }
        if parts.is_empty() {
            None
        } else {
            Some(format!("{dev} {}", parts.join(" ")))
        }
    });

    CgroupV2ControlPlan {
        cpu_max,
        cpu_weight,
        memory_high,
        memory_max,
        memory_swap_max,
        io_max,
    }
}

/// Writes a [`CgroupV2ControlPlan`] to a cgroup v2 directory.
pub fn write_cgroup_v2_plan(
    cgroup_dir: &Path,
    plan: &CgroupV2ControlPlan,
) -> Result<(), ScopeStoreError> {
    let write_opt = |file: &str, value: &Option<String>| -> Result<(), ScopeStoreError> {
        if let Some(v) = value {
            let path = cgroup_dir.join(file);
            fs::write(&path, format!("{v}\n"))
                .map_err(|e| ScopeStoreError::Enforcer(format!("write {}: {e}", path.display())))?;
        }
        Ok(())
    };
    write_opt("cpu.max", &plan.cpu_max)?;
    write_opt("cpu.weight", &plan.cpu_weight)?;
    write_opt("memory.high", &plan.memory_high)?;
    write_opt("memory.max", &plan.memory_max)?;
    write_opt("memory.swap.max", &plan.memory_swap_max)?;
    write_opt("io.max", &plan.io_max)?;
    Ok(())
}

/// Cgroup v2 enforcer adapter mapping scope paths beneath `cgroup_root`.
#[derive(Debug, Clone)]
pub struct CgroupV2ResourceSealEnforcer {
    pub cgroup_root: PathBuf,
    pub io_device_maj_min: Option<String>,
}

impl CgroupV2ResourceSealEnforcer {
    pub fn new(cgroup_root: impl Into<PathBuf>, io_device_maj_min: Option<String>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
            io_device_maj_min,
        }
    }

    pub fn scope_cgroup_dir(&self, scope: &ResourceScope) -> PathBuf {
        let mut dir = self.cgroup_root.clone();
        for seg in scope.path().split('/') {
            dir.push(seg);
        }
        dir
    }
}

#[async_trait]
impl ResourceSealEnforcer for CgroupV2ResourceSealEnforcer {
    async fn apply_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
    ) -> Result<(), ScopeStoreError> {
        scope.validate()?;
        let dir = self.scope_cgroup_dir(scope);
        fs::create_dir_all(&dir).map_err(|e| {
            ScopeStoreError::Enforcer(format!("create cgroup dir {}: {e}", dir.display()))
        })?;
        let plan = render_cgroup_v2_plan(budget, self.io_device_maj_min.as_deref());
        write_cgroup_v2_plan(&dir, &plan)
    }
}

/// Request to evaluate and apply a headroom-aware multi-dimensional scope extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeExtendRequest {
    pub scope: ResourceScope,
    pub requested: ResourceBudget,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub owner_approved: bool,
}

/// Result of [`ResourceSealBroker::extend_scope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeExtendOutcome {
    pub evaluation: ExtensionEvaluation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<ScopeRecord>,
}

/// Coordinates [`ResourceSealStore`], [`ResourceSealEnforcer`], and headroom-aware
/// multi-dimensional extension evaluation.
#[derive(Clone)]
pub struct ResourceSealBroker {
    pub store: Arc<dyn ResourceSealStore>,
    pub enforcer: Arc<dyn ResourceSealEnforcer>,
    pub policy: ExtensionHeadroomPolicy,
}

impl ResourceSealBroker {
    pub fn new(
        store: Arc<dyn ResourceSealStore>,
        enforcer: Arc<dyn ResourceSealEnforcer>,
        policy: ExtensionHeadroomPolicy,
    ) -> Self {
        Self {
            store,
            enforcer,
            policy,
        }
    }

    pub fn in_memory() -> Self {
        Self::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(RecordingResourceSealEnforcer::new()),
            ExtensionHeadroomPolicy::default(),
        )
    }

    pub async fn get_scope(
        &self,
        scope: &ResourceScope,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError> {
        self.store.get_scope(scope).await
    }

    pub async fn list_scopes(
        &self,
        prefix: Option<&ResourceScope>,
    ) -> Result<Vec<ScopeRecord>, ScopeStoreError> {
        self.store.list_scopes(prefix).await
    }

    pub async fn set_budget(
        &self,
        scope: ResourceScope,
        budget: ResourceBudget,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        let rec = self
            .store
            .upsert_budget(scope.clone(), budget.clone(), now)
            .await?;
        self.enforcer.apply_budget(&scope, &rec.budget).await?;
        Ok(rec)
    }

    pub async fn seal_scope(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        let rec = self.store.set_seal(scope.clone(), seal, now).await?;
        self.enforcer.apply_budget(&scope, &rec.budget).await?;
        Ok(rec)
    }

    /// Evaluates `req` against ancestor seals, self seal, live host headroom/PSI,
    /// and owner approval; if granted, records and enforces the new budget.
    pub async fn extend_scope(
        &self,
        req: ScopeExtendRequest,
        host: &HostResourceSnapshot,
        now: DateTime<Utc>,
    ) -> Result<ScopeExtendOutcome, ScopeStoreError> {
        req.scope.validate()?;
        req.requested.validate()?;

        let existing = self.store.get_scope(&req.scope).await?;
        let current_budget = existing
            .as_ref()
            .map(|r| r.budget.clone())
            .unwrap_or_default();
        let self_seal = existing.as_ref().map(|r| r.seal.clone());

        let mut ancestor_seals = Vec::new();
        for anc in req.scope.ancestors() {
            if let Some(anc_rec) = self.store.get_scope(&anc).await? {
                ancestor_seals.push((anc, anc_rec.seal));
            }
        }

        let eval = validate_extension_against_seal_and_headroom(
            &req.scope,
            &current_budget,
            &req.requested,
            self_seal.as_ref(),
            &ancestor_seals,
            host,
            &self.policy,
            req.owner_approved,
        );

        match &eval {
            ExtensionEvaluation::AutoGranted { new_budget, .. } => {
                let rec = self
                    .store
                    .record_extension(ScopeExtensionRecord {
                        scope: req.scope.clone(),
                        previous_budget: current_budget,
                        new_budget: new_budget.clone(),
                        reason: req.reason,
                        applied_at: now,
                        approval_id: req.approval_id,
                        owner_approved: req.owner_approved,
                    })
                    .await?;
                self.enforcer.apply_budget(&req.scope, &rec.budget).await?;
                Ok(ScopeExtendOutcome {
                    evaluation: eval,
                    record: Some(rec),
                })
            }
            ExtensionEvaluation::RequiresOwnerApproval { .. }
            | ExtensionEvaluation::Denied { .. } => Ok(ScopeExtendOutcome {
                evaluation: eval,
                record: existing,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_resource_core::cgroup::Pressure;
    use agent_resource_core::memory_policy::HostMemorySnapshot;

    const GIB: u64 = 1 << 30;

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

    #[tokio::test]
    async fn nested_project_thread_microtask_sealing_and_enforcement() {
        let store = Arc::new(MemResourceSealStore::new());
        let enforcer = Arc::new(RecordingResourceSealEnforcer::new());
        let broker =
            ResourceSealBroker::new(store, enforcer.clone(), ExtensionHeadroomPolicy::default());
        let now = Utc::now();
        let host = calm_host();

        let proj = ResourceScope::project("alpha");
        let thread = ResourceScope::thread("alpha", "t1");
        let task = ResourceScope::micro_task("alpha", "t1", "k1");

        // Seal project with 8 CPU, 16 GiB RAM, 40 GiB storage, 200 MiB/s write.
        let proj_ceiling = ResourceBudget {
            cpu_milli: Some(8_000),
            memory_max_bytes: Some(16 * GIB),
            storage_bytes: Some(40 * GIB),
            io_write_bps: Some(200 << 20),
            ..Default::default()
        };
        broker
            .seal_scope(
                proj.clone(),
                ResourceSeal::sealed(proj_ceiling, "owner", "project cap", now),
                now,
            )
            .await
            .unwrap();

        // Thread within project ceiling succeeds.
        let thread_budget = ResourceBudget {
            cpu_milli: Some(4_000),
            memory_max_bytes: Some(8 * GIB),
            storage_bytes: Some(20 * GIB),
            io_write_bps: Some(100 << 20),
            ..Default::default()
        };
        broker
            .set_budget(thread.clone(), thread_budget.clone(), now)
            .await
            .unwrap();
        broker
            .seal_scope(
                thread.clone(),
                ResourceSeal::sealed(thread_budget, "owner", "thread cap", now),
                now,
            )
            .await
            .unwrap();

        // MicroTask exceeding thread seal is rejected fail-closed.
        let bad_task_budget = ResourceBudget {
            storage_bytes: Some(25 * GIB),
            ..Default::default()
        };
        let err = broker
            .set_budget(task.clone(), bad_task_budget, now)
            .await
            .unwrap_err();
        assert!(matches!(err, ScopeStoreError::ParentSealViolation(_)));

        // Valid MicroTask budget succeeds and is recorded by enforcer.
        let ok_task_budget = ResourceBudget {
            cpu_milli: Some(2_000),
            memory_max_bytes: Some(4 * GIB),
            storage_bytes: Some(10 * GIB),
            io_write_bps: Some(50 << 20),
            ..Default::default()
        };
        broker
            .set_budget(task.clone(), ok_task_budget, now)
            .await
            .unwrap();

        // MicroTask extension within thread ceiling auto-grants.
        let out = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: task.clone(),
                    requested: ResourceBudget {
                        memory_max_bytes: Some(6 * GIB),
                        storage_bytes: Some(15 * GIB),
                        ..Default::default()
                    },
                    reason: "build cache".to_string(),
                    approval_id: None,
                    owner_approved: false,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        assert!(matches!(
            out.evaluation,
            ExtensionEvaluation::AutoGranted { .. }
        ));

        // MicroTask extension exceeding thread ceiling is Denied even if owner_approved=true.
        let denied = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: task.clone(),
                    requested: ResourceBudget {
                        memory_max_bytes: Some(12 * GIB),
                        ..Default::default()
                    },
                    reason: "exceeds thread".to_string(),
                    approval_id: Some("appr-1".to_string()),
                    owner_approved: true,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        assert!(
            matches!(denied.evaluation, ExtensionEvaluation::Denied { ref code, .. } if code == "parent_seal_exceeded")
        );

        assert!(!enforcer.applied().is_empty());
    }

    #[tokio::test]
    async fn cgroup_v2_enforcer_writes_cpu_memory_and_io_max() {
        let dir = tempfile::tempdir().unwrap();
        let enforcer = CgroupV2ResourceSealEnforcer::new(dir.path(), Some("259:0".to_string()));
        let scope = ResourceScope::micro_task("p1", "t1", "k1");
        let budget = ResourceBudget {
            cpu_milli: Some(2_500),
            cpu_weight: Some(200),
            memory_high_bytes: Some(3 * GIB),
            memory_max_bytes: Some(4 * GIB),
            swap_max_bytes: Some(0),
            io_read_bps: Some(100 << 20),
            io_write_bps: Some(50 << 20),
            io_read_iops: Some(4_000),
            io_write_iops: Some(2_000),
            ..Default::default()
        };
        enforcer.apply_budget(&scope, &budget).await.unwrap();

        let cg_dir = enforcer.scope_cgroup_dir(&scope);
        assert_eq!(
            fs::read_to_string(cg_dir.join("cpu.max")).unwrap().trim(),
            "250000 100000"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("cpu.weight"))
                .unwrap()
                .trim(),
            "200"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.high"))
                .unwrap()
                .trim(),
            (3 * GIB).to_string()
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.max"))
                .unwrap()
                .trim(),
            (4 * GIB).to_string()
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.swap.max"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("io.max")).unwrap().trim(),
            format!(
                "259:0 rbps={} wbps={} riops=4000 wiops=2000",
                100u64 << 20,
                50u64 << 20
            )
        );
    }
}
