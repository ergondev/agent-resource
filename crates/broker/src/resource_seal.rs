use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use agent_resource_core::lock::StateLock;
use agent_resource_core::persist::write_atomic;
use agent_resource_core::resource_seal::{
    ExtensionEvaluation, ExtensionHeadroomPolicy, HostResourceSnapshot, MAX_SCOPE_REASON_LEN,
    MIN_CPU_MILLI, ResourceBudget, ResourceScope, ResourceSeal, ResourceSealError,
    validate_budget_within_ceiling, validate_child_within_parent,
    validate_extension_against_seal_and_headroom, validate_scope_text,
};

/// Default maximum total scopes stored across all projects.
pub const DEFAULT_MAX_TOTAL_SCOPES: usize = 4_096;
/// Default maximum scopes stored per project.
pub const DEFAULT_MAX_SCOPES_PER_PROJECT: usize = 256;
/// Default maximum scopes stored per thread (including the thread scope and its micro-tasks).
pub const DEFAULT_MAX_SCOPES_PER_THREAD: usize = 64;
/// Default maximum extension or seal history entries retained per scope (ring buffer).
pub const DEFAULT_MAX_HISTORY_PER_SCOPE: usize = 64;
/// Default page size for paginated `GET /scopes` listing.
pub const DEFAULT_SCOPE_LIST_LIMIT: usize = 100;
/// Maximum page size for paginated `GET /scopes` listing.
pub const MAX_SCOPE_LIST_LIMIT: usize = 500;

/// Configurable capacity and history bounds for [`ResourceSealStore`] implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSealLimits {
    pub max_total_scopes: usize,
    pub max_scopes_per_project: usize,
    #[serde(default = "default_max_scopes_per_thread")]
    pub max_scopes_per_thread: usize,
    pub max_history_per_scope: usize,
    pub max_reason_len: usize,
}

fn default_max_scopes_per_thread() -> usize {
    DEFAULT_MAX_SCOPES_PER_THREAD
}

impl Default for ResourceSealLimits {
    fn default() -> Self {
        Self {
            max_total_scopes: DEFAULT_MAX_TOTAL_SCOPES,
            max_scopes_per_project: DEFAULT_MAX_SCOPES_PER_PROJECT,
            max_scopes_per_thread: DEFAULT_MAX_SCOPES_PER_THREAD,
            max_history_per_scope: DEFAULT_MAX_HISTORY_PER_SCOPE,
            max_reason_len: MAX_SCOPE_REASON_LEN,
        }
    }
}

/// Append-only audit entry recording every seal or unseal transition on a scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SealHistoryEntry {
    pub sealed: bool,
    pub ceiling: ResourceBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    pub owner_approved: bool,
    pub applied_at: DateTime<Utc>,
}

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

/// Enforcement status for a persisted scope record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementStatus {
    #[default]
    Pending,
    Applied,
    PartiallyApplied,
    Drifted,
}

/// Persisted state for a single hierarchical resource scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeRecord {
    pub scope: ResourceScope,
    pub budget: ResourceBudget,
    pub seal: ResourceSeal,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub enforcement_status: EnforcementStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unenforced_dimensions: Vec<String>,
    #[serde(default)]
    pub enforcer_drifted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ScopeExtensionRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seal_history: Vec<SealHistoryEntry>,
}

/// Result of a store seal operation, including any descendants whose budgets were clamped
/// and the resolved effective budgets to pass to the enforcer for the scope and all descendants.
#[derive(Debug, Clone, PartialEq)]
pub struct SetSealResult {
    pub record: ScopeRecord,
    pub enforced_budget: ResourceBudget,
    pub clamped_descendants: Vec<ScopeRecord>,
    pub enforced_descendants: Vec<(ResourceScope, ResourceBudget)>,
    pub previous_records: Vec<(String, Option<ScopeRecord>)>,
}

/// Result of a store mutation that may need rollback if enforcement fails.
#[derive(Debug, Clone, PartialEq)]
pub struct StoreMutationResult {
    pub record: ScopeRecord,
    pub enforced_budget: ResourceBudget,
    pub previous: Option<ScopeRecord>,
}

/// Result of atomic evaluation + commit for `extend_scope`.
#[derive(Debug, Clone, PartialEq)]
pub struct AtomicExtendResult {
    pub evaluation: ExtensionEvaluation,
    pub record: Option<ScopeRecord>,
    pub previous: Option<ScopeRecord>,
    pub committed: bool,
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
    #[error("owner approval required: {0}")]
    ApprovalRequired(String),
    #[error("scope conflict: {0}")]
    Conflict(String),
    #[error("headroom check denied ({code}): {reason}")]
    HeadroomDenied { code: String, reason: String },
    #[error("capacity limit reached: {0}")]
    CapacityExceeded(String),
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
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<StoreMutationResult, ScopeStoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn set_seal(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        owner_approved: bool,
        approval_id: Option<String>,
        expected_revision: Option<u64>,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<SetSealResult, ScopeStoreError>;

    /// Atomically evaluates `req` against current seal, ancestors, sibling aggregate
    /// quotas, and live host headroom, and commits the extension if granted.
    async fn evaluate_and_extend(
        &self,
        req: &ScopeExtendRequest,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<AtomicExtendResult, ScopeStoreError>;

    /// Marks enforcement status and any unenforced dimensions for a scope after
    /// the enforcer applies its budget.
    async fn mark_enforced(
        &self,
        scope: &ResourceScope,
        unenforced_dimensions: Vec<String>,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError>;

    /// Marks a scope as drifted when rolling back the enforcer fails.
    async fn mark_drifted(
        &self,
        scope: &ResourceScope,
        reason: String,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError>;

    /// Restores previous records on rollback when enforcer application fails.
    async fn rollback_records(
        &self,
        previous: Vec<(String, Option<ScopeRecord>)>,
    ) -> Result<(), ScopeStoreError>;

    /// Resolves the effective enforced budget for `scope` by combining `budget` with
    /// `self_seal` (if sealed) and all sealed ancestor ceilings.
    ///
    /// Unlike `record.budget`, which tracks only explicitly granted dimensions, the
    /// enforced budget includes inherited sealed ceilings so enforcers always apply
    /// active caps and accurately report `unenforced_dimensions`.
    async fn resolve_enforced_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
        self_seal: Option<&ResourceSeal>,
    ) -> Result<ResourceBudget, ScopeStoreError>;
}

fn push_ring<T>(vec: &mut Vec<T>, item: T, max_len: usize) {
    if max_len == 0 {
        vec.clear();
        return;
    }
    if vec.len() >= max_len {
        let drop_count = vec.len() + 1 - max_len;
        vec.drain(0..drop_count);
    }
    vec.push(item);
}

#[derive(Debug, Clone)]
struct SealStoreEngine {
    limits: ResourceSealLimits,
    map: BTreeMap<String, ScopeRecord>,
}

impl SealStoreEngine {
    fn new(limits: ResourceSealLimits) -> Self {
        Self {
            limits,
            map: BTreeMap::new(),
        }
    }

    fn from_records(limits: ResourceSealLimits, records: Vec<ScopeRecord>) -> Self {
        let mut map = BTreeMap::new();
        for rec in records {
            map.insert(rec.scope.path(), rec);
        }
        Self { limits, map }
    }

    fn ancestor_seals(&self, scope: &ResourceScope) -> Vec<(ResourceScope, ResourceSeal)> {
        let mut out = Vec::new();
        for anc in scope.ancestors() {
            if let Some(rec) = self.map.get(&anc.path()) {
                out.push((anc, rec.seal.clone()));
            }
        }
        out
    }

    fn resolve_effective_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
        self_seal: Option<&ResourceSeal>,
    ) -> ResourceBudget {
        let anc = self.ancestor_seals(scope);
        let mut ceilings: Vec<&ResourceBudget> = anc
            .iter()
            .filter(|(_, s)| s.sealed)
            .map(|(_, s)| &s.ceiling)
            .collect();
        if let Some(seal) = self_seal
            && seal.sealed
        {
            ceilings.push(&seal.ceiling);
        }
        budget.resolve_effective(&ceilings)
    }

    fn validate_against_ancestors(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
    ) -> Result<(), ScopeStoreError> {
        for (anc_scope, anc_seal) in self.ancestor_seals(scope) {
            validate_child_within_parent(scope, budget, &anc_scope, &anc_seal)
                .map_err(|e| ScopeStoreError::ParentSealViolation(e.to_string()))?;
        }
        Ok(())
    }

    /// Enforces that the sum of additive quotas across descendants under
    /// EVERY sealed ancestor never exceeds that ancestor's sealed ceiling.
    ///
    /// For a sealed `Project`, uses hierarchical tree accounting per thread:
    /// `thread_demand(d) = max(thread_effective(d), sum_over_tasks(task_effective(d)))`
    /// (including tasks whose parent thread is sealed or absent from the store).
    /// This prevents both double-counting a thread together with its tasks and
    /// under-counting a sealed thread whose tasks exceed the thread's lowered budget.
    ///
    /// For a sealed `Thread`, sums all `MicroTask` children under that thread.
    fn validate_descendant_aggregate_for_ancestor_with_overrides(
        &self,
        ancestor: &ResourceScope,
        ceiling: &ResourceBudget,
        overrides: &BTreeMap<String, (&ResourceScope, &ResourceBudget)>,
    ) -> Result<(), ScopeStoreError> {
        let mut sum_cpu: u128 = 0;
        let mut sum_mem: u128 = 0;
        let mut sum_storage: u128 = 0;
        let mut sum_inodes: u128 = 0;

        match ancestor {
            ResourceScope::Thread { .. } => {
                let mut add_budget = |b: &ResourceBudget| {
                    sum_cpu = sum_cpu.saturating_add(b.cpu_milli.unwrap_or(0) as u128);
                    sum_mem = sum_mem.saturating_add(b.memory_max_bytes.unwrap_or(0) as u128);
                    sum_storage = sum_storage.saturating_add(b.storage_bytes.unwrap_or(0) as u128);
                    sum_inodes = sum_inodes.saturating_add(b.storage_inodes.unwrap_or(0) as u128);
                };
                for (k, rec) in &self.map {
                    if overrides.contains_key(k) {
                        continue;
                    }
                    if rec.scope.is_descendant_of(ancestor)
                        && rec.scope.parent().as_ref() == Some(ancestor)
                    {
                        add_budget(&rec.budget);
                    }
                }
                for (osc, ob) in overrides.values() {
                    if osc.is_descendant_of(ancestor) && osc.parent().as_ref() == Some(ancestor) {
                        add_budget(ob);
                    }
                }
            }
            ResourceScope::Project { .. } => {
                #[derive(Default)]
                struct ThreadDemand {
                    thread_cpu: u128,
                    thread_mem: u128,
                    thread_storage: u128,
                    thread_inodes: u128,
                    tasks_cpu: u128,
                    tasks_mem: u128,
                    tasks_storage: u128,
                    tasks_inodes: u128,
                }
                let mut per_thread: BTreeMap<String, ThreadDemand> = BTreeMap::new();
                let mut record_node = |sc: &ResourceScope, b: &ResourceBudget| {
                    if !sc.is_descendant_of(ancestor) {
                        return;
                    }
                    match sc {
                        ResourceScope::Thread { thread_id, .. } => {
                            let d = per_thread.entry(thread_id.clone()).or_default();
                            d.thread_cpu = b.cpu_milli.unwrap_or(0) as u128;
                            d.thread_mem = b.memory_max_bytes.unwrap_or(0) as u128;
                            d.thread_storage = b.storage_bytes.unwrap_or(0) as u128;
                            d.thread_inodes = b.storage_inodes.unwrap_or(0) as u128;
                        }
                        ResourceScope::MicroTask { thread_id, .. } => {
                            let d = per_thread.entry(thread_id.clone()).or_default();
                            d.tasks_cpu =
                                d.tasks_cpu.saturating_add(b.cpu_milli.unwrap_or(0) as u128);
                            d.tasks_mem = d
                                .tasks_mem
                                .saturating_add(b.memory_max_bytes.unwrap_or(0) as u128);
                            d.tasks_storage = d
                                .tasks_storage
                                .saturating_add(b.storage_bytes.unwrap_or(0) as u128);
                            d.tasks_inodes = d
                                .tasks_inodes
                                .saturating_add(b.storage_inodes.unwrap_or(0) as u128);
                        }
                        ResourceScope::Project { .. } => {}
                    }
                };
                for (k, rec) in &self.map {
                    if overrides.contains_key(k) {
                        continue;
                    }
                    record_node(&rec.scope, &rec.budget);
                }
                for (osc, ob) in overrides.values() {
                    record_node(osc, ob);
                }
                for d in per_thread.into_values() {
                    sum_cpu = sum_cpu.saturating_add(d.thread_cpu.max(d.tasks_cpu));
                    sum_mem = sum_mem.saturating_add(d.thread_mem.max(d.tasks_mem));
                    sum_storage = sum_storage.saturating_add(d.thread_storage.max(d.tasks_storage));
                    sum_inodes = sum_inodes.saturating_add(d.thread_inodes.max(d.tasks_inodes));
                }
            }
            ResourceScope::MicroTask { .. } => {}
        }

        let anc_path = ancestor.path();
        for (dim, total, cap) in [
            ("cpu_milli", sum_cpu, ceiling.cpu_milli),
            ("memory_max_bytes", sum_mem, ceiling.memory_max_bytes),
            ("storage_bytes", sum_storage, ceiling.storage_bytes),
            ("storage_inodes", sum_inodes, ceiling.storage_inodes),
        ] {
            if let Some(c) = cap
                && total > c as u128
            {
                return Err(ScopeStoreError::ParentSealViolation(format!(
                    "aggregate descendant {dim} ({total}) exceeds sealed ceiling ({c}) on {anc_path}"
                )));
            }
        }
        Ok(())
    }

    fn validate_descendant_aggregate_for_ancestor(
        &self,
        ancestor: &ResourceScope,
        ceiling: &ResourceBudget,
        override_scope: Option<(&ResourceScope, &ResourceBudget)>,
    ) -> Result<(), ScopeStoreError> {
        let mut overrides = BTreeMap::new();
        if let Some((sc, b)) = override_scope {
            overrides.insert(sc.path(), (sc, b));
        }
        self.validate_descendant_aggregate_for_ancestor_with_overrides(
            ancestor, ceiling, &overrides,
        )
    }

    fn validate_sibling_aggregate(
        &self,
        scope: &ResourceScope,
        candidate_budget: &ResourceBudget,
    ) -> Result<(), ScopeStoreError> {
        for anc in scope.ancestors() {
            if let Some(anc_rec) = self.map.get(&anc.path())
                && anc_rec.seal.sealed
            {
                self.validate_descendant_aggregate_for_ancestor(
                    &anc,
                    &anc_rec.seal.ceiling,
                    Some((scope, candidate_budget)),
                )?;
            }
        }
        Ok(())
    }

    fn check_capacity_for_insert(&self, scope: &ResourceScope) -> Result<(), ScopeStoreError> {
        let key = scope.path();
        if self.map.contains_key(&key) {
            return Ok(());
        }
        if self.map.len() >= self.limits.max_total_scopes {
            return Err(ScopeStoreError::CapacityExceeded(format!(
                "total scope limit ({}) reached",
                self.limits.max_total_scopes
            )));
        }
        let proj = scope.project_id();
        let proj_count = self
            .map
            .values()
            .filter(|r| r.scope.project_id() == proj)
            .count();
        if proj_count >= self.limits.max_scopes_per_project {
            return Err(ScopeStoreError::CapacityExceeded(format!(
                "per-project scope limit ({}) reached for project '{proj}'",
                self.limits.max_scopes_per_project
            )));
        }
        if let Some(tid) = scope.thread_id() {
            let thread_count = self
                .map
                .values()
                .filter(|r| r.scope.project_id() == proj && r.scope.thread_id() == Some(tid))
                .count();
            if thread_count >= self.limits.max_scopes_per_thread {
                return Err(ScopeStoreError::CapacityExceeded(format!(
                    "per-thread scope limit ({}) reached for thread '{proj}/{tid}'",
                    self.limits.max_scopes_per_thread
                )));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_host_headroom_for_budget(
        &self,
        scope: &ResourceScope,
        current_budget: &ResourceBudget,
        candidate_budget: &ResourceBudget,
        self_seal: Option<&ResourceSeal>,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        owner_approved: bool,
    ) -> Result<(), ScopeStoreError> {
        let anc = self.ancestor_seals(scope);
        let eval = validate_extension_against_seal_and_headroom(
            scope,
            current_budget,
            candidate_budget,
            self_seal,
            &anc,
            host,
            policy,
            owner_approved,
        );
        match eval {
            ExtensionEvaluation::AutoGranted { .. } => Ok(()),
            ExtensionEvaluation::Denied { code, reason } => {
                if code == "parent_seal_exceeded" {
                    Err(ScopeStoreError::ParentSealViolation(reason))
                } else {
                    Err(ScopeStoreError::HeadroomDenied { code, reason })
                }
            }
            ExtensionEvaluation::RequiresOwnerApproval { code, reason, .. } => Err(
                ScopeStoreError::ApprovalRequired(format!("{code}: {reason}")),
            ),
        }
    }

    fn upsert_budget(
        &mut self,
        scope: ResourceScope,
        budget: ResourceBudget,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<StoreMutationResult, ScopeStoreError> {
        scope.validate()?;
        budget.validate()?;
        self.check_capacity_for_insert(&scope)?;

        let key = scope.path();
        let previous = self.map.get(&key).cloned();
        let self_seal = previous.as_ref().map(|r| r.seal.clone());
        let current_budget = previous
            .as_ref()
            .map(|r| r.budget.clone())
            .unwrap_or_default();

        // Keep `record.budget` strictly as explicitly granted dimensions. Never inflate
        // unset (`None`) dimensions from sealed ceilings, and never silently clamp an
        // explicit request that exceeds a parent/self seal.
        let candidate = budget.clone();
        candidate.validate()?;

        // Tighten-only guard on cap removal: never allow omitting an existing capped
        // dimension (Some -> None). Whenever any dimension increases over the current
        // live budget (including on a brand-new scope), enforce headroom, PSI, self-seal,
        // and step limits with owner_approved=false.
        if let Some(ref existing) = previous
            && let Some(reason) = budget.omitted_cap_vs(&existing.budget)
        {
            return Err(ScopeStoreError::ApprovalRequired(format!(
                "budget update cannot omit existing cap: {reason}"
            )));
        }

        // Validate explicitly requested dimensions fail-closed against ancestors,
        // sibling aggregates, and self seal before checking headroom/step limits.
        self.validate_against_ancestors(&scope, &candidate)?;
        self.validate_sibling_aggregate(&scope, &candidate)?;

        if let Some(ref existing) = previous
            && existing.seal.sealed
            && let Err(e) = validate_budget_within_ceiling(&key, &candidate, &existing.seal.ceiling)
        {
            return Err(ScopeStoreError::Sealed(e.to_string()));
        }

        if candidate.increases_over(&current_budget) {
            self.validate_host_headroom_for_budget(
                &scope,
                &current_budget,
                &candidate,
                self_seal.as_ref(),
                host,
                policy,
                false,
            )?;
        }

        let enforced_budget = self.resolve_effective_budget(&scope, &candidate, self_seal.as_ref());
        enforced_budget.validate()?;

        let entry = self.map.entry(key).or_insert_with(|| ScopeRecord {
            scope: scope.clone(),
            budget: candidate.clone(),
            seal: ResourceSeal::unsealed(candidate.clone()),
            updated_at: now,
            revision: 0,
            enforcement_status: EnforcementStatus::Pending,
            unenforced_dimensions: Vec::new(),
            enforcer_drifted: false,
            drift_reason: None,
            extensions: Vec::new(),
            seal_history: Vec::new(),
        });
        entry.budget = candidate.clone();
        if !entry.seal.sealed {
            entry.seal.ceiling = candidate;
        }
        entry.updated_at = now;
        entry.revision = entry.revision.saturating_add(1);
        entry.enforcement_status = EnforcementStatus::Pending;

        Ok(StoreMutationResult {
            record: entry.clone(),
            enforced_budget,
            previous,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn set_seal(
        &mut self,
        scope: ResourceScope,
        seal: ResourceSeal,
        owner_approved: bool,
        approval_id: Option<String>,
        expected_revision: Option<u64>,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<SetSealResult, ScopeStoreError> {
        scope.validate()?;
        seal.validate()?;
        if let Some(ref reason) = seal.seal_reason {
            validate_scope_text("seal_reason", reason, self.limits.max_reason_len)?;
        }
        self.check_capacity_for_insert(&scope)?;

        let key = scope.path();
        let existing_rec = self.map.get(&key).cloned();

        // L-A: optimistic concurrency check so a concurrent tighter seal cannot be
        // overwritten by an older approved seal change.
        if let Some(expected_rev) = expected_revision {
            let actual_rev = existing_rec.as_ref().map(|r| r.revision).unwrap_or(0);
            if actual_rev != expected_rev {
                return Err(ScopeStoreError::Conflict(format!(
                    "scope '{key}' revision changed ({expected_rev} -> {actual_rev}); re-fetch and re-approve"
                )));
            }
        }

        // C3: enforce relaxation / unseal approval inside the store itself.
        if let Some(ref existing) = existing_rec
            && let Some(reason) = ResourceSeal::relaxation_reason(&existing.seal, &seal)
            && !owner_approved
        {
            return Err(ScopeStoreError::ApprovalRequired(reason));
        }

        // H3: resolve effective ceiling inheriting tightest sealed ancestors so omitted
        // dimensions never escape a parent seal.
        let effective_ceiling = self.resolve_effective_budget(&scope, &seal.ceiling, None);
        effective_ceiling.validate()?;

        // A seal sets a ceiling (upper bound) and does NOT grant a live host resource
        // budget. Therefore we do not auto-grant `effective_ceiling` into `budget`, do not
        // bypass step limits, and do not require live host headroom/telemetry to install
        // or tighten a ceiling (allowing project seals on the stock broker without a node).
        let _ = (host, policy);

        // H2: ALWAYS validate ceiling against all ancestors regardless of `seal.sealed`.
        self.validate_against_ancestors(&scope, &effective_ceiling)?;
        self.validate_sibling_aggregate(&scope, &effective_ceiling)?;

        let descendant_keys: Vec<String> = self
            .map
            .iter()
            .filter(|(_, rec)| rec.scope.is_descendant_of(&scope))
            .map(|(k, _)| k.clone())
            .collect();

        // M-B: When applying a seal, verify existing descendants' aggregate using their
        // post-clamp budgets does not exceed the new sealed ceiling.
        if seal.sealed {
            let clamped_preview: Vec<(String, ResourceScope, ResourceBudget)> = descendant_keys
                .iter()
                .filter_map(|dk| {
                    let desc = self.map.get(dk)?;
                    Some((
                        dk.clone(),
                        desc.scope.clone(),
                        desc.budget.clamp_existing_to_ceiling(&effective_ceiling),
                    ))
                })
                .collect();
            let overrides: BTreeMap<String, (&ResourceScope, &ResourceBudget)> = clamped_preview
                .iter()
                .map(|(k, sc, b)| (k.clone(), (sc, b)))
                .collect();
            self.validate_descendant_aggregate_for_ancestor_with_overrides(
                &scope,
                &effective_ceiling,
                &overrides,
            )?;
        }

        let mut normalized_seal = seal.clone();
        normalized_seal.ceiling = effective_ceiling.clone();

        // Snapshot previous state of self + descendants for atomic rollback on enforcer error.
        let mut previous_records: Vec<(String, Option<ScopeRecord>)> =
            vec![(key.clone(), existing_rec.clone())];
        for dk in &descendant_keys {
            previous_records.push((dk.clone(), self.map.get(dk).cloned()));
        }

        let history_entry = SealHistoryEntry {
            sealed: normalized_seal.sealed,
            ceiling: normalized_seal.ceiling.clone(),
            actor: normalized_seal.sealed_by.clone(),
            reason: normalized_seal.seal_reason.clone(),
            approval_id,
            owner_approved,
            applied_at: now,
        };

        let max_history = self.limits.max_history_per_scope;
        let record = {
            let entry = self.map.entry(key.clone()).or_insert_with(|| ScopeRecord {
                scope: scope.clone(),
                budget: ResourceBudget::default(),
                seal: normalized_seal.clone(),
                updated_at: now,
                revision: 0,
                enforcement_status: EnforcementStatus::Pending,
                unenforced_dimensions: Vec::new(),
                enforcer_drifted: false,
                drift_reason: None,
                extensions: Vec::new(),
                seal_history: Vec::new(),
            });
            entry.seal = normalized_seal.clone();
            // Clamp only already-granted budget dimensions; never auto-grant ceiling dims.
            entry.budget = entry.budget.clamp_existing_to_ceiling(&effective_ceiling);
            entry.updated_at = now;
            entry.revision = entry.revision.saturating_add(1);
            entry.enforcement_status = EnforcementStatus::Pending;
            push_ring(&mut entry.seal_history, history_entry, max_history);
            entry.clone()
        };

        // H2: when sealing, atomically clamp all descendants' existing dims so none exceed
        // the new ceiling (without granting unset dimensions the full ceiling).
        let mut clamped_descendants = Vec::new();
        if normalized_seal.sealed {
            for dk in &descendant_keys {
                if let Some(desc) = self.map.get_mut(dk) {
                    let clamped_budget = desc.budget.clamp_existing_to_ceiling(&effective_ceiling);
                    let clamped_ceiling = desc
                        .seal
                        .ceiling
                        .clamp_existing_to_ceiling(&effective_ceiling);
                    if clamped_budget != desc.budget || clamped_ceiling != desc.seal.ceiling {
                        desc.budget = clamped_budget;
                        desc.seal.ceiling = clamped_ceiling;
                        desc.updated_at = now;
                        desc.revision = desc.revision.saturating_add(1);
                        desc.enforcement_status = EnforcementStatus::Pending;
                        clamped_descendants.push(desc.clone());
                    }
                }
            }
        }

        // Compute the effective enforced budgets for self and all descendants (including
        // descendants whose granted budget did not change, e.g. a CPU-only thread under a
        // memory-sealed project).
        let enforced_budget =
            self.resolve_effective_budget(&scope, &record.budget, Some(&record.seal));
        let mut enforced_descendants = Vec::new();
        for dk in &descendant_keys {
            if let Some(desc) = self.map.get(dk) {
                let desc_enforced =
                    self.resolve_effective_budget(&desc.scope, &desc.budget, Some(&desc.seal));
                enforced_descendants.push((desc.scope.clone(), desc_enforced));
            }
        }

        Ok(SetSealResult {
            record,
            enforced_budget,
            clamped_descendants,
            enforced_descendants,
            previous_records,
        })
    }

    fn evaluate_and_extend(
        &mut self,
        req: &ScopeExtendRequest,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<AtomicExtendResult, ScopeStoreError> {
        req.scope.validate()?;
        req.requested.validate()?;
        let reason = validate_scope_text("reason", &req.reason, self.limits.max_reason_len)?;
        self.check_capacity_for_insert(&req.scope)?;

        let key = req.scope.path();
        let existing = self.map.get(&key).cloned();
        let current_budget = existing
            .as_ref()
            .map(|r| r.budget.clone())
            .unwrap_or_default();
        let self_seal = existing.as_ref().map(|r| r.seal.clone());
        let ancestor_seals = self.ancestor_seals(&req.scope);

        let eval = validate_extension_against_seal_and_headroom(
            &req.scope,
            &current_budget,
            &req.requested,
            self_seal.as_ref(),
            &ancestor_seals,
            host,
            policy,
            req.owner_approved,
        );

        match &eval {
            ExtensionEvaluation::AutoGranted { new_budget, .. } => {
                // M6: verify aggregate sibling quota against immediate parent's sealed ceiling.
                if let Err(ScopeStoreError::ParentSealViolation(msg)) =
                    self.validate_sibling_aggregate(&req.scope, new_budget)
                {
                    return Ok(AtomicExtendResult {
                        evaluation: ExtensionEvaluation::Denied {
                            code: "parent_seal_exceeded".to_string(),
                            reason: msg,
                        },
                        record: existing,
                        previous: None,
                        committed: false,
                    });
                }

                let max_history = self.limits.max_history_per_scope;
                let entry = self.map.entry(key).or_insert_with(|| ScopeRecord {
                    scope: req.scope.clone(),
                    budget: new_budget.clone(),
                    seal: ResourceSeal::unsealed(new_budget.clone()),
                    updated_at: now,
                    revision: 0,
                    enforcement_status: EnforcementStatus::Pending,
                    unenforced_dimensions: Vec::new(),
                    enforcer_drifted: false,
                    drift_reason: None,
                    extensions: Vec::new(),
                    seal_history: Vec::new(),
                });
                entry.budget = new_budget.clone();
                if entry.seal.sealed && req.owner_approved {
                    // M-D: take per-dimension max only when the approved budget exceeds the
                    // sealed ceiling, so an owner-approved request inside the ceiling never
                    // merges unrelated dimensions into an invalid ceiling.
                    if validate_budget_within_ceiling(
                        &req.scope.path(),
                        new_budget,
                        &entry.seal.ceiling,
                    )
                    .is_err()
                    {
                        entry.seal.ceiling = entry.seal.ceiling.max_per_dimension(new_budget);
                    }
                } else if !entry.seal.sealed {
                    entry.seal.ceiling = new_budget.clone();
                }
                entry.updated_at = now;
                entry.revision = entry.revision.saturating_add(1);
                entry.enforcement_status = EnforcementStatus::Pending;
                push_ring(
                    &mut entry.extensions,
                    ScopeExtensionRecord {
                        scope: req.scope.clone(),
                        previous_budget: current_budget,
                        new_budget: new_budget.clone(),
                        reason,
                        applied_at: now,
                        approval_id: req.approval_id.clone(),
                        owner_approved: req.owner_approved,
                    },
                    max_history,
                );
                Ok(AtomicExtendResult {
                    evaluation: eval,
                    record: Some(entry.clone()),
                    previous: existing,
                    committed: true,
                })
            }
            ExtensionEvaluation::RequiresOwnerApproval { .. }
            | ExtensionEvaluation::Denied { .. } => Ok(AtomicExtendResult {
                evaluation: eval,
                record: existing,
                previous: None,
                committed: false,
            }),
        }
    }

    fn mark_enforced(
        &mut self,
        scope: &ResourceScope,
        unenforced_dimensions: Vec<String>,
    ) -> Option<ScopeRecord> {
        let entry = self.map.get_mut(&scope.path())?;
        entry.enforcement_status = if unenforced_dimensions.is_empty() {
            EnforcementStatus::Applied
        } else {
            EnforcementStatus::PartiallyApplied
        };
        entry.unenforced_dimensions = unenforced_dimensions;
        entry.enforcer_drifted = false;
        entry.drift_reason = None;
        Some(entry.clone())
    }

    fn mark_drifted(&mut self, scope: &ResourceScope, reason: String) -> Option<ScopeRecord> {
        let entry = self.map.get_mut(&scope.path())?;
        entry.enforcement_status = EnforcementStatus::Drifted;
        entry.enforcer_drifted = true;
        entry.drift_reason = Some(reason);
        Some(entry.clone())
    }

    fn rollback_records(&mut self, previous: Vec<(String, Option<ScopeRecord>)>) {
        for (k, prev) in previous {
            match prev {
                Some(rec) => {
                    self.map.insert(k, rec);
                }
                None => {
                    self.map.remove(&k);
                }
            }
        }
    }
}

/// Thread-safe in-memory [`ResourceSealStore`] implementation.
#[derive(Debug, Clone)]
pub struct MemResourceSealStore {
    inner: Arc<Mutex<SealStoreEngine>>,
}

impl Default for MemResourceSealStore {
    fn default() -> Self {
        Self::with_limits(ResourceSealLimits::default())
    }
}

impl MemResourceSealStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(limits: ResourceSealLimits) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SealStoreEngine::new(limits))),
        }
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
        Ok(guard.map.get(&scope.path()).cloned())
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
            .map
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
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<StoreMutationResult, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        guard.upsert_budget(scope, budget, host, policy, now)
    }

    async fn set_seal(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        owner_approved: bool,
        approval_id: Option<String>,
        expected_revision: Option<u64>,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<SetSealResult, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        guard.set_seal(
            scope,
            seal,
            owner_approved,
            approval_id,
            expected_revision,
            host,
            policy,
            now,
        )
    }

    async fn resolve_enforced_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
        self_seal: Option<&ResourceSeal>,
    ) -> Result<ResourceBudget, ScopeStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        Ok(guard.resolve_effective_budget(scope, budget, self_seal))
    }

    async fn evaluate_and_extend(
        &self,
        req: &ScopeExtendRequest,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<AtomicExtendResult, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        guard.evaluate_and_extend(req, host, policy, now)
    }

    async fn mark_enforced(
        &self,
        scope: &ResourceScope,
        unenforced_dimensions: Vec<String>,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        Ok(guard.mark_enforced(scope, unenforced_dimensions))
    }

    async fn mark_drifted(
        &self,
        scope: &ResourceScope,
        reason: String,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        Ok(guard.mark_drifted(scope, reason))
    }

    async fn rollback_records(
        &self,
        previous: Vec<(String, Option<ScopeRecord>)>,
    ) -> Result<(), ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        guard.rollback_records(previous);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSealStoreFile {
    version: u32,
    records: Vec<ScopeRecord>,
}

/// Durable file-backed [`ResourceSealStore`] using atomic JSON writes and an
/// exclusive [`StateLock`] so seals and budgets survive broker restarts.
pub struct FileResourceSealStore {
    path: PathBuf,
    _lock: StateLock,
    inner: Mutex<SealStoreEngine>,
}

impl FileResourceSealStore {
    /// Opens or creates a durable seal store at `path` (with sibling `.lock` file).
    pub fn open(
        path: impl Into<PathBuf>,
        limits: ResourceSealLimits,
    ) -> Result<Self, ScopeStoreError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                ScopeStoreError::Backend(format!("create seal store dir {}: {e}", parent.display()))
            })?;
        }
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let lock = StateLock::new(&lock_path);
        let acquired = lock.try_acquire().map_err(|e| {
            ScopeStoreError::Backend(format!(
                "acquire seal store lock {}: {e}",
                lock_path.display()
            ))
        })?;
        if !acquired {
            return Err(ScopeStoreError::Backend(format!(
                "seal store lock {} is held by another process",
                lock_path.display()
            )));
        }

        let engine = match fs::read(&path) {
            Ok(bytes) => {
                let parsed: PersistedSealStoreFile =
                    serde_json::from_slice(&bytes).map_err(|e| {
                        ScopeStoreError::Backend(format!(
                            "parse seal store {}: {e}",
                            path.display()
                        ))
                    })?;
                SealStoreEngine::from_records(limits, parsed.records)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SealStoreEngine::new(limits),
            Err(e) => {
                return Err(ScopeStoreError::Backend(format!(
                    "read seal store {}: {e}",
                    path.display()
                )));
            }
        };

        Ok(Self {
            path,
            _lock: lock,
            inner: Mutex::new(engine),
        })
    }

    fn flush_locked(&self, engine: &SealStoreEngine) -> Result<(), ScopeStoreError> {
        let payload = PersistedSealStoreFile {
            version: 1,
            records: engine.map.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| ScopeStoreError::Backend(format!("serialize seal store: {e}")))?;
        write_atomic(&self.path, &bytes, ".resource-seals-", Some(0o640)).map_err(|e| {
            ScopeStoreError::Backend(format!("write seal store {}: {e}", self.path.display()))
        })
    }
}

#[async_trait]
impl ResourceSealStore for FileResourceSealStore {
    async fn get_scope(
        &self,
        scope: &ResourceScope,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError> {
        scope.validate()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        Ok(guard.map.get(&scope.path()).cloned())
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
            .map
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
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<StoreMutationResult, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        let res = guard.upsert_budget(scope.clone(), budget, host, policy, now)?;
        if let Err(e) = self.flush_locked(&guard) {
            guard.rollback_records(vec![(scope.path(), res.previous)]);
            return Err(e);
        }
        Ok(res)
    }

    async fn set_seal(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        owner_approved: bool,
        approval_id: Option<String>,
        expected_revision: Option<u64>,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<SetSealResult, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        let res = guard.set_seal(
            scope,
            seal,
            owner_approved,
            approval_id,
            expected_revision,
            host,
            policy,
            now,
        )?;
        if let Err(e) = self.flush_locked(&guard) {
            guard.rollback_records(res.previous_records);
            return Err(e);
        }
        Ok(res)
    }

    async fn resolve_enforced_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
        self_seal: Option<&ResourceSeal>,
    ) -> Result<ResourceBudget, ScopeStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        Ok(guard.resolve_effective_budget(scope, budget, self_seal))
    }

    async fn evaluate_and_extend(
        &self,
        req: &ScopeExtendRequest,
        host: &HostResourceSnapshot,
        policy: &ExtensionHeadroomPolicy,
        now: DateTime<Utc>,
    ) -> Result<AtomicExtendResult, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        let res = guard.evaluate_and_extend(req, host, policy, now)?;
        if res.committed
            && let Err(e) = self.flush_locked(&guard)
        {
            guard.rollback_records(vec![(req.scope.path(), res.previous)]);
            return Err(e);
        }
        Ok(res)
    }

    async fn mark_enforced(
        &self,
        scope: &ResourceScope,
        unenforced_dimensions: Vec<String>,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        let rec = guard.mark_enforced(scope, unenforced_dimensions);
        if rec.is_some() {
            self.flush_locked(&guard)?;
        }
        Ok(rec)
    }

    async fn mark_drifted(
        &self,
        scope: &ResourceScope,
        reason: String,
    ) -> Result<Option<ScopeRecord>, ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        let rec = guard.mark_drifted(scope, reason);
        if rec.is_some() {
            self.flush_locked(&guard)?;
        }
        Ok(rec)
    }

    async fn rollback_records(
        &self,
        previous: Vec<(String, Option<ScopeRecord>)>,
    ) -> Result<(), ScopeStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeStoreError::Backend("lock poisoned".to_string()))?;
        guard.rollback_records(previous);
        self.flush_locked(&guard)
    }
}

/// Report returned by [`ResourceSealEnforcer::apply_budget`] naming any budget dimensions
/// the active enforcer could not apply to the underlying runtime.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcerApplyReport {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unenforced_dimensions: Vec<String>,
}

/// Pluggable enforcer that applies a scope's [`ResourceBudget`] to an underlying
/// runtime (cgroup v2, container runtime, filesystem quota, or no-op/recording stub).
#[async_trait]
pub trait ResourceSealEnforcer: Send + Sync {
    async fn apply_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
    ) -> Result<EnforcerApplyReport, ScopeStoreError>;
}

/// Default no-op [`ResourceSealEnforcer`] for broker-only deployments without direct
/// host cgroup enforcement. Reports all configured dimensions as unenforced and retains
/// zero unbounded history.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopResourceSealEnforcer;

#[async_trait]
impl ResourceSealEnforcer for NoopResourceSealEnforcer {
    async fn apply_budget(
        &self,
        scope: &ResourceScope,
        budget: &ResourceBudget,
    ) -> Result<EnforcerApplyReport, ScopeStoreError> {
        scope.validate()?;
        budget.validate()?;
        Ok(EnforcerApplyReport {
            unenforced_dimensions: budget
                .configured_dimensions()
                .into_iter()
                .map(String::from)
                .collect(),
        })
    }
}

/// Recording [`ResourceSealEnforcer`] intended for unit and integration tests.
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
    ) -> Result<EnforcerApplyReport, ScopeStoreError> {
        scope.validate()?;
        budget.validate()?;
        let mut guard = self
            .applied
            .lock()
            .map_err(|_| ScopeStoreError::Enforcer("lock poisoned".to_string()))?;
        guard.push((scope.clone(), budget.clone()));
        Ok(EnforcerApplyReport::default())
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
    pub unenforced_dimensions: Vec<String>,
}

/// Builds a cgroup v2 control-file plan from a [`ResourceBudget`] and optional
/// block device `major:minor` identifier (e.g. `"259:0"` for NVMe) for `io.max`.
pub fn render_cgroup_v2_plan(
    budget: &ResourceBudget,
    io_device_maj_min: Option<&str>,
) -> CgroupV2ControlPlan {
    const CPU_PERIOD_US: u64 = 100_000;
    let cpu_max = budget.cpu_milli.map(|milli| {
        // L3: `ResourceBudget::validate` enforces `milli >= MIN_CPU_MILLI` (10m = 1000us),
        // so quota never silently rounds up above a smaller ceiling.
        let effective_milli = milli.max(MIN_CPU_MILLI);
        let quota = effective_milli.saturating_mul(CPU_PERIOD_US) / 1_000;
        format!("{quota} {CPU_PERIOD_US}")
    });
    let cpu_weight = budget.cpu_weight.map(|w| w.to_string());
    let memory_high = budget.memory_high_bytes.map(|b| b.to_string());
    let memory_max = budget.memory_max_bytes.map(|b| b.to_string());
    let memory_swap_max = budget.swap_max_bytes.map(|b| b.to_string());

    let mut unenforced = Vec::new();
    if budget.storage_bytes.is_some() {
        unenforced.push("storage_bytes".to_string());
    }
    if budget.storage_inodes.is_some() {
        unenforced.push("storage_inodes".to_string());
    }
    if budget.pressure.as_ref().is_some_and(|p| !p.is_empty()) {
        unenforced.push("pressure".to_string());
    }

    let io_max = match io_device_maj_min {
        Some(dev) => {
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
        }
        None => {
            if budget.io_read_bps.is_some() {
                unenforced.push("io_read_bps".to_string());
            }
            if budget.io_write_bps.is_some() {
                unenforced.push("io_write_bps".to_string());
            }
            if budget.io_read_iops.is_some() {
                unenforced.push("io_read_iops".to_string());
            }
            if budget.io_write_iops.is_some() {
                unenforced.push("io_write_iops".to_string());
            }
            None
        }
    };

    CgroupV2ControlPlan {
        cpu_max,
        cpu_weight,
        memory_high,
        memory_max,
        memory_swap_max,
        io_max,
        unenforced_dimensions: unenforced,
    }
}

/// Writes a [`CgroupV2ControlPlan`] to a cgroup v2 directory and resets any previously
/// written control files whose dimensions were removed.
pub fn write_cgroup_v2_plan(
    cgroup_dir: &Path,
    plan: &CgroupV2ControlPlan,
    io_device_maj_min: Option<&str>,
) -> Result<(), ScopeStoreError> {
    let write_or_reset = |file: &str,
                          value: &Option<String>,
                          reset_val: Option<&str>|
     -> Result<(), ScopeStoreError> {
        let path = cgroup_dir.join(file);
        if let Some(v) = value {
            fs::write(&path, format!("{v}\n"))
                .map_err(|e| ScopeStoreError::Enforcer(format!("write {}: {e}", path.display())))?;
        } else if let Some(reset) = reset_val
            && path.exists()
        {
            fs::write(&path, format!("{reset}\n"))
                .map_err(|e| ScopeStoreError::Enforcer(format!("reset {}: {e}", path.display())))?;
        }
        Ok(())
    };
    write_or_reset("cpu.max", &plan.cpu_max, Some("max 100000"))?;
    write_or_reset("cpu.weight", &plan.cpu_weight, Some("100"))?;
    write_or_reset("memory.high", &plan.memory_high, Some("max"))?;
    write_or_reset("memory.max", &plan.memory_max, Some("max"))?;
    write_or_reset("memory.swap.max", &plan.memory_swap_max, Some("max"))?;
    let io_reset =
        io_device_maj_min.map(|dev| format!("{dev} rbps=max wbps=max riops=max wiops=max"));
    write_or_reset("io.max", &plan.io_max, io_reset.as_deref())?;
    Ok(())
}

/// Cgroup v2 enforcer adapter mapping scope paths beneath `cgroup_root`.
#[derive(Debug, Clone)]
pub struct CgroupV2ResourceSealEnforcer {
    pub cgroup_root: PathBuf,
    pub io_device_maj_min: Option<String>,
    /// When `true`, rejects any budget containing dimensions that cgroup v2 cannot enforce
    /// (e.g. `storage_bytes`, `storage_inodes`, `pressure`, or I/O without `io_device_maj_min`).
    pub strict_enforcement: bool,
}

impl CgroupV2ResourceSealEnforcer {
    pub fn new(cgroup_root: impl Into<PathBuf>, io_device_maj_min: Option<String>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
            io_device_maj_min,
            strict_enforcement: false,
        }
    }

    pub fn with_strict_enforcement(mut self, strict: bool) -> Self {
        self.strict_enforcement = strict;
        self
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
    ) -> Result<EnforcerApplyReport, ScopeStoreError> {
        scope.validate()?;
        budget.validate()?;
        let plan = render_cgroup_v2_plan(budget, self.io_device_maj_min.as_deref());
        if self.strict_enforcement && !plan.unenforced_dimensions.is_empty() {
            return Err(ScopeStoreError::Enforcer(format!(
                "strict enforcement enabled; cgroup v2 cannot enforce dimensions: {}",
                plan.unenforced_dimensions.join(", ")
            )));
        }
        let dir = self.scope_cgroup_dir(scope);
        fs::create_dir_all(&dir).map_err(|e| {
            ScopeStoreError::Enforcer(format!("create cgroup dir {}: {e}", dir.display()))
        })?;
        write_cgroup_v2_plan(&dir, &plan, self.io_device_maj_min.as_deref())?;
        Ok(EnforcerApplyReport {
            unenforced_dimensions: plan.unenforced_dimensions,
        })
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unenforced_dimensions: Vec<String>,
}

/// Coordinates [`ResourceSealStore`], [`ResourceSealEnforcer`], and headroom-aware
/// multi-dimensional extension evaluation with serialized mutations and rollback on
/// enforcer failure.
#[derive(Clone)]
pub struct ResourceSealBroker {
    pub store: Arc<dyn ResourceSealStore>,
    pub enforcer: Arc<dyn ResourceSealEnforcer>,
    pub policy: ExtensionHeadroomPolicy,
    mutation_lock: Arc<AsyncMutex<()>>,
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
            mutation_lock: Arc::new(AsyncMutex::new(())),
        }
    }

    pub fn in_memory() -> Self {
        Self::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(NoopResourceSealEnforcer),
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

    async fn rollback_enforcer_and_store(
        &self,
        previous: Vec<(String, Option<ScopeRecord>)>,
        cause: &ScopeStoreError,
    ) {
        // 1. Restore previously existing store records FIRST.
        let mut existing_records: Vec<ScopeRecord> = Vec::new();
        let mut new_keys: Vec<String> = Vec::new();
        let mut existing_restore: Vec<(String, Option<ScopeRecord>)> = Vec::new();
        for (key, prev_opt) in previous {
            match prev_opt {
                Some(prev) => {
                    existing_restore.push((key, Some(prev.clone())));
                    existing_records.push(prev);
                }
                None => new_keys.push(key),
            }
        }
        if !existing_restore.is_empty()
            && let Err(store_err) = self.store.rollback_records(existing_restore).await
        {
            eprintln!("scope store rollback failed after ({cause}): {store_err}");
        }

        let mut drift_errors: Vec<(ResourceScope, String)> = Vec::new();
        let mut clean_new_keys: Vec<(String, Option<ScopeRecord>)> = Vec::new();

        // 2. Reset brand-new scopes and remove clean ones from the store BEFORE
        // re-applying existing records, so descendants resolve against the final
        // store state without any rolled-back brand-new ancestor seal.
        for key in new_keys {
            let Ok(scope) = ResourceScope::parse_path(&key) else {
                eprintln!(
                    "scope enforcer rollback skipped unparseable scope key '{key}' after ({cause})"
                );
                clean_new_keys.push((key, None));
                continue;
            };
            let reset_budget = match self
                .store
                .resolve_enforced_budget(&scope, &ResourceBudget::default(), None)
                .await
            {
                Ok(b) => b,
                Err(res_err) => {
                    let msg = format!(
                        "enforcer reset rollback budget resolution failed on new scope after ({cause}): {res_err}"
                    );
                    eprintln!("scope enforcer drift detected on {key}: {msg}");
                    drift_errors.push((scope, msg));
                    continue;
                }
            };
            if let Err(rb_err) = self.enforcer.apply_budget(&scope, &reset_budget).await {
                let msg = format!(
                    "enforcer reset rollback failed on new scope after ({cause}): {rb_err}"
                );
                eprintln!("scope enforcer drift detected on {key}: {msg}");
                drift_errors.push((scope, msg));
            } else {
                clean_new_keys.push((key, None));
            }
        }
        if !clean_new_keys.is_empty()
            && let Err(store_err) = self.store.rollback_records(clean_new_keys).await
        {
            eprintln!("scope store new-scope rollback failed after ({cause}): {store_err}");
        }

        // 3. Re-apply existing records against the final restored store state.
        for prev in existing_records {
            let prev_enforced = match self
                .store
                .resolve_enforced_budget(&prev.scope, &prev.budget, Some(&prev.seal))
                .await
            {
                Ok(b) => b,
                Err(res_err) => {
                    let msg = format!(
                        "enforcer rollback budget resolution failed after ({cause}): {res_err}"
                    );
                    eprintln!(
                        "scope enforcer drift detected on {}: {msg}",
                        prev.scope.path()
                    );
                    drift_errors.push((prev.scope, msg));
                    continue;
                }
            };
            if let Err(rb_err) = self
                .enforcer
                .apply_budget(&prev.scope, &prev_enforced)
                .await
            {
                let msg = format!("enforcer rollback failed after ({cause}): {rb_err}");
                eprintln!(
                    "scope enforcer drift detected on {}: {msg}",
                    prev.scope.path()
                );
                drift_errors.push((prev.scope, msg));
            }
        }

        for (scope, msg) in drift_errors {
            if let Err(drift_err) = self.store.mark_drifted(&scope, msg).await {
                eprintln!(
                    "scope store mark_drifted failed on {}: {drift_err}",
                    scope.path()
                );
            }
        }
    }

    pub async fn set_budget(
        &self,
        scope: ResourceScope,
        budget: ResourceBudget,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        self.set_budget_with_host(scope, budget, &HostResourceSnapshot::unavailable(), now)
            .await
    }

    pub async fn set_budget_with_host(
        &self,
        scope: ResourceScope,
        budget: ResourceBudget,
        host: &HostResourceSnapshot,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        let _guard = self.mutation_lock.lock().await;
        let key = scope.path();
        let mutated = self
            .store
            .upsert_budget(scope.clone(), budget, host, &self.policy, now)
            .await?;
        match self
            .enforcer
            .apply_budget(&scope, &mutated.enforced_budget)
            .await
        {
            Ok(report) => {
                let updated = self
                    .store
                    .mark_enforced(&scope, report.unenforced_dimensions)
                    .await?;
                Ok(updated.unwrap_or(mutated.record))
            }
            Err(e) => {
                self.rollback_enforcer_and_store(vec![(key, mutated.previous)], &e)
                    .await;
                Err(e)
            }
        }
    }

    pub async fn seal_scope(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        self.seal_scope_with_approval(scope, seal, false, None, now)
            .await
    }

    pub async fn seal_scope_with_host(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        host: &HostResourceSnapshot,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        self.seal_scope_checked(scope, seal, false, None, None, host, now)
            .await
    }

    pub async fn seal_scope_with_approval(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        owner_approved: bool,
        approval_id: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        self.seal_scope_checked(
            scope,
            seal,
            owner_approved,
            approval_id,
            None,
            &HostResourceSnapshot::unavailable(),
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seal_scope_checked(
        &self,
        scope: ResourceScope,
        seal: ResourceSeal,
        owner_approved: bool,
        approval_id: Option<String>,
        expected_revision: Option<u64>,
        host: &HostResourceSnapshot,
        now: DateTime<Utc>,
    ) -> Result<ScopeRecord, ScopeStoreError> {
        let _guard = self.mutation_lock.lock().await;
        let res = self
            .store
            .set_seal(
                scope.clone(),
                seal,
                owner_approved,
                approval_id,
                expected_revision,
                host,
                &self.policy,
                now,
            )
            .await?;

        let self_report = match self
            .enforcer
            .apply_budget(&scope, &res.enforced_budget)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.rollback_enforcer_and_store(res.previous_records, &e)
                    .await;
                return Err(e);
            }
        };

        for (desc_scope, desc_enforced) in &res.enforced_descendants {
            match self.enforcer.apply_budget(desc_scope, desc_enforced).await {
                Ok(desc_report) => {
                    let _ = self
                        .store
                        .mark_enforced(desc_scope, desc_report.unenforced_dimensions)
                        .await;
                }
                Err(e) => {
                    self.rollback_enforcer_and_store(res.previous_records, &e)
                        .await;
                    return Err(e);
                }
            }
        }

        let updated = self
            .store
            .mark_enforced(&scope, self_report.unenforced_dimensions)
            .await?;
        Ok(updated.unwrap_or(res.record))
    }

    /// Evaluates `req` against ancestor seals, self seal, sibling aggregate quotas,
    /// live host headroom/PSI, and owner approval; if granted, records and enforces the
    /// new budget atomically with rollback on enforcer failure.
    pub async fn extend_scope(
        &self,
        req: ScopeExtendRequest,
        host: &HostResourceSnapshot,
        now: DateTime<Utc>,
    ) -> Result<ScopeExtendOutcome, ScopeStoreError> {
        let _guard = self.mutation_lock.lock().await;
        let res = self
            .store
            .evaluate_and_extend(&req, host, &self.policy, now)
            .await?;
        if !res.committed {
            return Ok(ScopeExtendOutcome {
                evaluation: res.evaluation,
                record: res.record,
                unenforced_dimensions: Vec::new(),
            });
        }
        let rec = res
            .record
            .expect("committed extend_scope must return a record");
        let enforced = match self
            .store
            .resolve_enforced_budget(&req.scope, &rec.budget, Some(&rec.seal))
            .await
        {
            Ok(b) => b,
            Err(e) => {
                self.rollback_enforcer_and_store(vec![(req.scope.path(), res.previous)], &e)
                    .await;
                return Err(e);
            }
        };
        match self.enforcer.apply_budget(&req.scope, &enforced).await {
            Ok(report) => {
                let unenforced = report.unenforced_dimensions;
                let updated = self
                    .store
                    .mark_enforced(&req.scope, unenforced.clone())
                    .await?;
                Ok(ScopeExtendOutcome {
                    evaluation: res.evaluation,
                    record: Some(updated.unwrap_or(rec)),
                    unenforced_dimensions: unenforced,
                })
            }
            Err(e) => {
                self.rollback_enforcer_and_store(vec![(req.scope.path(), res.previous)], &e)
                    .await;
                Err(e)
            }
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
            .seal_scope_with_host(
                proj.clone(),
                ResourceSeal::sealed(proj_ceiling, "owner", "project cap", now),
                &host,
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
            .set_budget_with_host(thread.clone(), thread_budget.clone(), &host, now)
            .await
            .unwrap();
        broker
            .seal_scope_with_host(
                thread.clone(),
                ResourceSeal::sealed(thread_budget, "owner", "thread cap", now),
                &host,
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
            .set_budget_with_host(task.clone(), bad_task_budget, &host, now)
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
            .set_budget_with_host(task.clone(), ok_task_budget, &host, now)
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
        let report = enforcer.apply_budget(&scope, &budget).await.unwrap();
        assert!(report.unenforced_dimensions.is_empty());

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

    #[tokio::test]
    async fn file_resource_seal_store_persists_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seals.json");
        let now = Utc::now();
        let proj = ResourceScope::project("alpha");
        let ceiling = ResourceBudget {
            cpu_milli: Some(4_000),
            memory_max_bytes: Some(8 * GIB),
            ..Default::default()
        };

        {
            let store = FileResourceSealStore::open(&path, ResourceSealLimits::default()).unwrap();
            let host = calm_host();
            let policy = ExtensionHeadroomPolicy::default();
            store
                .set_seal(
                    proj.clone(),
                    ResourceSeal::sealed(ceiling.clone(), "owner", "persist test", now),
                    false,
                    None,
                    None,
                    &host,
                    &policy,
                    now,
                )
                .await
                .unwrap();
        }

        let reopened = FileResourceSealStore::open(&path, ResourceSealLimits::default()).unwrap();
        let loaded = reopened.get_scope(&proj).await.unwrap().unwrap();
        assert!(loaded.seal.sealed);
        assert_eq!(loaded.seal.ceiling, ceiling);
        assert_eq!(loaded.seal_history.len(), 1);
    }

    #[tokio::test]
    async fn sibling_aggregate_quota_blocks_overcommitting_sealed_parent() {
        let broker = ResourceSealBroker::in_memory();
        let host = calm_host();
        let now = Utc::now();
        let proj = ResourceScope::project("alpha");
        broker
            .seal_scope_with_host(
                proj,
                ResourceSeal::sealed(
                    ResourceBudget {
                        cpu_milli: Some(4_000),
                        memory_max_bytes: Some(8 * GIB),
                        ..Default::default()
                    },
                    "owner",
                    "cap",
                    now,
                ),
                &host,
                now,
            )
            .await
            .unwrap();

        broker
            .set_budget_with_host(
                ResourceScope::thread("alpha", "t1"),
                ResourceBudget {
                    cpu_milli: Some(3_000),
                    memory_max_bytes: Some(5 * GIB),
                    ..Default::default()
                },
                &host,
                now,
            )
            .await
            .unwrap();

        let err = broker
            .set_budget_with_host(
                ResourceScope::thread("alpha", "t2"),
                ResourceBudget {
                    cpu_milli: Some(2_000),
                    memory_max_bytes: Some(4 * GIB),
                    ..Default::default()
                },
                &host,
                now,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ScopeStoreError::ParentSealViolation(_)));
    }

    #[tokio::test]
    async fn r3_agg_none_dimension_cannot_escape_seal_time_sum() {
        let br = ResourceSealBroker::in_memory();
        let h = calm_host();
        let n = Utc::now();
        let p = ResourceScope::project("p");
        for x in ["a", "b", "c"] {
            br.set_budget_with_host(
                ResourceScope::thread("p", x),
                ResourceBudget {
                    cpu_milli: None,
                    memory_max_bytes: Some(GIB),
                    ..Default::default()
                },
                &h,
                n,
            )
            .await
            .unwrap();
        }
        let seal = ResourceSeal::sealed(
            ResourceBudget {
                cpu_milli: Some(4_000),
                memory_max_bytes: Some(8 * GIB),
                ..Default::default()
            },
            "owner",
            "cap",
            n,
        );
        let _ = br.seal_scope_with_host(p.clone(), seal, &h, n).await;
        let sum: u64 = br
            .list_scopes(Some(&p))
            .await
            .unwrap()
            .iter()
            .filter(|r| r.scope != p)
            .map(|r| r.budget.cpu_milli.unwrap_or(0))
            .sum();
        assert!(sum <= 4_000, "aggregate {sum} > 4000");
    }

    #[tokio::test]
    async fn r3_agg_sealed_thread_tasks_counted_against_project() {
        let br = ResourceSealBroker::in_memory();
        let h = calm_host();
        let n = Utc::now();
        let p = ResourceScope::project("p");
        let ta = ResourceScope::thread("p", "a");
        let tb = ResourceScope::thread("p", "b");
        br.seal_scope_with_host(
            p,
            ResourceSeal::sealed(
                ResourceBudget {
                    cpu_milli: Some(4_000),
                    ..Default::default()
                },
                "owner",
                "cap",
                n,
            ),
            &h,
            n,
        )
        .await
        .unwrap();
        br.set_budget_with_host(
            ta.clone(),
            ResourceBudget {
                cpu_milli: Some(4_000),
                ..Default::default()
            },
            &h,
            n,
        )
        .await
        .unwrap();
        br.seal_scope_with_host(
            ta.clone(),
            ResourceSeal::sealed(
                ResourceBudget {
                    cpu_milli: Some(4_000),
                    ..Default::default()
                },
                "owner",
                "cap",
                n,
            ),
            &h,
            n,
        )
        .await
        .unwrap();
        br.set_budget_with_host(
            ta,
            ResourceBudget {
                cpu_milli: Some(10),
                ..Default::default()
            },
            &h,
            n,
        )
        .await
        .unwrap();
        br.set_budget_with_host(
            tb,
            ResourceBudget {
                cpu_milli: Some(3_990),
                ..Default::default()
            },
            &h,
            n,
        )
        .await
        .unwrap();
        let r = br
            .set_budget_with_host(
                ResourceScope::micro_task("p", "a", "k"),
                ResourceBudget {
                    cpu_milli: Some(4_000),
                    ..Default::default()
                },
                &h,
                n,
            )
            .await;
        assert!(
            matches!(r, Err(ScopeStoreError::ParentSealViolation(_))),
            "task 4000 + thread b 3990 must be rejected against project 4000"
        );
    }

    #[tokio::test]
    async fn r3_agg_unsealed_thread_and_task_not_double_counted() {
        let br = ResourceSealBroker::in_memory();
        let h = calm_host();
        let n = Utc::now();
        br.seal_scope_with_host(
            ResourceScope::project("p"),
            ResourceSeal::sealed(
                ResourceBudget {
                    cpu_milli: Some(4_000),
                    ..Default::default()
                },
                "owner",
                "cap",
                n,
            ),
            &h,
            n,
        )
        .await
        .unwrap();
        br.set_budget_with_host(
            ResourceScope::thread("p", "a"),
            ResourceBudget {
                cpu_milli: Some(3_000),
                ..Default::default()
            },
            &h,
            n,
        )
        .await
        .unwrap();
        let r = br
            .set_budget_with_host(
                ResourceScope::micro_task("p", "a", "k"),
                ResourceBudget {
                    cpu_milli: Some(2_000),
                    ..Default::default()
                },
                &h,
                n,
            )
            .await;
        assert!(
            r.is_ok(),
            "legitimate nested task must not be double-counted"
        );
    }

    struct FailOnSuffix(&'static str, RecordingResourceSealEnforcer);

    #[async_trait]
    impl ResourceSealEnforcer for FailOnSuffix {
        async fn apply_budget(
            &self,
            s: &ResourceScope,
            x: &ResourceBudget,
        ) -> Result<EnforcerApplyReport, ScopeStoreError> {
            self.1.apply_budget(s, x).await?;
            if s.path().ends_with(self.0) {
                return Err(ScopeStoreError::Enforcer("partial write".into()));
            }
            Ok(EnforcerApplyReport::default())
        }
    }

    #[tokio::test]
    async fn r3_new_scope_partial_failure_records_enforcer_drift() {
        let e = Arc::new(FailOnSuffix(
            "thread/a",
            RecordingResourceSealEnforcer::new(),
        ));
        let br = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            e.clone(),
            ExtensionHeadroomPolicy::default(),
        );
        let ta = ResourceScope::thread("p", "a");
        let err = br
            .set_budget_with_host(
                ta.clone(),
                ResourceBudget {
                    cpu_milli: Some(2_000),
                    ..Default::default()
                },
                &calm_host(),
                Utc::now(),
            )
            .await;
        assert!(err.is_err());
        // Initial apply + rollback reset attempt both hit the enforcer.
        assert_eq!(e.1.applied().len(), 2);
        let rec = br
            .get_scope(&ta)
            .await
            .unwrap()
            .expect("drifted new scope must remain visible in store");
        assert!(rec.enforcer_drifted);
        assert!(
            rec.drift_reason
                .as_deref()
                .unwrap_or_default()
                .contains("enforcer reset rollback failed")
        );
    }

    #[tokio::test]
    async fn r4_cgroup_seal_enforces_ceiling_without_clearing_limit() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("project/p");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("memory.max"), format!("{}\n", 2 * GIB)).unwrap();
        let b = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(CgroupV2ResourceSealEnforcer::new(d.path(), None)),
            ExtensionHeadroomPolicy::default(),
        );
        let r = b
            .seal_scope(
                ResourceScope::project("p"),
                ResourceSeal::sealed(
                    ResourceBudget {
                        memory_max_bytes: Some(4 * GIB),
                        ..Default::default()
                    },
                    "owner",
                    "cap",
                    Utc::now(),
                ),
                Utc::now(),
            )
            .await
            .unwrap();
        let got = std::fs::read_to_string(dir.join("memory.max")).unwrap();
        assert_eq!(got.trim(), (4 * GIB).to_string());
        assert_eq!(r.enforcement_status, EnforcementStatus::Applied);
        assert!(r.unenforced_dimensions.is_empty());
        assert_eq!(r.budget, ResourceBudget::default());
    }

    #[tokio::test]
    async fn r4_empty_budget_under_operator_project_seal_does_not_grant_ceiling() {
        let b = ResourceSealBroker::in_memory();
        let n = Utc::now();
        b.seal_scope_with_host(
            ResourceScope::project("p"),
            ResourceSeal::sealed(
                ResourceBudget {
                    memory_max_bytes: Some(32 * GIB),
                    ..Default::default()
                },
                "owner",
                "cap",
                n,
            ),
            &calm_host(),
            n,
        )
        .await
        .unwrap();
        assert!(!ResourceBudget::default().increases_over(&ResourceBudget::default()));
        let r = b
            .set_budget_with_host(
                ResourceScope::thread("p", "t"),
                ResourceBudget::default(),
                &calm_host(),
                n,
            )
            .await
            .unwrap();
        assert_eq!(r.budget.memory_max_bytes, None);
    }

    #[tokio::test]
    async fn r4_uncapped_child_receives_project_seal_ceiling() {
        let d = tempfile::tempdir().unwrap();
        let b = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(CgroupV2ResourceSealEnforcer::new(d.path(), None)),
            ExtensionHeadroomPolicy::default(),
        );
        let n = Utc::now();
        let t = ResourceScope::thread("p", "t");
        b.set_budget_with_host(
            t,
            ResourceBudget {
                cpu_milli: Some(1000),
                ..Default::default()
            },
            &calm_host(),
            n,
        )
        .await
        .unwrap();
        b.seal_scope_with_host(
            ResourceScope::project("p"),
            ResourceSeal::sealed(
                ResourceBudget {
                    memory_max_bytes: Some(4 * GIB),
                    ..Default::default()
                },
                "owner",
                "cap",
                n,
            ),
            &calm_host(),
            n,
        )
        .await
        .unwrap();
        let proj = std::fs::read_to_string(d.path().join("project/p/memory.max")).unwrap();
        let thread =
            std::fs::read_to_string(d.path().join("project/p/thread/t/memory.max")).unwrap();
        assert_eq!(proj.trim(), (4 * GIB).to_string());
        assert_eq!(thread.trim(), (4 * GIB).to_string());
    }

    #[derive(Default)]
    struct R5RecordingKernel {
        live: Mutex<BTreeMap<String, ResourceBudget>>,
        fail_on: Mutex<Option<String>>,
    }

    impl R5RecordingKernel {
        fn mem(&self, scope: &ResourceScope) -> Option<u64> {
            self.live
                .lock()
                .unwrap()
                .get(&scope.path())
                .and_then(|b| b.memory_max_bytes)
        }
    }

    #[async_trait]
    impl ResourceSealEnforcer for R5RecordingKernel {
        async fn apply_budget(
            &self,
            scope: &ResourceScope,
            budget: &ResourceBudget,
        ) -> Result<EnforcerApplyReport, ScopeStoreError> {
            let mut fail = self.fail_on.lock().unwrap();
            if fail.as_deref() == Some(scope.path().as_str()) {
                *fail = None;
                return Err(ScopeStoreError::Enforcer("EIO".into()));
            }
            self.live
                .lock()
                .unwrap()
                .insert(scope.path(), budget.clone());
            Ok(EnforcerApplyReport::default())
        }
    }

    async fn run_failed_seal_change(old: u64, new: u64) -> (Option<u64>, ScopeRecord, ScopeRecord) {
        let kernel = Arc::new(R5RecordingKernel::default());
        let broker = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            kernel.clone(),
            ExtensionHeadroomPolicy::default(),
        );
        let now = Utc::now();
        let host = calm_host();
        let p = ResourceScope::project("p");
        let a = ResourceScope::thread("p", "a");
        let z = ResourceScope::thread("p", "z");
        let seal_mem = |b| {
            ResourceSeal::sealed(
                ResourceBudget {
                    memory_max_bytes: Some(b),
                    ..Default::default()
                },
                "owner",
                "cap",
                now,
            )
        };
        broker
            .seal_scope_with_host(p.clone(), seal_mem(old), &host, now)
            .await
            .unwrap();
        for t in [&a, &z] {
            broker
                .set_budget_with_host(t.clone(), ResourceBudget::default(), &host, now)
                .await
                .unwrap();
        }
        assert_eq!(kernel.mem(&a), Some(old));
        *kernel.fail_on.lock().unwrap() = Some(z.path());
        broker
            .seal_scope_checked(
                p.clone(),
                seal_mem(new),
                true,
                Some("ap".into()),
                None,
                &host,
                now,
            )
            .await
            .unwrap_err();
        (
            kernel.mem(&a),
            broker.get_scope(&a).await.unwrap().unwrap(),
            broker.get_scope(&p).await.unwrap().unwrap(),
        )
    }

    #[tokio::test]
    async fn r5_failed_relax_rollback_restores_descendant_limit() {
        let (live, ra, rp) = run_failed_seal_change(4 * GIB, 64 * GIB).await;
        assert_eq!(live, Some(4 * GIB));
        assert_eq!(rp.seal.ceiling.memory_max_bytes, Some(4 * GIB));
        assert!(!ra.enforcer_drifted);
    }

    #[tokio::test]
    async fn r5_failed_tighten_rollback_restores_descendant_limit() {
        let (live, ra, rp) = run_failed_seal_change(64 * GIB, 4 * GIB).await;
        assert_eq!(live, Some(64 * GIB));
        assert_eq!(rp.seal.ceiling.memory_max_bytes, Some(64 * GIB));
        assert!(!ra.enforcer_drifted);
    }

    #[tokio::test]
    async fn r5_owner_approved_cpu_extend_does_not_grant_memory_ceiling() {
        let broker = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(R5RecordingKernel::default()),
            ExtensionHeadroomPolicy::default(),
        );
        let now = Utc::now();
        let host = calm_host();
        let t = ResourceScope::thread("p", "t");
        broker
            .set_budget_with_host(
                t.clone(),
                ResourceBudget {
                    cpu_milli: Some(1000),
                    ..Default::default()
                },
                &host,
                now,
            )
            .await
            .unwrap();
        broker
            .seal_scope_with_host(
                t.clone(),
                ResourceSeal::sealed(
                    ResourceBudget {
                        cpu_milli: Some(8000),
                        memory_max_bytes: Some(64 * GIB),
                        ..Default::default()
                    },
                    "owner",
                    "cap",
                    now,
                ),
                &host,
                now,
            )
            .await
            .unwrap();
        let outcome = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: t,
                    requested: ResourceBudget {
                        cpu_milli: Some(1100),
                        ..Default::default()
                    },
                    reason: "cpu bump".into(),
                    approval_id: Some("ap".into()),
                    owner_approved: true,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        let rec = outcome.record.unwrap();
        assert_eq!(rec.budget.cpu_milli, Some(1100));
        assert_eq!(rec.budget.memory_max_bytes, None);
    }

    #[tokio::test]
    async fn r5_auto_cpu_extend_does_not_inherit_memory_ceiling() {
        let broker = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(R5RecordingKernel::default()),
            ExtensionHeadroomPolicy::default(),
        );
        let now = Utc::now();
        let host = calm_host();
        let t = ResourceScope::thread("p", "t");
        broker
            .set_budget_with_host(
                t.clone(),
                ResourceBudget {
                    cpu_milli: Some(1000),
                    ..Default::default()
                },
                &host,
                now,
            )
            .await
            .unwrap();
        broker
            .seal_scope_with_host(
                t.clone(),
                ResourceSeal::sealed(
                    ResourceBudget {
                        cpu_milli: Some(8000),
                        memory_max_bytes: Some(8 * GIB),
                        ..Default::default()
                    },
                    "owner",
                    "cap",
                    now,
                ),
                &host,
                now,
            )
            .await
            .unwrap();
        let outcome = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: t,
                    requested: ResourceBudget {
                        cpu_milli: Some(1001),
                        ..Default::default()
                    },
                    reason: "tiny cpu bump".into(),
                    approval_id: None,
                    owner_approved: false,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        let rec = outcome.record.unwrap();
        assert_eq!(rec.budget.cpu_milli, Some(1001));
        assert_eq!(rec.budget.memory_max_bytes, None);
    }

    #[tokio::test]
    async fn r5_mark_drifted_sets_enforcement_status_to_drifted() {
        let store = MemResourceSealStore::new();
        let now = Utc::now();
        let scope = ResourceScope::thread("p", "t");
        store
            .upsert_budget(
                scope.clone(),
                ResourceBudget {
                    cpu_milli: Some(1000),
                    ..Default::default()
                },
                &calm_host(),
                &ExtensionHeadroomPolicy::default(),
                now,
            )
            .await
            .unwrap();
        store.mark_enforced(&scope, vec![]).await.unwrap();
        let drifted = store
            .mark_drifted(&scope, "rollback failed".into())
            .await
            .unwrap()
            .unwrap();
        assert!(drifted.enforcer_drifted);
        assert_eq!(drifted.enforcement_status, EnforcementStatus::Drifted);
    }

    #[tokio::test]
    async fn r6_failed_brand_new_project_seal_rollback_clears_descendant_limits() {
        let kernel = Arc::new(R5RecordingKernel::default());
        let broker = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            kernel.clone(),
            ExtensionHeadroomPolicy::default(),
        );
        let now = Utc::now();
        let host = calm_host();
        let p = ResourceScope::project("p");
        let a = ResourceScope::thread("p", "a");
        let z = ResourceScope::thread("p", "z");
        for t in [&a, &z] {
            broker
                .set_budget_with_host(
                    t.clone(),
                    ResourceBudget {
                        cpu_milli: Some(1000),
                        ..Default::default()
                    },
                    &host,
                    now,
                )
                .await
                .unwrap();
        }
        assert_eq!(kernel.mem(&a), None);
        *kernel.fail_on.lock().unwrap() = Some(z.path());
        broker
            .seal_scope_with_host(
                p.clone(),
                ResourceSeal::sealed(
                    ResourceBudget {
                        memory_max_bytes: Some(4 * GIB),
                        ..Default::default()
                    },
                    "owner",
                    "cap",
                    now,
                ),
                &host,
                now,
            )
            .await
            .unwrap_err();
        assert!(broker.get_scope(&p).await.unwrap().is_none());
        assert_eq!(kernel.mem(&a), None);
        let ra = broker.get_scope(&a).await.unwrap().unwrap();
        assert!(!ra.enforcer_drifted);
    }

    #[tokio::test]
    async fn r6_owner_approved_memory_high_above_sealed_memory_max_denied() {
        let broker = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(R5RecordingKernel::default()),
            ExtensionHeadroomPolicy::default(),
        );
        let now = Utc::now();
        let host = calm_host();
        let t = ResourceScope::thread("p", "t");
        broker
            .seal_scope_with_host(
                t.clone(),
                ResourceSeal::sealed(
                    ResourceBudget {
                        memory_max_bytes: Some(4 * GIB),
                        ..Default::default()
                    },
                    "owner",
                    "cap",
                    now,
                ),
                &host,
                now,
            )
            .await
            .unwrap();
        let outcome = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: t.clone(),
                    requested: ResourceBudget {
                        memory_high_bytes: Some(8 * GIB),
                        ..Default::default()
                    },
                    reason: "invalid high > max".into(),
                    approval_id: Some("ap".into()),
                    owner_approved: true,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome.evaluation,
            ExtensionEvaluation::Denied { ref code, .. } if code == "invalid_budget"
        ));
        let rec = broker.get_scope(&t).await.unwrap().unwrap();
        assert!(rec.seal.ceiling.validate().is_ok());
    }

    #[tokio::test]
    async fn r7_within_ceiling_cpu_extend_keeps_sealed_ceiling_valid() {
        let broker = ResourceSealBroker::new(
            Arc::new(MemResourceSealStore::new()),
            Arc::new(R5RecordingKernel::default()),
            ExtensionHeadroomPolicy::default(),
        );
        let now = Utc::now();
        let host = calm_host();
        let t = ResourceScope::thread("p", "t-r7");

        // Establish initial scope budget: memory_max = 2 GiB, cpu = 1000m.
        let initial = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: t.clone(),
                    requested: ResourceBudget {
                        memory_max_bytes: Some(2 * GIB),
                        cpu_milli: Some(1_000),
                        ..Default::default()
                    },
                    reason: "initial".into(),
                    approval_id: None,
                    owner_approved: false,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        assert!(matches!(
            initial.evaluation,
            ExtensionEvaluation::AutoGranted { .. }
        ));

        // Seal with only memory_high = 8 GiB (no memory_max in ceiling).
        broker
            .seal_scope_with_host(
                t.clone(),
                ResourceSeal::sealed(
                    ResourceBudget {
                        memory_high_bytes: Some(8 * GIB),
                        ..Default::default()
                    },
                    "owner",
                    "memory_high ceiling only",
                    now,
                ),
                &host,
                now,
            )
            .await
            .unwrap();

        // Request 1100m CPU (unapproved, inside ceiling) -> succeeds and ceiling stays valid.
        let out_1100 = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: t.clone(),
                    requested: ResourceBudget {
                        cpu_milli: Some(1_100),
                        ..Default::default()
                    },
                    reason: "cpu bump 1100m".into(),
                    approval_id: None,
                    owner_approved: false,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        assert!(matches!(
            out_1100.evaluation,
            ExtensionEvaluation::AutoGranted { .. }
        ));
        let rec = broker.get_scope(&t).await.unwrap().unwrap();
        assert_eq!(rec.budget.cpu_milli, Some(1_100));
        assert_eq!(rec.seal.ceiling.memory_high_bytes, Some(8 * GIB));
        assert_eq!(rec.seal.ceiling.memory_max_bytes, None);
        assert!(rec.seal.ceiling.validate().is_ok());

        // Request 1200m CPU (owner_approved, still inside ceiling) -> succeeds and does not
        // merge memory_max_bytes into the ceiling.
        let out_1200 = broker
            .extend_scope(
                ScopeExtendRequest {
                    scope: t.clone(),
                    requested: ResourceBudget {
                        cpu_milli: Some(1_200),
                        ..Default::default()
                    },
                    reason: "cpu bump 1200m".into(),
                    approval_id: Some("ap-r7".into()),
                    owner_approved: true,
                },
                &host,
                now,
            )
            .await
            .unwrap();
        assert!(matches!(
            out_1200.evaluation,
            ExtensionEvaluation::AutoGranted { .. }
        ));
        let rec = broker.get_scope(&t).await.unwrap().unwrap();
        assert_eq!(rec.budget.cpu_milli, Some(1_200));
        assert_eq!(rec.seal.ceiling.memory_high_bytes, Some(8 * GIB));
        assert_eq!(rec.seal.ceiling.memory_max_bytes, None);
        assert!(rec.seal.ceiling.validate().is_ok());
    }
}
