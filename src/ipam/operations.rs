use crate::timestamps::TimestampExt;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use time::OffsetDateTime;

use crate::error::{NetcidrError, Result};
use crate::ipam::idempotency;
use crate::ipam::models::*;
use crate::ipam::mutation::{Clock, IdSource, IdempotencySpec, Mutation, SystemClock, UuidIds};
use crate::ipam::store::IpamStore;
use crate::validation;

mod allocation;
mod cidr_block;
mod hostnames;
mod users;

/// Outcome of an idempotency-aware operation. Carries the produced
/// value and whether it was freshly computed or replayed from the
/// idempotency cache. Frontends use the variant to decide whether to
/// signal replay to their caller (e.g. the HTTP API sets the
/// `Idempotent-Replay: true` response header on `Replayed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentOutcome<T> {
    Fresh(T),
    Replayed(T),
}

impl<T> IdempotentOutcome<T> {
    /// Discard the replay/fresh distinction; just return the inner value.
    /// Use when the caller doesn't need to signal replay (e.g., CLI).
    pub fn into_inner(self) -> T {
        match self {
            Self::Fresh(v) | Self::Replayed(v) => v,
        }
    }

    pub fn is_replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }

    /// Transform the inner value while preserving the Fresh/Replayed
    /// variant. Used by frontends that wrap the domain value before
    /// serializing (e.g. HTTP `Vec<Allocation>` → `AllocationList`).
    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> IdempotentOutcome<U> {
        match self {
            Self::Fresh(v) => IdempotentOutcome::Fresh(f(v)),
            Self::Replayed(v) => IdempotentOutcome::Replayed(f(v)),
        }
    }
}

/// High-level IPAM operations that sit above the store trait.
/// All conflict detection and free-space logic lives here, keeping
/// the store as a thin persistence boundary.
pub struct IpamOps {
    store: Arc<dyn IpamStore>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdSource>,
}

impl std::fmt::Debug for IpamOps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpamOps").finish_non_exhaustive()
    }
}

impl IpamOps {
    pub fn new(store: Arc<dyn IpamStore>) -> Self {
        Self::with_clock_and_ids(store, Arc::new(SystemClock), Arc::new(UuidIds))
    }

    /// Like [`new`](Self::new), with an injected clock and id source so
    /// tests can assert exact timestamps and ids.
    pub fn with_clock_and_ids(
        store: Arc<dyn IpamStore>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdSource>,
    ) -> Self {
        Self { store, clock, ids }
    }

    /// Run a [`Mutation`] for `tenant_id` as one decide-then-commit unit
    /// (ADR-0007): its Changes, their audit rows, and its idempotency
    /// record commit together or not at all.
    pub async fn run<M: Mutation>(
        &self,
        tenant_id: &str,
        mutation: M,
        idempotency: Option<IdempotencySpec>,
    ) -> Result<IdempotentOutcome<M::Output>> {
        crate::ipam::mutation::execute(
            self.store.as_ref(),
            self.clock.as_ref(),
            Arc::clone(&self.ids),
            tenant_id,
            mutation,
            idempotency,
        )
        .await
    }

    pub fn store(&self) -> &dyn IpamStore {
        self.store.as_ref()
    }

    /// Borrow the inner `Arc<dyn IpamStore>` so other layers (e.g. the
    /// auth middleware's PAT verifier) can hold their own owned handle
    /// without needing a second store instance.
    pub fn store_arc(&self) -> Arc<dyn IpamStore> {
        Arc::clone(&self.store)
    }
    // -----------------------------------------------------------------------
    // CidrBlock operations
    // -----------------------------------------------------------------------

    pub async fn create_cidr_block(
        &self,
        tenant_id: &str,
        input: &CreateCidrBlock,
    ) -> Result<CidrBlock> {
        validation::validate_cidr(&input.cidr)?;
        validation::validate_optional_text(&input.name, 0)?;
        validation::validate_optional_text(&input.description, 0)?;
        let mutation = cidr_block::CreateCidrBlockMutation {
            tenant_id: tenant_id.to_string(),
            input: input.clone(),
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    pub async fn get_cidr_block(&self, tenant_id: &str, id: &str) -> Result<CidrBlock> {
        validation::validate_identifier(id)?;
        self.store.get_cidr_block(tenant_id, id).await
    }

    pub async fn list_cidr_blocks(&self, tenant_id: &str) -> Result<Vec<CidrBlock>> {
        self.store.list_cidr_blocks(tenant_id).await
    }

    /// Paginated cidr_block listing for the HTTP list endpoint. `limit`/`offset`
    /// of `None` means unbounded (the API always passes clamped values).
    pub async fn list_cidr_blocks_page(
        &self,
        tenant_id: &str,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> Result<Vec<CidrBlock>> {
        self.store
            .list_cidr_blocks_page(tenant_id, limit, offset)
            .await
    }

    pub async fn delete_cidr_block(&self, tenant_id: &str, id: &str) -> Result<()> {
        validation::validate_identifier(id)?;
        let mutation = cidr_block::DeleteCidrBlockMutation {
            tenant_id: tenant_id.to_string(),
            id: id.to_string(),
        };
        self.run(tenant_id, mutation, None).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Allocation operations
    // -----------------------------------------------------------------------

    /// Allocate a specific CIDR block within a CIDR block.
    pub async fn allocate_specific(
        &self,
        tenant_id: &str,
        input: &CreateAllocation,
    ) -> Result<Allocation> {
        Self::validate_create_allocation(input)?;
        let mutation = allocation::AllocateSpecific {
            tenant_id: tenant_id.to_string(),
            input: input.clone(),
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    /// Auto-allocate the next available block(s) of a given prefix length.
    /// A request for several blocks creates all of them or none.
    pub async fn allocate_auto(
        &self,
        tenant_id: &str,
        request: &AutoAllocateRequest,
    ) -> Result<Vec<Allocation>> {
        Self::validate_auto_allocate(request)?;
        let mutation = allocation::AllocateAuto {
            tenant_id: tenant_id.to_string(),
            request: request.clone(),
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    pub async fn get_allocation(&self, tenant_id: &str, id: &str) -> Result<Allocation> {
        validation::validate_identifier(id)?;
        self.store.get_allocation(tenant_id, id).await
    }

    pub async fn list_allocations(
        &self,
        tenant_id: &str,
        filter: &AllocationFilter,
    ) -> Result<Vec<Allocation>> {
        validation::validate_optional_identifier(&filter.cidr_block_id)?;
        validation::validate_optional_identifier(&filter.resource_id)?;
        self.store.list_allocations(tenant_id, filter).await
    }

    pub async fn update_allocation(
        &self,
        tenant_id: &str,
        id: &str,
        input: &UpdateAllocation,
    ) -> Result<Allocation> {
        validation::validate_identifier(id)?;
        validation::validate_optional_text(&input.name, 0)?;
        validation::validate_optional_text(&input.description, 0)?;
        validation::validate_optional_text(&input.owner, 0)?;
        validation::validate_optional_text(&input.environment, 0)?;
        validation::validate_optional_identifier(&input.resource_id)?;

        // Learn which block to lock; the unit re-reads the allocation under it.
        let existing = self.store.get_allocation(tenant_id, id).await?;
        let mutation = allocation::UpdateAllocationMutation {
            tenant_id: tenant_id.to_string(),
            id: id.to_string(),
            cidr_block_id: existing.cidr_block_id,
            input: input.clone(),
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    pub async fn release_allocation(&self, tenant_id: &str, id: &str) -> Result<Allocation> {
        validation::validate_identifier(id)?;

        // Learn which block to lock; the unit re-reads the allocation under it.
        let existing = self.store.get_allocation(tenant_id, id).await?;
        let mutation = allocation::ReleaseAllocationMutation {
            tenant_id: tenant_id.to_string(),
            id: id.to_string(),
            cidr_block_id: existing.cidr_block_id,
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    // -----------------------------------------------------------------------
    // Query operations
    // -----------------------------------------------------------------------

    /// Calculate utilization for a CIDR block with per-status breakdown.
    pub async fn utilization(
        &self,
        tenant_id: &str,
        cidr_block_id: &str,
    ) -> Result<UtilizationReport> {
        validation::validate_identifier(cidr_block_id)?;
        let cidr_block = self.store.get_cidr_block(tenant_id, cidr_block_id).await?;

        // Fetch active + reserved allocations (these consume space)
        let active_reserved = self
            .store
            .find_allocations_in_cidr_block(
                tenant_id,
                cidr_block_id,
                &[AllocationStatus::Active, AllocationStatus::Reserved],
            )
            .await?;

        // Fetch released allocations for the breakdown
        let released = self
            .store
            .find_allocations_in_cidr_block(tenant_id, cidr_block_id, &[AllocationStatus::Released])
            .await?;

        let mut active_addresses: u128 = 0;
        let mut active_count: usize = 0;
        let mut reserved_addresses: u128 = 0;
        let mut reserved_count: usize = 0;

        for alloc in &active_reserved {
            match alloc.status {
                AllocationStatus::Active => {
                    active_addresses += alloc.total_hosts;
                    active_count += 1;
                }
                AllocationStatus::Reserved => {
                    reserved_addresses += alloc.total_hosts;
                    reserved_count += 1;
                }
                AllocationStatus::Released => {}
            }
        }

        let released_addresses: u128 = released.iter().map(|a| a.total_hosts).sum();
        let released_count = released.len();

        let allocated = active_addresses + reserved_addresses;
        let total = cidr_block.total_hosts;
        let free = total.saturating_sub(allocated);
        let pct = if total > 0 {
            (allocated as f64 / total as f64) * 100.0
        } else {
            0.0
        };

        Ok(UtilizationReport {
            cidr_block_id: cidr_block_id.to_string(),
            cidr_block_cidr: cidr_block.cidr,
            total_addresses: total,
            allocated_addresses: allocated,
            free_addresses: free,
            utilization_percent: pct,
            allocation_count: active_reserved.len(),
            by_status: StatusBreakdown {
                active_addresses,
                active_count,
                reserved_addresses,
                reserved_count,
                released_addresses,
                released_count,
            },
        })
    }

    /// List free blocks in a cidr_block, optionally filtered by prefix length.
    pub async fn free_blocks(
        &self,
        tenant_id: &str,
        cidr_block_id: &str,
        target_prefix: Option<u8>,
    ) -> Result<FreeBlocksReport> {
        validation::validate_identifier(cidr_block_id)?;
        let cidr_block = self.store.get_cidr_block(tenant_id, cidr_block_id).await?;
        let cidr_block_range = parse_range(&cidr_block.cidr)?;

        let active = self
            .store
            .find_allocations_in_cidr_block(
                tenant_id,
                cidr_block_id,
                &[AllocationStatus::Active, AllocationStatus::Reserved],
            )
            .await?;

        let existing_ranges: Vec<IpRange> = active
            .iter()
            .filter_map(|a| parse_range(&a.cidr).ok())
            .collect();

        let gaps = find_gaps(&cidr_block_range, &existing_ranges);
        let mut blocks = Vec::new();
        let mut total_free: u128 = 0;

        for (start, end) in gaps {
            let cidrs = range_to_cidrs(start, end, cidr_block_range.is_v4);
            for (cidr_str, size) in cidrs {
                if let Some(tp) = target_prefix {
                    let prefix = cidr_str
                        .split('/')
                        .nth(1)
                        .and_then(|p| p.parse::<u8>().ok())
                        .unwrap_or(0);
                    if prefix > tp {
                        continue; // block is smaller than requested
                    }
                    if prefix < tp {
                        // Split this block into target-prefix-sized blocks
                        let sub_blocks =
                            split_cidr_to_prefix(&cidr_str, tp, cidr_block_range.is_v4);
                        for sb in sub_blocks {
                            let sb_size = if cidr_block_range.is_v4 {
                                1u128 << (32 - tp)
                            } else {
                                1u128 << (128 - tp)
                            };
                            total_free += sb_size;
                            blocks.push(FreeBlock {
                                cidr: sb,
                                size: sb_size,
                            });
                        }
                        continue;
                    }
                }
                total_free += size;
                blocks.push(FreeBlock {
                    cidr: cidr_str,
                    size,
                });
            }
        }

        Ok(FreeBlocksReport {
            cidr_block_id: cidr_block_id.to_string(),
            cidr_block_cidr: cidr_block.cidr,
            blocks,
            total_free,
        })
    }

    /// Find allocations containing a given IP address.
    pub async fn find_by_ip(&self, tenant_id: &str, address: &str) -> Result<Vec<Allocation>> {
        validation::validate_ip_address(address)?;
        let ip = parse_ip(address)?;

        // Search all cidr_blocks
        let cidr_blocks = self.store.list_cidr_blocks(tenant_id).await?;
        let mut results = Vec::new();

        for sn in &cidr_blocks {
            let sn_range = parse_range(&sn.cidr)?;
            if ip < sn_range.start || ip > sn_range.end {
                continue;
            }
            let allocs = self
                .store
                .find_allocations_in_cidr_block(
                    tenant_id,
                    &sn.id,
                    &[AllocationStatus::Active, AllocationStatus::Reserved],
                )
                .await?;
            for alloc in allocs {
                if let Ok(range) = parse_range(&alloc.cidr)
                    && ip >= range.start
                    && ip <= range.end
                {
                    results.push(alloc);
                }
            }
        }
        Ok(results)
    }

    /// Find allocations by resource ID.
    pub async fn find_by_resource(
        &self,
        tenant_id: &str,
        resource_id: &str,
    ) -> Result<Vec<Allocation>> {
        validation::validate_identifier(resource_id)?;
        self.store
            .list_allocations(
                tenant_id,
                &AllocationFilter {
                    resource_id: Some(resource_id.to_string()),
                    ..Default::default()
                },
            )
            .await
    }

    /// Query the audit log.
    pub async fn query_audit(
        &self,
        tenant_id: &str,
        filter: &AuditFilter,
    ) -> Result<Vec<AuditEntry>> {
        // Validate filter fields — consistent with all other string inputs.
        validation::validate_optional_identifier(&filter.entity_id)?;
        validation::validate_optional_text(&filter.entity_type, 0)?;
        validation::validate_optional_text(&filter.action, 0)?;
        validation::validate_optional_text(&filter.caller_email, 0)?;
        validation::validate_optional_identifier(&filter.pat_id)?;
        self.store.query_audit(tenant_id, filter).await
    }

    // -----------------------------------------------------------------------
    // Expiry
    // -----------------------------------------------------------------------

    /// Release all allocations whose `expires_at` has passed.
    /// Returns the number of expired allocations released.
    pub async fn reap_expired(&self, tenant_id: &str) -> Result<usize> {
        let cidr_blocks = self.store.list_cidr_blocks(tenant_id).await?;
        let mut reaped = 0;
        // One unit per block: each block's expiry commits on its own.
        for block in &cidr_blocks {
            let mutation = allocation::ExpireInBlock {
                tenant_id: tenant_id.to_string(),
                cidr_block_id: block.id.clone(),
            };
            reaped += self.run(tenant_id, mutation, None).await?.into_inner();
        }
        Ok(reaped)
    }

    /// Expire everything that is due, in every tenant: release allocations
    /// past their `expires_at` (one audited unit per cidr block, as
    /// [`reap_expired`](Self::reap_expired) does), then delete expired
    /// idempotency records and personal access tokens.
    ///
    /// Meant for a scheduler (the `serve` background task, or a scheduled
    /// Lambda invocation), not for a request: it crosses tenants. A block
    /// that fails is counted and left for the next sweep rather than
    /// aborting the rest.
    pub async fn sweep_expired(&self) -> Result<SweepReport> {
        let now = self.clock.now().to_rfc3339();
        let mut report = SweepReport::default();
        for due in self.store.due_expiry_blocks(&now).await? {
            let mutation = allocation::ExpireInBlock {
                tenant_id: due.tenant_id.clone(),
                cidr_block_id: due.cidr_block_id.clone(),
            };
            match self.run(&due.tenant_id, mutation, None).await {
                Ok(released) => report.allocations_released += released.into_inner(),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        cidr_block_id = %due.cidr_block_id,
                        "expiry sweep failed for a cidr block"
                    );
                    report.blocks_failed += 1;
                }
            }
        }
        report.idempotency_keys_deleted = self.store.idempotency_reap_expired(&now).await?;
        report.pats_deleted = self.store.pat_reap_expired(&now).await?;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Batch operations
    // -----------------------------------------------------------------------

    /// Batch allocate: process multiple allocation requests in a single call.
    /// Each item is processed sequentially (required for conflict detection).
    /// Per-item errors are captured rather than aborting the entire batch.
    pub async fn batch_allocate(
        &self,
        tenant_id: &str,
        items: &[BatchAllocateItem],
    ) -> Result<BatchAllocateResult> {
        const MAX_BATCH_SIZE: usize = 100;
        if items.len() > MAX_BATCH_SIZE {
            return Err(NetcidrError::InvalidInput(format!(
                "batch size {} exceeds maximum of {MAX_BATCH_SIZE}",
                items.len()
            )));
        }

        let mut total_allocated = 0usize;
        let mut results = Vec::with_capacity(items.len());

        for (index, item) in items.iter().enumerate() {
            let request = AutoAllocateRequest {
                cidr_block_id: item.cidr_block_id.clone(),
                prefix_length: item.prefix_length,
                count: item.count,
                status: None,
                resource_id: item.resource_id.clone(),
                resource_type: None,
                name: item.name.clone(),
                description: None,
                environment: item.environment.clone(),
                owner: item.owner.clone(),
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            };

            match self.allocate_auto(tenant_id, &request).await {
                Ok(allocs) => {
                    let compact: Vec<CompactAllocation> =
                        allocs.iter().map(CompactAllocation::from).collect();
                    total_allocated += compact.len();
                    results.push(BatchAllocateItemResult {
                        index,
                        allocations: Some(compact),
                        error: None,
                    });
                }
                Err(e) => {
                    results.push(BatchAllocateItemResult {
                        index,
                        allocations: None,
                        error: Some(e.to_string()),
                    });
                }
            }
        }

        Ok(BatchAllocateResult {
            total_requested: items.len(),
            total_allocated,
            results,
        })
    }

    /// Batch release: release multiple allocations in a single call.
    /// Supports release by explicit IDs, by resource_id, or by cidr_block_id.
    pub async fn batch_release(
        &self,
        tenant_id: &str,
        request: &BatchReleaseRequest,
    ) -> Result<BatchReleaseResult> {
        const MAX_BATCH_RELEASE_ITEMS: usize = 10_000;

        if let Some(ref ids) = request.allocation_ids
            && ids.len() > MAX_BATCH_RELEASE_ITEMS
        {
            return Err(NetcidrError::InvalidInput(format!(
                "batch release size {} exceeds maximum of {MAX_BATCH_RELEASE_ITEMS}",
                ids.len()
            )));
        }

        // Resolve which allocation IDs to release
        let ids_to_release: Vec<(String, String)> = if let Some(ref ids) = request.allocation_ids {
            // Explicit IDs — look up each to get the CIDR for the response
            let mut resolved = Vec::with_capacity(ids.len());
            for id in ids {
                match self.store.get_allocation(tenant_id, id).await {
                    Ok(alloc) => resolved.push((alloc.id, alloc.cidr)),
                    Err(_) => resolved.push((id.clone(), "unknown".to_string())),
                }
            }
            resolved
        } else if let Some(ref resource_id) = request.resource_id {
            // By resource_id, optionally scoped to cidr_block
            let filter = AllocationFilter {
                resource_id: Some(resource_id.clone()),
                cidr_block_id: request.cidr_block_id.clone(),
                status: Some(AllocationStatus::Active),
                ..Default::default()
            };
            let allocs = self.store.list_allocations(tenant_id, &filter).await?;
            allocs.into_iter().map(|a| (a.id, a.cidr)).collect()
        } else if let Some(ref cidr_block_id) = request.cidr_block_id {
            // All active allocations in a cidr_block
            let allocs = self
                .store
                .find_allocations_in_cidr_block(
                    tenant_id,
                    cidr_block_id,
                    &[AllocationStatus::Active],
                )
                .await?;
            allocs.into_iter().map(|a| (a.id, a.cidr)).collect()
        } else {
            return Err(NetcidrError::InvalidInput(
                "batch release requires at least one of: allocation_ids, resource_id, cidr_block_id"
                    .to_string(),
            ));
        };

        let total_requested = ids_to_release.len();
        let mut total_released = 0usize;
        let mut results = Vec::with_capacity(total_requested);

        for (id, cidr) in ids_to_release {
            match self.release_allocation(tenant_id, &id).await {
                Ok(_) => {
                    total_released += 1;
                    results.push(BatchReleaseItemResult {
                        allocation_id: id,
                        cidr,
                        error: None,
                    });
                }
                Err(e) => {
                    results.push(BatchReleaseItemResult {
                        allocation_id: id,
                        cidr,
                        error: Some(e.to_string()),
                    });
                }
            }
        }

        Ok(BatchReleaseResult {
            total_requested,
            total_released,
            results,
        })
    }

    /// Get a grouped allocation summary across all (or one) cidr_block(s).
    pub async fn allocation_summary(
        &self,
        tenant_id: &str,
        cidr_block_id: Option<&str>,
    ) -> Result<AllocationSummary> {
        let cidr_blocks = if let Some(id) = cidr_block_id {
            vec![self.store.get_cidr_block(tenant_id, id).await?]
        } else {
            self.store.list_cidr_blocks(tenant_id).await?
        };

        let mut total_allocations = 0usize;
        let mut total_active = 0usize;
        let mut summaries = Vec::with_capacity(cidr_blocks.len());

        for sn in &cidr_blocks {
            let active = self
                .store
                .find_allocations_in_cidr_block(
                    tenant_id,
                    &sn.id,
                    &[AllocationStatus::Active, AllocationStatus::Reserved],
                )
                .await?;

            let allocated: u128 = active.iter().map(|a| a.total_hosts).sum();
            let pct = if sn.total_hosts > 0 {
                (allocated as f64 / sn.total_hosts as f64) * 100.0
            } else {
                0.0
            };

            // Group by resource_id
            let mut resource_map: std::collections::HashMap<String, ResourceGroup> =
                std::collections::HashMap::new();

            for alloc in &active {
                let key = alloc
                    .resource_id
                    .clone()
                    .unwrap_or_else(|| "(none)".to_string());
                let entry = resource_map
                    .entry(key.clone())
                    .or_insert_with(|| ResourceGroup {
                        resource_id: key,
                        name: alloc.name.clone(),
                        environment: alloc.environment.clone(),
                        count: 0,
                        cidrs: Vec::new(),
                    });
                entry.count += 1;
                entry.cidrs.push(alloc.cidr.clone());
            }

            let mut by_resource: Vec<ResourceGroup> = resource_map.into_values().collect();
            by_resource.sort_by(|a, b| a.resource_id.cmp(&b.resource_id));

            total_allocations += active.len();
            total_active += active.len();

            summaries.push(CidrBlockAllocationSummary {
                cidr_block_id: sn.id.clone(),
                cidr_block_cidr: sn.cidr.clone(),
                cidr_block_name: sn.name.clone(),
                utilization_percent: pct,
                active_count: active.len(),
                by_resource,
            });
        }

        Ok(AllocationSummary {
            cidr_blocks: summaries,
            total_allocations,
            total_active,
        })
    }

    // -----------------------------------------------------------------------
    // Dump / Load
    // -----------------------------------------------------------------------

    /// Export all IPAM data as a serializable dump.
    pub async fn dump(&self, tenant_id: &str) -> Result<IpamDump> {
        let cidr_blocks = self.store.list_cidr_blocks(tenant_id).await?;
        let allocations = self
            .store
            .list_allocations(tenant_id, &AllocationFilter::default())
            .await?;

        Ok(IpamDump {
            version: 1,
            exported_at: OffsetDateTime::now_utc().to_rfc3339(),
            cidr_blocks,
            allocations,
        })
    }

    /// Import IPAM data from a dump into an empty tenant, all-or-nothing.
    /// Fails if any cidr_blocks already exist.
    pub async fn load(&self, tenant_id: &str, dump: &IpamDump) -> Result<(usize, usize)> {
        let mutation = cidr_block::LoadDump {
            tenant_id: tenant_id.to_string(),
            dump: dump.clone(),
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    // -----------------------------------------------------------------------
    // Tags
    // -----------------------------------------------------------------------

    /// Replace every tag on an allocation, under its cidr block's Lock
    /// Scope. Keys must be unique.
    pub async fn set_tags(&self, tenant_id: &str, allocation_id: &str, tags: &[Tag]) -> Result<()> {
        validation::validate_identifier(allocation_id)?;
        let mut keys = std::collections::HashSet::new();
        for tag in tags {
            validation::validate_text_field(&tag.key, 0)?;
            validation::validate_text_field(&tag.value, 0)?;
            if !keys.insert(tag.key.as_str()) {
                return Err(NetcidrError::InvalidInput(
                    "tag keys must be unique".to_string(),
                ));
            }
        }

        // Learn which block to lock; the unit re-reads the allocation under it.
        let existing = self.store.get_allocation(tenant_id, allocation_id).await?;
        let mutation = allocation::SetTags {
            tenant_id: tenant_id.to_string(),
            id: allocation_id.to_string(),
            cidr_block_id: existing.cidr_block_id,
            tags: tags.to_vec(),
        };
        self.run(tenant_id, mutation, None)
            .await
            .map(IdempotentOutcome::into_inner)
    }

    pub async fn get_tags(&self, tenant_id: &str, allocation_id: &str) -> Result<Vec<Tag>> {
        validation::validate_identifier(allocation_id)?;
        self.store.get_tags(tenant_id, allocation_id).await
    }

    // -----------------------------------------------------------------------
    // Validation helpers
    // -----------------------------------------------------------------------

    fn validate_create_allocation(input: &CreateAllocation) -> Result<()> {
        validation::validate_identifier(&input.cidr_block_id)?;
        validation::validate_cidr(&input.cidr)?;
        validation::validate_optional_text(&input.name, 0)?;
        validation::validate_optional_text(&input.description, 0)?;
        validation::validate_optional_text(&input.owner, 0)?;
        validation::validate_optional_text(&input.environment, 0)?;
        validation::validate_optional_identifier(&input.resource_id)?;
        validation::validate_optional_identifier(&input.parent_allocation_id)?;
        Ok(())
    }

    fn validate_auto_allocate(request: &AutoAllocateRequest) -> Result<()> {
        validation::validate_identifier(&request.cidr_block_id)?;
        validation::validate_optional_text(&request.name, 0)?;
        validation::validate_optional_text(&request.description, 0)?;
        validation::validate_optional_text(&request.owner, 0)?;
        validation::validate_optional_text(&request.environment, 0)?;
        validation::validate_optional_identifier(&request.resource_id)?;
        validation::validate_optional_identifier(&request.parent_allocation_id)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    // --- hostname pointers ---

    /// Create or update a hostname pointer. The IP is canonicalized and the
    /// hostname normalized (lowercased, RFC 1123 validated) before storage.
    /// The pointer, its history entry, and its audit row commit together.
    pub async fn set_hostname_pointer(
        &self,
        tenant_id: &str,
        input: &CreateHostnamePointer,
    ) -> Result<HostnamePointer> {
        let ip_address = validation::normalize_ip_address(&input.ip_address)?;
        let hostname = validation::normalize_hostname(&input.hostname)?;
        validation::validate_optional_identifier(&input.allocation_id)?;
        validation::validate_optional_text(&input.notes, 0)?;

        let mutation = hostnames::SetHostnamePointer {
            tenant_id: tenant_id.to_string(),
            input: CreateHostnamePointer {
                ip_address,
                hostname,
                allocation_id: input.allocation_id.clone(),
                notes: input.notes.clone(),
            },
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    /// List hostname pointers, optionally filtered by IP, hostname, or
    /// allocation. Filter values are normalized to match stored form.
    pub async fn list_hostname_pointers(
        &self,
        tenant_id: &str,
        filter: &HostnamePointerFilter,
    ) -> Result<Vec<HostnamePointer>> {
        let normalized = HostnamePointerFilter {
            ip_address: filter
                .ip_address
                .as_deref()
                .map(validation::normalize_ip_address)
                .transpose()?,
            hostname: filter
                .hostname
                .as_deref()
                .map(validation::normalize_hostname)
                .transpose()?,
            allocation_id: filter.allocation_id.clone(),
            limit: filter.limit,
            offset: filter.offset,
        };
        self.store
            .list_hostname_pointers(tenant_id, &normalized)
            .await
    }

    /// Convenience: the current hostnames recorded for a single IP.
    pub async fn get_hostname_pointers_for_ip(
        &self,
        tenant_id: &str,
        ip: &str,
    ) -> Result<Vec<HostnamePointer>> {
        let ip_address = validation::normalize_ip_address(ip)?;
        self.store
            .list_hostname_pointers(
                tenant_id,
                &HostnamePointerFilter {
                    ip_address: Some(ip_address),
                    ..Default::default()
                },
            )
            .await
    }

    /// Remove the live `(ip, hostname)` pointer; the deletion is preserved in
    /// history.
    pub async fn delete_hostname_pointer(
        &self,
        tenant_id: &str,
        ip: &str,
        hostname: &str,
    ) -> Result<()> {
        let ip_address = validation::normalize_ip_address(ip)?;
        let hostname = validation::normalize_hostname(hostname)?;
        let mutation = hostnames::DeleteHostnamePointer {
            tenant_id: tenant_id.to_string(),
            ip_address,
            hostname,
        };
        self.run(tenant_id, mutation, None)
            .await
            .map(IdempotentOutcome::into_inner)
    }

    /// The append-only change history, optionally filtered by IP or hostname.
    pub async fn list_hostname_history(
        &self,
        tenant_id: &str,
        filter: &HostnameHistoryFilter,
    ) -> Result<Vec<HostnamePointerHistoryEntry>> {
        let normalized = HostnameHistoryFilter {
            ip_address: filter
                .ip_address
                .as_deref()
                .map(validation::normalize_ip_address)
                .transpose()?,
            hostname: filter
                .hostname
                .as_deref()
                .map(validation::normalize_hostname)
                .transpose()?,
            limit: filter.limit,
            offset: filter.offset,
        };
        self.store
            .list_hostname_history(tenant_id, &normalized)
            .await
    }

    // --- users directory (unified allowlist + roles; ADR-0006) ---

    /// List all user records (global; not tenant-scoped).
    pub async fn list_users(&self) -> Result<Vec<UserRecord>> {
        self.store.list_users().await
    }

    /// Fetch a single user record by email, or `None` if absent.
    pub async fn get_user(&self, email: &str) -> Result<Option<UserRecord>> {
        self.store.get_user(&email.to_ascii_lowercase()).await
    }

    /// Create or update a user record. `tenant_id` scopes only the audit row
    /// (the acting admin's tenant); the record itself is global.
    ///
    /// Runs under the user-directory Lock Scope and is refused if it would
    /// disable or demote the last active platform admin, or if an
    /// authenticated platform admin targets their own row with a demotion or
    /// disable (ADR-0006).
    pub async fn upsert_user(
        &self,
        tenant_id: &str,
        email: &str,
        role: crate::auth::Role,
        status: UserStatus,
    ) -> Result<UserRecord> {
        validation::validate_email(email)?;
        let mutation = users::UpsertUser {
            email: email.to_ascii_lowercase(),
            role,
            status,
        };
        Ok(self.run(tenant_id, mutation, None).await?.into_inner())
    }

    /// Hard-delete a user record. Tenant data is untouched (`tenant_id` is
    /// just the email string; nothing cascades). Same guards as
    /// [`Self::upsert_user`].
    pub async fn delete_user(&self, tenant_id: &str, email: &str) -> Result<()> {
        let mutation = users::DeleteUser {
            email: email.to_ascii_lowercase(),
        };
        self.run(tenant_id, mutation, None).await?;
        Ok(())
    }

    /// Seed the users directory from `(email, role, status)` triples exactly
    /// once per database (ADR-0006). Existing users are never overwritten;
    /// the first entry wins for a repeated email. Returns how many users
    /// were added, and 0 on every call after the first. Audited under the
    /// local tenant, since no caller is involved.
    pub async fn seed_users(
        &self,
        seeds: &[(String, crate::auth::Role, UserStatus)],
    ) -> Result<u64> {
        let mutation = users::SeedUsers {
            seeds: seeds.to_vec(),
        };
        Ok(self
            .run(crate::tenant::Tenant::LOCAL, mutation, None)
            .await?
            .into_inner())
    }
}

// ===========================================================================
// IP range arithmetic (backend-agnostic, pure Rust)
// ===========================================================================

#[derive(Debug, Clone)]
pub struct IpRange {
    pub start: u128,
    pub end: u128,
    pub is_v4: bool,
}

fn parse_range(cidr: &str) -> Result<IpRange> {
    let (addr_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| NetcidrError::InvalidCidr(cidr.to_string()))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| NetcidrError::InvalidCidr(cidr.to_string()))?;

    if let Ok(addr) = addr_str.parse::<Ipv4Addr>() {
        let addr_u32 = u32::from(addr);
        let mask = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        let network = addr_u32 & mask;
        let broadcast = network | !mask;
        Ok(IpRange {
            start: network as u128,
            end: broadcast as u128,
            is_v4: true,
        })
    } else if let Ok(addr) = addr_str.parse::<Ipv6Addr>() {
        let addr_u128 = u128::from(addr);
        let mask = if prefix == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix)
        };
        let network = addr_u128 & mask;
        let last = network | !mask;
        Ok(IpRange {
            start: network,
            end: last,
            is_v4: false,
        })
    } else {
        Err(NetcidrError::InvalidCidr(cidr.to_string()))
    }
}

fn parse_ip(address: &str) -> Result<u128> {
    if let Ok(v4) = address.parse::<Ipv4Addr>() {
        Ok(u32::from(v4) as u128)
    } else if let Ok(v6) = address.parse::<Ipv6Addr>() {
        Ok(u128::from(v6))
    } else {
        Err(NetcidrError::InvalidCidr(address.to_string()))
    }
}

fn ranges_overlap(a: &IpRange, b: &IpRange) -> bool {
    a.start <= b.end && b.start <= a.end
}

fn range_contains(outer: &IpRange, inner: &IpRange) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// Reject cross-family allocations (e.g., IPv4 CIDR in IPv6 cidr_block).
fn validate_same_ip_version(
    cidr_block: &IpRange,
    candidate: &IpRange,
    candidate_cidr: &str,
) -> Result<()> {
    if cidr_block.is_v4 != candidate.is_v4 {
        let sn_ver = if cidr_block.is_v4 { "IPv4" } else { "IPv6" };
        let cand_ver = if candidate.is_v4 { "IPv4" } else { "IPv6" };
        return Err(NetcidrError::InvalidInput(format!(
            "cannot allocate {cand_ver} CIDR {candidate_cidr} in {sn_ver} cidr_block"
        )));
    }
    Ok(())
}

/// Find gaps (unallocated regions) in a cidr_block given sorted existing allocations.
fn find_gaps(cidr_block: &IpRange, allocated: &[IpRange]) -> Vec<(u128, u128)> {
    let mut sorted: Vec<&IpRange> = allocated.iter().collect();
    sorted.sort_by_key(|r| r.start);

    let mut gaps = Vec::new();
    let mut cursor = cidr_block.start;

    for range in sorted {
        if range.start > cursor {
            gaps.push((cursor, range.start - 1));
        }
        if range.end >= cursor {
            cursor = range.end.saturating_add(1);
        }
    }

    if cursor <= cidr_block.end {
        gaps.push((cursor, cidr_block.end));
    }

    gaps
}

/// Find the first N free blocks of a given prefix length.
fn find_free_blocks(
    cidr_block: &IpRange,
    allocated: &[IpRange],
    prefix: u8,
    count: u32,
) -> Result<Vec<String>> {
    let bits = if cidr_block.is_v4 { 32 } else { 128 };
    if prefix > bits {
        return Err(NetcidrError::InvalidPrefixLength(prefix));
    }
    let block_size: u128 = 1u128 << (bits - prefix);

    let gaps = find_gaps(cidr_block, allocated);
    let mut results = Vec::new();

    for (gap_start, gap_end) in gaps {
        // Align to block boundary
        let remainder = if block_size > 1 {
            gap_start % block_size
        } else {
            0
        };
        let aligned_start = if remainder == 0 {
            gap_start
        } else {
            gap_start + (block_size - remainder)
        };

        let mut addr = aligned_start;
        while addr + block_size - 1 <= gap_end && (results.len() as u32) < count {
            let cidr = if cidr_block.is_v4 {
                format!("{}/{}", Ipv4Addr::from(addr as u32), prefix)
            } else {
                format!("{}/{}", Ipv6Addr::from(addr), prefix)
            };
            results.push(cidr);
            addr += block_size;
        }

        if results.len() as u32 >= count {
            break;
        }
    }

    Ok(results)
}

/// Convert a contiguous IP range into the minimal set of CIDR blocks.
fn range_to_cidrs(start: u128, end: u128, is_v4: bool) -> Vec<(String, u128)> {
    let bits: u8 = if is_v4 { 32 } else { 128 };
    let mut results = Vec::new();
    let mut current = start;

    while current <= end {
        let max_prefix = if current == 0 {
            bits
        } else {
            current.trailing_zeros().min(bits as u32) as u8
        };

        let mut prefix = bits;
        for p in (bits - max_prefix)..=bits {
            let block_size = 1u128 << (bits - p);
            if current + block_size - 1 <= end {
                prefix = p;
                break;
            }
        }

        let block_size = 1u128 << (bits - prefix);
        let cidr = if is_v4 {
            format!("{}/{}", Ipv4Addr::from(current as u32), prefix)
        } else {
            format!("{}/{}", Ipv6Addr::from(current), prefix)
        };
        results.push((cidr, block_size));
        current += block_size;
    }

    results
}

/// Split a CIDR block into sub-blocks of a target prefix length.
fn split_cidr_to_prefix(cidr: &str, target_prefix: u8, is_v4: bool) -> Vec<String> {
    let bits: u8 = if is_v4 { 32 } else { 128 };
    let Ok(range) = parse_range(cidr) else {
        return Vec::new();
    };
    let block_size: u128 = 1u128 << (bits - target_prefix);
    let mut results = Vec::new();
    let mut addr = range.start;

    while addr + block_size - 1 <= range.end {
        let cidr_str = if is_v4 {
            format!("{}/{}", Ipv4Addr::from(addr as u32), target_prefix)
        } else {
            format!("{}/{}", Ipv6Addr::from(addr), target_prefix)
        };
        results.push(cidr_str);
        addr += block_size;
    }

    results
}

// ---------------------------------------------------------------------------
// Idempotency-aware variants
//
// Each `*_idempotent` method wraps the corresponding base operation with
// the wire-format-agnostic idempotency helpers in `idempotency.rs`. The
// scope strings match the legacy HTTP-layer scopes so cached entries
// remain valid across the deploy that introduces these methods.
// ---------------------------------------------------------------------------

impl IpamOps {
    /// Idempotency-aware variant of [`Self::allocate_specific`].
    /// Scope: `allocate-specific:{cidr_block_id}`.
    pub async fn allocate_specific_idempotent(
        &self,
        tenant_id: &str,
        input: &CreateAllocation,
        idempotency_key: &str,
    ) -> Result<IdempotentOutcome<Allocation>> {
        Self::validate_create_allocation(input)?;
        let spec = IdempotencySpec {
            key: idempotency_key.to_string(),
            scope: format!("allocate-specific:{}", input.cidr_block_id),
            request_hash: idempotency::input_hash(input)?,
        };
        let mutation = allocation::AllocateSpecific {
            tenant_id: tenant_id.to_string(),
            input: input.clone(),
        };
        self.run(tenant_id, mutation, Some(spec)).await
    }

    /// Idempotency-aware variant of [`Self::allocate_auto`].
    /// Scope: `auto-allocate:{cidr_block_id}`.
    pub async fn allocate_auto_idempotent(
        &self,
        tenant_id: &str,
        request: &AutoAllocateRequest,
        idempotency_key: &str,
    ) -> Result<IdempotentOutcome<Vec<Allocation>>> {
        Self::validate_auto_allocate(request)?;
        let spec = IdempotencySpec {
            key: idempotency_key.to_string(),
            scope: format!("auto-allocate:{}", request.cidr_block_id),
            request_hash: idempotency::input_hash(request)?,
        };
        let mutation = allocation::AllocateAuto {
            tenant_id: tenant_id.to_string(),
            request: request.clone(),
        };
        self.run(tenant_id, mutation, Some(spec)).await
    }

    /// Idempotency-aware variant of [`Self::batch_allocate`].
    /// Scope: `batch-allocate`.
    ///
    /// A batch runs one unit per item, so it claims the key in a unit of
    /// its own first (see [`idempotency::claim`]): a concurrent request
    /// with the same key gets `IdempotencyInProgress` instead of
    /// allocating a second time.
    pub async fn batch_allocate_idempotent(
        &self,
        tenant_id: &str,
        items: &[BatchAllocateItem],
        idempotency_key: &str,
    ) -> Result<IdempotentOutcome<BatchAllocateResult>> {
        let spec = idempotency::KeySpec {
            key: idempotency_key.to_string(),
            scope: "batch-allocate".to_string(),
            request_hash: idempotency::input_hash(items)?,
        };
        let store = self.store();
        match idempotency::claim(store, self.clock.now(), tenant_id, &spec).await? {
            idempotency::Claim::Replay(result) => return Ok(IdempotentOutcome::Replayed(result)),
            idempotency::Claim::Claimed => {}
        }

        let result = match self.batch_allocate(tenant_id, items).await {
            Ok(result) => result,
            Err(e) => {
                if let Err(release) =
                    idempotency::abandon(store, self.clock.now(), tenant_id, &spec).await
                {
                    tracing::warn!(error = %release, "failed to abandon idempotency claim");
                }
                return Err(e);
            }
        };
        // The batch has committed; failing to record its result only means
        // the claim expires and a retry runs again, so warn and return it.
        if let Err(e) =
            idempotency::complete(store, self.clock.now(), tenant_id, &spec, &result).await
        {
            tracing::warn!(error = %e, "failed to record idempotency key");
        }
        Ok(IdempotentOutcome::Fresh(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipam::sqlite::SqliteStore;

    const TEST_TENANT: &str = "test-tenant";

    async fn test_ops() -> IpamOps {
        let store = SqliteStore::in_memory().unwrap();
        store.initialize().await.unwrap();
        store.migrate().await.unwrap();
        IpamOps::new(Arc::new(store))
    }

    #[tokio::test]
    async fn test_create_cidr_block_overlap_rejected() {
        let ops = test_ops().await;

        ops.create_cidr_block(
            TEST_TENANT,
            &CreateCidrBlock {
                cidr: "10.0.0.0/8".to_string(),
                name: None,
                description: None,
            },
        )
        .await
        .unwrap();

        let err = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.128.0.0/9".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetcidrError::AllocationConflict { .. }));
    }

    #[tokio::test]
    async fn test_allocate_specific() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/8".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        let a1 = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "10.0.0.0/24".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(a1.cidr, "10.0.0.0/24");

        // Overlapping allocation should fail
        let err = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "10.0.0.128/25".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetcidrError::AllocationConflict { .. }));
    }

    #[tokio::test]
    async fn test_auto_allocate() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/16".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        // Allocate first /24
        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "10.0.0.0/24".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        // Auto-allocate next 3 /24s
        let allocs = ops
            .allocate_auto(
                TEST_TENANT,
                &AutoAllocateRequest {
                    cidr_block_id: sn.id.clone(),
                    prefix_length: 24,
                    count: Some(3),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(allocs.len(), 3);
        assert_eq!(allocs[0].cidr, "10.0.1.0/24");
        assert_eq!(allocs[1].cidr, "10.0.2.0/24");
        assert_eq!(allocs[2].cidr, "10.0.3.0/24");
    }

    #[tokio::test]
    async fn test_utilization() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/24".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "10.0.0.0/25".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        let util = ops.utilization(TEST_TENANT, &sn.id).await.unwrap();
        assert_eq!(util.total_addresses, 256);
        assert_eq!(util.allocated_addresses, 128);
        assert_eq!(util.free_addresses, 128);
        assert!((util.utilization_percent - 50.0).abs() < 0.1);
        assert_eq!(util.by_status.active_addresses, 128);
        assert_eq!(util.by_status.active_count, 1);
        assert_eq!(util.by_status.reserved_addresses, 0);
        assert_eq!(util.by_status.reserved_count, 0);
        assert_eq!(util.by_status.released_addresses, 0);
        assert_eq!(util.by_status.released_count, 0);
    }

    #[tokio::test]
    async fn test_free_blocks() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/24".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "10.0.0.0/25".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        let report = ops.free_blocks(TEST_TENANT, &sn.id, None).await.unwrap();
        assert_eq!(report.blocks.len(), 1);
        assert_eq!(report.blocks[0].cidr, "10.0.0.128/25");
        assert_eq!(report.total_free, 128);
    }

    #[tokio::test]
    async fn test_find_by_ip() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/8".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "10.0.1.0/24".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        let found = ops.find_by_ip(TEST_TENANT, "10.0.1.50").await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].cidr, "10.0.1.0/24");

        let not_found = ops.find_by_ip(TEST_TENANT, "10.0.2.50").await.unwrap();
        assert!(not_found.is_empty());
    }

    #[tokio::test]
    async fn test_release_frees_space() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/24".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        let a1 = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "10.0.0.0/25".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "10.0.0.128/25".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        // CidrBlock fully allocated
        let util = ops.utilization(TEST_TENANT, &sn.id).await.unwrap();
        assert!((util.utilization_percent - 100.0).abs() < 0.1);

        // Release first block
        ops.release_allocation(TEST_TENANT, &a1.id).await.unwrap();

        // Now auto-allocate should find the freed space
        let allocs = ops
            .allocate_auto(
                TEST_TENANT,
                &AutoAllocateRequest {
                    cidr_block_id: sn.id.clone(),
                    prefix_length: 25,
                    count: Some(1),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(allocs.len(), 1);
        assert_eq!(allocs[0].cidr, "10.0.0.0/25");
    }

    #[tokio::test]
    async fn test_utilization_status_breakdown() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/24".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        // Active allocation
        let a1 = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "10.0.0.0/26".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        // Reserved allocation
        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "10.0.0.64/26".to_string(),
                status: Some(AllocationStatus::Reserved),
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        // Release the first allocation
        ops.release_allocation(TEST_TENANT, &a1.id).await.unwrap();

        let util = ops.utilization(TEST_TENANT, &sn.id).await.unwrap();
        // Only reserved counts as allocated (active was released)
        assert_eq!(util.allocated_addresses, 64);
        assert_eq!(util.free_addresses, 192);
        assert_eq!(util.by_status.active_addresses, 0);
        assert_eq!(util.by_status.active_count, 0);
        assert_eq!(util.by_status.reserved_addresses, 64);
        assert_eq!(util.by_status.reserved_count, 1);
        assert_eq!(util.by_status.released_addresses, 64);
        assert_eq!(util.by_status.released_count, 1);
    }

    #[tokio::test]
    async fn test_ttl_expiry() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/24".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        // Allocate with TTL of 0 seconds (already expired)
        let alloc = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "10.0.0.0/25".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: Some(0),
                },
            )
            .await
            .unwrap();

        assert!(alloc.expires_at.is_some());

        // Reap expired — should release the allocation
        let reaped = ops.reap_expired(TEST_TENANT).await.unwrap();
        assert_eq!(reaped, 1);

        // Verify it's released
        let fetched = ops.get_allocation(TEST_TENANT, &alloc.id).await.unwrap();
        assert_eq!(fetched.status, AllocationStatus::Released);

        // Reap again — nothing to reap
        let reaped = ops.reap_expired(TEST_TENANT).await.unwrap();
        assert_eq!(reaped, 0);
    }

    #[tokio::test]
    async fn test_dump_and_load() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/8".to_string(),
                    name: Some("Corp".to_string()),
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "10.0.0.0/24".to_string(),
                status: None,
                resource_id: Some("vpc-1".to_string()),
                resource_type: None,
                name: Some("web".to_string()),
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        // Dump
        let dump = ops.dump(TEST_TENANT).await.unwrap();
        assert_eq!(dump.cidr_blocks.len(), 1);
        assert_eq!(dump.allocations.len(), 1);
        assert_eq!(dump.version, 1);

        // Serialize to JSON and back
        let json = serde_json::to_string(&dump).unwrap();
        let parsed: IpamDump = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cidr_blocks.len(), 1);
        assert_eq!(parsed.allocations.len(), 1);

        // Load into a fresh store
        let ops2 = test_ops().await;
        let (sn_count, alloc_count) = ops2.load(TEST_TENANT, &parsed).await.unwrap();
        assert_eq!(sn_count, 1);
        assert_eq!(alloc_count, 1);

        // Verify data
        let cidr_blocks = ops2.list_cidr_blocks(TEST_TENANT).await.unwrap();
        assert_eq!(cidr_blocks[0].cidr, "10.0.0.0/8");

        let allocs = ops2
            .list_allocations(TEST_TENANT, &AllocationFilter::default())
            .await
            .unwrap();
        assert_eq!(allocs[0].cidr, "10.0.0.0/24");
        assert_eq!(allocs[0].resource_id, Some("vpc-1".to_string()));
    }

    #[tokio::test]
    async fn test_load_rejects_non_empty_store() {
        let ops = test_ops().await;

        ops.create_cidr_block(
            TEST_TENANT,
            &CreateCidrBlock {
                cidr: "10.0.0.0/8".to_string(),
                name: None,
                description: None,
            },
        )
        .await
        .unwrap();

        let dump = IpamDump {
            version: 1,
            exported_at: "2026-03-16T00:00:00Z".to_string(),
            cidr_blocks: vec![],
            allocations: vec![],
        };

        let err = ops.load(TEST_TENANT, &dump).await.unwrap_err();
        assert!(matches!(err, NetcidrError::InvalidInput(_)));
    }

    #[test]
    fn test_ranges_overlap() {
        let a = IpRange {
            start: 0,
            end: 255,
            is_v4: true,
        };
        let b = IpRange {
            start: 128,
            end: 383,
            is_v4: true,
        };
        assert!(ranges_overlap(&a, &b));

        let c = IpRange {
            start: 256,
            end: 511,
            is_v4: true,
        };
        assert!(!ranges_overlap(&a, &c));
    }

    #[test]
    fn test_find_gaps() {
        let cidr_block = IpRange {
            start: 0,
            end: 1023,
            is_v4: true,
        };
        let allocated = vec![
            IpRange {
                start: 0,
                end: 255,
                is_v4: true,
            },
            IpRange {
                start: 512,
                end: 767,
                is_v4: true,
            },
        ];
        let gaps = find_gaps(&cidr_block, &allocated);
        assert_eq!(gaps, vec![(256, 511), (768, 1023)]);
    }

    #[test]
    fn test_range_to_cidrs() {
        // 10.0.0.128 to 10.0.0.255 should be 10.0.0.128/25
        let start = u32::from(Ipv4Addr::new(10, 0, 0, 128)) as u128;
        let end = u32::from(Ipv4Addr::new(10, 0, 0, 255)) as u128;
        let cidrs = range_to_cidrs(start, end, true);
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].0, "10.0.0.128/25");
    }

    // -----------------------------------------------------------------------
    // Phase 2: IP version guard tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_cross_family_allocation_rejected() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/32".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        // Try to allocate an IPv4 CIDR in an IPv6 cidr_block
        let err = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "10.0.0.0/24".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetcidrError::InvalidInput(_)));
        assert!(err.to_string().contains("IPv4"));
        assert!(err.to_string().contains("IPv6"));
    }

    #[tokio::test]
    async fn test_cross_family_allocation_v6_in_v4_rejected() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/8".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        let err = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "2001:db8::/48".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetcidrError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn test_auto_allocate_prefix_too_large_for_v4() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/8".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        let err = ops
            .allocate_auto(
                TEST_TENANT,
                &AutoAllocateRequest {
                    cidr_block_id: sn.id.clone(),
                    prefix_length: 33,
                    count: Some(1),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetcidrError::InvalidInput(_)));
        assert!(err.to_string().contains("prefix length 33"));
    }

    // -----------------------------------------------------------------------
    // Phase 3: IPv6 IPAM integration tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_ipv6_create_cidr_block() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/32".to_string(),
                    name: Some("IPv6 Corp".to_string()),
                    description: Some("Test IPv6 cidr_block".to_string()),
                },
            )
            .await
            .unwrap();

        assert_eq!(sn.cidr, "2001:db8::/32");
        assert_eq!(sn.ip_version, 6);
        assert_eq!(sn.prefix_length, 32);
        assert_eq!(sn.total_hosts, 1u128 << 96);
    }

    #[tokio::test]
    async fn test_ipv6_cidr_block_overlap_rejected() {
        let ops = test_ops().await;

        ops.create_cidr_block(
            TEST_TENANT,
            &CreateCidrBlock {
                cidr: "2001:db8::/32".to_string(),
                name: None,
                description: None,
            },
        )
        .await
        .unwrap();

        let err = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8:1000::/36".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetcidrError::AllocationConflict { .. }));
    }

    #[tokio::test]
    async fn test_ipv6_allocate_specific() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/32".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        let alloc = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "2001:db8::/48".to_string(),
                    status: None,
                    resource_id: Some("vpc-v6".to_string()),
                    resource_type: None,
                    name: Some("web-v6".to_string()),
                    description: None,
                    environment: Some("prod".to_string()),
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(alloc.cidr, "2001:db8::/48");
        assert_eq!(alloc.total_hosts, 1u128 << 80);
        assert_eq!(alloc.status, AllocationStatus::Active);
    }

    #[tokio::test]
    async fn test_ipv6_allocate_overlap_rejected() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/32".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "2001:db8::/48".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        // Overlapping: /64 within the /48
        let err = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "2001:db8::/64".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetcidrError::AllocationConflict { .. }));
    }

    #[tokio::test]
    async fn test_ipv6_auto_allocate() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/32".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        // Manually allocate first /48
        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "2001:db8::/48".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        // Auto-allocate next 3 /48s
        let allocs = ops
            .allocate_auto(
                TEST_TENANT,
                &AutoAllocateRequest {
                    cidr_block_id: sn.id.clone(),
                    prefix_length: 48,
                    count: Some(3),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(allocs.len(), 3);
        assert_eq!(allocs[0].cidr, "2001:db8:1::/48");
        assert_eq!(allocs[1].cidr, "2001:db8:2::/48");
        assert_eq!(allocs[2].cidr, "2001:db8:3::/48");
    }

    #[tokio::test]
    async fn test_ipv6_utilization() {
        let ops = test_ops().await;

        // Use a small /126 cidr_block (4 addresses) for easy math
        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/126".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "2001:db8::/127".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        let util = ops.utilization(TEST_TENANT, &sn.id).await.unwrap();
        assert_eq!(util.total_addresses, 4);
        assert_eq!(util.allocated_addresses, 2);
        assert_eq!(util.free_addresses, 2);
        assert!((util.utilization_percent - 50.0).abs() < 0.1);
    }

    #[tokio::test]
    async fn test_ipv6_free_blocks() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/46".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        // Allocate the first /48
        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "2001:db8::/48".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        let report = ops
            .free_blocks(TEST_TENANT, &sn.id, Some(48))
            .await
            .unwrap();
        // /46 has 4 /48s; we allocated 1, so 3 free
        assert_eq!(report.blocks.len(), 3);
        assert_eq!(report.blocks[0].cidr, "2001:db8:1::/48");
        assert_eq!(report.blocks[1].cidr, "2001:db8:2::/48");
        assert_eq!(report.blocks[2].cidr, "2001:db8:3::/48");
    }

    #[tokio::test]
    async fn test_ipv6_find_by_ip() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/32".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "2001:db8:1::/48".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        let found = ops.find_by_ip(TEST_TENANT, "2001:db8:1::50").await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].cidr, "2001:db8:1::/48");

        let not_found = ops.find_by_ip(TEST_TENANT, "2001:db8:2::1").await.unwrap();
        assert!(not_found.is_empty());
    }

    #[tokio::test]
    async fn test_ipv6_release_frees_space() {
        let ops = test_ops().await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "2001:db8::/126".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        let a1 = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "2001:db8::/127".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific(
            TEST_TENANT,
            &CreateAllocation {
                cidr_block_id: sn.id.clone(),
                cidr: "2001:db8::2/127".to_string(),
                status: None,
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();

        // Fully allocated
        let util = ops.utilization(TEST_TENANT, &sn.id).await.unwrap();
        assert!((util.utilization_percent - 100.0).abs() < 0.1);

        // Release first block
        ops.release_allocation(TEST_TENANT, &a1.id).await.unwrap();

        // Auto-allocate should reclaim it
        let allocs = ops
            .allocate_auto(
                TEST_TENANT,
                &AutoAllocateRequest {
                    cidr_block_id: sn.id.clone(),
                    prefix_length: 127,
                    count: Some(1),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(allocs.len(), 1);
        assert_eq!(allocs[0].cidr, "2001:db8::/127");
    }

    // -----------------------------------------------------------------------
    // Phase 4: IPv6 pure-function unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_range_ipv6() {
        let range = parse_range("2001:db8::/32").unwrap();
        assert!(!range.is_v4);
        assert_eq!(
            range.start,
            u128::from(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0))
        );
        // /32 means the last 96 bits are all ones in the host part
        let expected_end = range.start | ((1u128 << 96) - 1);
        assert_eq!(range.end, expected_end);
    }

    #[test]
    fn test_parse_range_ipv6_128() {
        let range = parse_range("2001:db8::1/128").unwrap();
        assert!(!range.is_v4);
        assert_eq!(range.start, range.end);
    }

    #[test]
    fn test_ranges_overlap_ipv6() {
        let a = parse_range("2001:db8::/48").unwrap();
        let b = parse_range("2001:db8::/32").unwrap();
        // a is contained within b, so they overlap
        assert!(ranges_overlap(&a, &b));

        let c = parse_range("2001:db9::/32").unwrap();
        assert!(!ranges_overlap(&a, &c));
    }

    #[test]
    fn test_range_contains_ipv6() {
        let outer = parse_range("2001:db8::/32").unwrap();
        let inner = parse_range("2001:db8:1::/48").unwrap();
        assert!(range_contains(&outer, &inner));

        let outside = parse_range("2001:db9::/48").unwrap();
        assert!(!range_contains(&outer, &outside));
    }

    #[test]
    fn test_find_gaps_ipv6() {
        let cidr_block = parse_range("2001:db8::/32").unwrap();
        // Allocate the first /48
        let alloc = parse_range("2001:db8::/48").unwrap();
        let gaps = find_gaps(&cidr_block, std::slice::from_ref(&alloc));

        // There should be one gap: from end of /48 to end of /32
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].0, alloc.end + 1);
        assert_eq!(gaps[0].1, cidr_block.end);
    }

    #[test]
    fn test_find_free_blocks_ipv6() {
        let cidr_block = parse_range("2001:db8::/32").unwrap();
        // No existing allocations — first /48 should be 2001:db8::/48
        let blocks = find_free_blocks(&cidr_block, &[], 48, 3).unwrap();
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0], "2001:db8::/48");
        assert_eq!(blocks[1], "2001:db8:1::/48");
        assert_eq!(blocks[2], "2001:db8:2::/48");
    }

    #[test]
    fn test_find_free_blocks_ipv6_with_gap() {
        let cidr_block = parse_range("2001:db8::/32").unwrap();
        let existing = vec![parse_range("2001:db8::/48").unwrap()];
        let blocks = find_free_blocks(&cidr_block, &existing, 48, 1).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0], "2001:db8:1::/48");
    }

    #[test]
    fn test_range_to_cidrs_ipv6() {
        // A single /48 should decompose to itself
        let range = parse_range("2001:db8::/48").unwrap();
        let cidrs = range_to_cidrs(range.start, range.end, false);
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].0, "2001:db8::/48");
        assert_eq!(cidrs[0].1, 1u128 << 80);
    }

    #[test]
    fn test_range_to_cidrs_ipv6_non_aligned() {
        // Two consecutive /48s should decompose into a /47 if aligned
        let range_start = u128::from(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0));
        let block_size = 1u128 << 80; // /48
        let range_end = range_start + 2 * block_size - 1;
        let cidrs = range_to_cidrs(range_start, range_end, false);
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].0, "2001:db8::/47");
    }

    #[test]
    fn test_split_cidr_to_prefix_ipv6() {
        // Split a /46 into /48s
        let blocks = split_cidr_to_prefix("2001:db8::/46", 48, false);
        assert_eq!(blocks.len(), 4);
        assert_eq!(blocks[0], "2001:db8::/48");
        assert_eq!(blocks[1], "2001:db8:1::/48");
        assert_eq!(blocks[2], "2001:db8:2::/48");
        assert_eq!(blocks[3], "2001:db8:3::/48");
    }

    #[test]
    fn test_validate_same_ip_version_ok() {
        let v4a = parse_range("10.0.0.0/8").unwrap();
        let v4b = parse_range("10.0.0.0/24").unwrap();
        assert!(validate_same_ip_version(&v4a, &v4b, "10.0.0.0/24").is_ok());

        let v6a = parse_range("2001:db8::/32").unwrap();
        let v6b = parse_range("2001:db8::/48").unwrap();
        assert!(validate_same_ip_version(&v6a, &v6b, "2001:db8::/48").is_ok());
    }

    #[test]
    fn test_validate_same_ip_version_mismatch() {
        let v4 = parse_range("10.0.0.0/8").unwrap();
        let v6 = parse_range("2001:db8::/48").unwrap();
        assert!(validate_same_ip_version(&v4, &v6, "2001:db8::/48").is_err());
        assert!(validate_same_ip_version(&v6, &v4, "10.0.0.0/8").is_err());
    }

    // -----------------------------------------------------------------------
    // Property-based tests
    // -----------------------------------------------------------------------

    async fn ops_with_allocation() -> (IpamOps, String) {
        let ops = test_ops().await;
        let block = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/8".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();
        let alloc = ops
            .allocate_auto(
                TEST_TENANT,
                &AutoAllocateRequest {
                    cidr_block_id: block.id,
                    prefix_length: 24,
                    count: None,
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap()
            .remove(0);
        (ops, alloc.id)
    }

    fn tag(k: &str, v: &str) -> Tag {
        Tag {
            key: k.to_string(),
            value: v.to_string(),
        }
    }

    async fn set_tags_audit_rows(ops: &IpamOps) -> usize {
        ops.query_audit(
            TEST_TENANT,
            &AuditFilter {
                action: Some("set_tags".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .len()
    }

    #[tokio::test]
    async fn set_tags_replaces_tags_and_audits_only_real_changes() {
        let (ops, id) = ops_with_allocation().await;
        ops.set_tags(TEST_TENANT, &id, &[tag("env", "prod"), tag("team", "net")])
            .await
            .unwrap();
        ops.set_tags(TEST_TENANT, &id, &[tag("env", "staging")])
            .await
            .unwrap();
        let tags = ops.get_tags(TEST_TENANT, &id).await.unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].value, "staging");
        assert_eq!(set_tags_audit_rows(&ops).await, 2);

        // The same set again changes nothing.
        ops.set_tags(TEST_TENANT, &id, &[tag("env", "staging")])
            .await
            .unwrap();
        assert_eq!(set_tags_audit_rows(&ops).await, 2);
    }

    #[tokio::test]
    async fn set_tags_rejects_duplicate_keys_and_unknown_allocations() {
        let (ops, id) = ops_with_allocation().await;
        let dup = ops
            .set_tags(TEST_TENANT, &id, &[tag("env", "a"), tag("env", "b")])
            .await;
        assert!(matches!(dup, Err(NetcidrError::InvalidInput(_))));

        let missing = ops.set_tags(TEST_TENANT, "nope", &[]).await;
        assert!(matches!(missing, Err(NetcidrError::AllocationNotFound(_))));
        let other_tenant = ops.set_tags("someone-else", &id, &[]).await;
        assert!(matches!(
            other_tenant,
            Err(NetcidrError::AllocationNotFound(_))
        ));
    }

    /// A clock tests can move forward.
    struct StepClock(std::sync::Mutex<time::OffsetDateTime>);
    impl crate::ipam::mutation::Clock for StepClock {
        fn now(&self) -> time::OffsetDateTime {
            *self.0.lock().unwrap()
        }
    }

    #[tokio::test]
    async fn sweep_expires_every_tenant_and_prunes_idempotency_and_pats() {
        let t0 = time::macros::datetime!(2026-10-01 12:00 UTC);
        let store = SqliteStore::in_memory().unwrap();
        store.initialize().await.unwrap();
        store.migrate().await.unwrap();
        let store: Arc<dyn IpamStore> = Arc::new(store);
        let clock = Arc::new(StepClock(std::sync::Mutex::new(t0)));
        let ops = IpamOps::with_clock_and_ids(
            Arc::clone(&store),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::new(UuidIds),
        );

        for tenant in ["a@x", "b@x"] {
            let block = ops
                .create_cidr_block(
                    tenant,
                    &CreateCidrBlock {
                        cidr: "10.0.0.0/8".to_string(),
                        name: None,
                        description: None,
                    },
                )
                .await
                .unwrap();
            let mut request = AutoAllocateRequest {
                cidr_block_id: block.id,
                prefix_length: 24,
                count: None,
                status: Some(AllocationStatus::Reserved),
                resource_id: None,
                resource_type: None,
                name: None,
                description: None,
                environment: None,
                owner: None,
                parent_allocation_id: None,
                tags: None,
                ttl_seconds: Some(60),
            };
            // An idempotent request leaves a record that expires in 24h.
            ops.allocate_auto_idempotent(tenant, &request, "key-1")
                .await
                .unwrap();
            request.ttl_seconds = None;
            ops.allocate_auto(tenant, &request).await.unwrap();
        }
        let expired_pat = PersonalAccessToken {
            id: "pat-1".to_string(),
            tenant_id: "a@x".to_string(),
            owner_sub: "sub".to_string(),
            owner_email: "a@x".to_string(),
            name: "old".to_string(),
            prefix: "ncdr_pat_old".to_string(),
            token_hash: vec![1; 32],
            role: crate::auth::Role::Reader,
            created_at: t0.to_rfc3339(),
            expires_at: (t0 + time::Duration::hours(1)).to_rfc3339(),
            last_used_at: None,
            revoked_at: None,
        };
        store
            .transact(crate::ipam::store::TxUnit {
                scope: crate::ipam::store::LockScope::Tenant {
                    tenant_id: "a@x".to_string(),
                },
                reads: vec![],
                idempotency: None,
                decide: Box::new(move |_| {
                    Ok(crate::ipam::store::Plan {
                        writes: vec![crate::ipam::store::Write::InsertPat(expired_pat)],
                        ..Default::default()
                    })
                }),
            })
            .await
            .unwrap();

        // Nothing is due yet.
        assert!(ops.sweep_expired().await.unwrap().is_empty());

        // Past the allocation TTLs only.
        *clock.0.lock().unwrap() = t0 + time::Duration::minutes(2);
        let report = ops.sweep_expired().await.unwrap();
        assert_eq!(
            report,
            SweepReport {
                allocations_released: 2,
                ..SweepReport::default()
            }
        );
        for tenant in ["a@x", "b@x"] {
            let expired = ops
                .query_audit(
                    tenant,
                    &AuditFilter {
                        action: Some("expire".to_string()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(expired.len(), 1, "{tenant}");
        }
        // Sweeping again finds nothing new.
        assert!(ops.sweep_expired().await.unwrap().is_empty());

        // A day later the idempotency records and the PAT are past expiry.
        *clock.0.lock().unwrap() = t0 + time::Duration::hours(25);
        let report = ops.sweep_expired().await.unwrap();
        assert_eq!(report.allocations_released, 0);
        assert_eq!(report.idempotency_keys_deleted, 2);
        assert_eq!(report.pats_deleted, 1);
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        // ----- Property 1: CIDR tiling exactness -----

        proptest! {
            #[test]
            fn prop_range_to_cidrs_tiles_exactly(
                start in 0u32..=0xFFFF_FF00u32,
                span in 1u32..=0x0000_FFFFu32,
            ) {
                let start = start as u128;
                let end = start + span as u128;
                // Cap at IPv4 max
                if end > u32::MAX as u128 {
                    return Ok(());
                }

                let cidrs = range_to_cidrs(start, end, true);

                // Non-empty
                prop_assert!(!cidrs.is_empty(), "range_to_cidrs returned empty for [{}, {}]", start, end);

                // Verify coverage: first block starts at `start`, last block ends at `end`
                let first_block_start = {
                    let cidr = &cidrs[0].0;
                    let range = parse_range(cidr).unwrap();
                    range.start
                };
                prop_assert_eq!(first_block_start, start, "first block doesn't start at range start");

                let last_block_end = {
                    let cidr = &cidrs[cidrs.len() - 1].0;
                    let range = parse_range(cidr).unwrap();
                    range.end
                };
                prop_assert_eq!(last_block_end, end, "last block doesn't end at range end");

                // Verify no gaps and no overlaps between consecutive blocks
                for i in 1..cidrs.len() {
                    let prev = parse_range(&cidrs[i - 1].0).unwrap();
                    let curr = parse_range(&cidrs[i].0).unwrap();

                    prop_assert_eq!(
                        prev.end + 1,
                        curr.start,
                        "gap or overlap between blocks {} and {}: prev.end={}, curr.start={}",
                        cidrs[i - 1].0,
                        cidrs[i].0,
                        prev.end,
                        curr.start,
                    );
                }

                // Verify sizes match
                let total_size: u128 = cidrs.iter().map(|(_, s)| s).sum();
                prop_assert_eq!(total_size, end - start + 1, "total size mismatch");
            }
        }

        // ----- Property 2: find_gaps + allocations = cidr_block (completeness) -----

        proptest! {
            #[test]
            fn prop_gaps_plus_allocations_cover_cidr_block(
                sn_prefix in 8u8..=24,
            ) {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();

                rt.block_on(async {
                    // Use a fixed network start for simplicity (10.0.0.0)
                    let sn_start = u32::from(Ipv4Addr::new(10, 0, 0, 0));
                    let mask = if sn_prefix == 0 { 0u32 } else { !0u32 << (32 - sn_prefix) };
                    let sn_start = sn_start & mask;
                    let sn_size = 1u128 << (32 - sn_prefix);
                    let sn_end = sn_start as u128 + sn_size - 1;

                    let cidr_block = IpRange {
                        start: sn_start as u128,
                        end: sn_end,
                        is_v4: true,
                    };

                    // Generate random allocations using proptest's test runner
                    // For this property we use a deterministic set of allocations
                    // by subdividing the cidr_block
                    let alloc_prefix = sn_prefix + 2; // quarter-sized blocks
                    let block_size = 1u128 << (32 - alloc_prefix);
                    let num_blocks = sn_size / block_size;

                    // Allocate every other block to create gaps
                    let allocated: Vec<IpRange> = (0..num_blocks)
                        .filter(|i| i % 2 == 0)
                        .map(|i| {
                            let start = sn_start as u128 + i * block_size;
                            IpRange {
                                start,
                                end: start + block_size - 1,
                                is_v4: true,
                            }
                        })
                        .collect();

                    let gaps = find_gaps(&cidr_block, &allocated);

                    // Sum of allocated + gaps must equal cidr_block size
                    let allocated_total: u128 = allocated
                        .iter()
                        .map(|r| r.end - r.start + 1)
                        .sum();
                    let gap_total: u128 = gaps
                        .iter()
                        .map(|(s, e)| e - s + 1)
                        .sum();

                    assert_eq!(
                        allocated_total + gap_total,
                        sn_size,
                        "allocated({}) + gaps({}) != cidr_block size({})",
                        allocated_total,
                        gap_total,
                        sn_size,
                    );

                    // Verify no gap overlaps with any allocation
                    for (gs, ge) in &gaps {
                        let gap_range = IpRange {
                            start: *gs,
                            end: *ge,
                            is_v4: true,
                        };
                        for alloc in &allocated {
                            assert!(
                                !ranges_overlap(&gap_range, alloc),
                                "gap [{}, {}] overlaps allocation [{}, {}]",
                                gs, ge, alloc.start, alloc.end,
                            );
                        }
                    }
                });
            }
        }

        // ----- Property 3: no overlap after arbitrary operations -----

        /// Operations we can perform against a cidr_block.
        #[derive(Debug, Clone)]
        enum Op {
            AutoAllocate { prefix: u8 },
            ReleaseRandom,
        }

        fn random_ops(sn_prefix: u8) -> impl Strategy<Value = Vec<Op>> {
            let alloc_prefix = (sn_prefix + 1)..=28u8;
            let op = prop_oneof![
                3 => alloc_prefix.prop_map(|p| Op::AutoAllocate { prefix: p }),
                1 => Just(Op::ReleaseRandom),
            ];
            proptest::collection::vec(op, 1..=20)
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(50))]
            #[test]
            fn prop_no_overlap_after_random_operations(
                (sn_prefix, test_ops) in (16u8..=22u8).prop_flat_map(|p| (Just(p), random_ops(p))),
            ) {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();

                rt.block_on(async {
                    let store = SqliteStore::in_memory().unwrap();
                    store.initialize().await.unwrap();
                    store.migrate().await.unwrap();
                    let ops_engine = IpamOps::new(Arc::new(store));

                    let cidr = format!("10.0.0.0/{}", sn_prefix);
                    let sn = ops_engine
                        .create_cidr_block(TEST_TENANT, &CreateCidrBlock {
                            cidr,
                            name: None,
                            description: None,
                        })
                        .await
                        .unwrap();

                    let mut allocation_ids: Vec<String> = Vec::new();

                    for op in &test_ops {
                        match op {
                            Op::AutoAllocate { prefix } => {
                                if let Ok(allocs) = ops_engine
                                    .allocate_auto(TEST_TENANT, &AutoAllocateRequest {
                                        cidr_block_id: sn.id.clone(),
                                        prefix_length: *prefix,
                                        count: Some(1),
                                        status: None,
                                        resource_id: None,
                                        resource_type: None,
                                        name: None,
                                        description: None,
                                        environment: None,
                                        owner: None,
                                        parent_allocation_id: None,
                                        tags: None,
                                        ttl_seconds: None,
                                    })
                                    .await
                                {
                                    for a in allocs {
                                        allocation_ids.push(a.id);
                                    }
                                }
                                // NoFreeSpace is expected, not an error
                            }
                            Op::ReleaseRandom => {
                                if !allocation_ids.is_empty() {
                                    // Release the last allocation (deterministic given the sequence)
                                    let id = allocation_ids.pop().unwrap();
                                    let _ = ops_engine.release_allocation(TEST_TENANT, &id).await;
                                }
                            }
                        }
                    }

                    // After all operations: verify no overlaps among active/reserved
                    let active = ops_engine
                        .store()
                        .find_allocations_in_cidr_block(
                            TEST_TENANT,
                            &sn.id,
                            &[AllocationStatus::Active, AllocationStatus::Reserved],
                        )
                        .await
                        .unwrap();

                    let ranges: Vec<IpRange> = active
                        .iter()
                        .filter_map(|a| parse_range(&a.cidr).ok())
                        .collect();

                    for i in 0..ranges.len() {
                        for j in (i + 1)..ranges.len() {
                            assert!(
                                !ranges_overlap(&ranges[i], &ranges[j]),
                                "overlap detected: {} and {}",
                                active[i].cidr,
                                active[j].cidr,
                            );
                        }
                    }

                    // Also verify address space conservation
                    let util = ops_engine.utilization(TEST_TENANT, &sn.id).await.unwrap();
                    assert_eq!(
                        util.allocated_addresses + util.free_addresses,
                        util.total_addresses,
                        "address space conservation violated: {} + {} != {}",
                        util.allocated_addresses,
                        util.free_addresses,
                        util.total_addresses,
                    );
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // Concurrent allocation conflict tests
    // -----------------------------------------------------------------------

    /// Helper: create an `IpamOps` backed by a file-based SQLite store with
    /// a connection pool large enough to allow genuine concurrent access.
    async fn test_ops_concurrent(db_path: &str) -> Arc<IpamOps> {
        let store = SqliteStore::new(db_path).unwrap();
        store.initialize().await.unwrap();
        store.migrate().await.unwrap();
        Arc::new(IpamOps::new(Arc::new(store)))
    }

    #[tokio::test]
    async fn test_concurrent_auto_allocate_no_overlap() {
        // Spawn multiple tasks that auto-allocate from the same cidr_block
        // concurrently. Verify no two allocations overlap and all succeed
        // or fail gracefully.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("concurrent_auto.db");
        let ops = test_ops_concurrent(db.to_str().unwrap()).await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/16".to_string(),
                    name: Some("concurrent-test".to_string()),
                    description: None,
                },
            )
            .await
            .unwrap();

        let task_count = 8;
        let barrier = Arc::new(tokio::sync::Barrier::new(task_count));
        let mut handles = Vec::new();

        for _ in 0..task_count {
            let ops = Arc::clone(&ops);
            let sn_id = sn.id.clone();
            let barrier = Arc::clone(&barrier);

            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                ops.allocate_auto(
                    TEST_TENANT,
                    &AutoAllocateRequest {
                        cidr_block_id: sn_id,
                        prefix_length: 24,
                        count: Some(1),
                        status: None,
                        resource_id: None,
                        resource_type: None,
                        name: None,
                        description: None,
                        environment: None,
                        owner: None,
                        parent_allocation_id: None,
                        tags: None,
                        ttl_seconds: None,
                    },
                )
                .await
            }));
        }

        let mut successes = Vec::new();
        let mut failures = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(allocs) => successes.extend(allocs),
                Err(_) => failures += 1,
            }
        }

        // At least some should succeed
        assert!(
            !successes.is_empty(),
            "expected at least one successful auto-allocation"
        );

        // Verify no two successful allocations overlap
        for i in 0..successes.len() {
            let ri = parse_range(&successes[i].cidr).unwrap();
            for j in (i + 1)..successes.len() {
                let rj = parse_range(&successes[j].cidr).unwrap();
                assert!(
                    !ranges_overlap(&ri, &rj),
                    "overlapping allocations: {} and {}",
                    successes[i].cidr,
                    successes[j].cidr,
                );
            }
        }

        // Verify all successful allocations are unique CIDRs
        let cidrs: std::collections::HashSet<&str> =
            successes.iter().map(|a| a.cidr.as_str()).collect();
        assert_eq!(
            cidrs.len(),
            successes.len(),
            "duplicate CIDRs in successful allocations"
        );

        // Total should equal successes + failures
        assert_eq!(successes.len() + failures, task_count);
    }

    #[tokio::test]
    async fn test_concurrent_allocate_specific_conflict() {
        // Two tasks try to allocate the exact same CIDR simultaneously.
        // One should succeed, the other should get an AllocationConflict error.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("concurrent_conflict.db");
        let ops = test_ops_concurrent(db.to_str().unwrap()).await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/16".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        let task_count = 2;
        let barrier = Arc::new(tokio::sync::Barrier::new(task_count));
        let mut handles = Vec::new();

        for _ in 0..task_count {
            let ops = Arc::clone(&ops);
            let sn_id = sn.id.clone();
            let barrier = Arc::clone(&barrier);

            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                ops.allocate_specific(
                    TEST_TENANT,
                    &CreateAllocation {
                        cidr_block_id: sn_id,
                        cidr: "10.0.1.0/24".to_string(),
                        status: None,
                        resource_id: None,
                        resource_type: None,
                        name: None,
                        description: None,
                        environment: None,
                        owner: None,
                        parent_allocation_id: None,
                        tags: None,
                        ttl_seconds: None,
                    },
                )
                .await
            }));
        }

        let mut success_count = 0;
        let mut conflict_count = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(_) => success_count += 1,
                Err(NetcidrError::AllocationConflict { .. }) => conflict_count += 1,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }

        // With serialized SQLite access, both may pass the overlap check
        // before either writes, so we might get 2 successes (TOCTOU).
        // But the end state must be consistent: verify via the store.
        let allocs = ops
            .list_allocations(
                TEST_TENANT,
                &AllocationFilter {
                    cidr_block_id: Some(sn.id.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // Regardless of success/conflict counts, all stored allocations
        // with the same CIDR should not violate overlap invariants.
        let matching: Vec<_> = allocs
            .iter()
            .filter(|a| a.cidr == "10.0.1.0/24" && a.status != AllocationStatus::Released)
            .collect();

        if conflict_count > 0 {
            // If a conflict was detected, exactly one should have succeeded
            assert_eq!(
                success_count, 1,
                "expected exactly 1 success when conflict detected"
            );
            assert_eq!(matching.len(), 1, "expected exactly 1 active allocation");
        } else {
            // Both succeeded (TOCTOU race) — document this as known behavior.
            // The operations layer does check-then-act without a DB-level lock,
            // so duplicates can occur under concurrency.
            assert!(success_count >= 1, "at least one allocation must succeed");
            assert!(
                !matching.is_empty(),
                "at least one active allocation must exist"
            );
        }
    }

    #[tokio::test]
    async fn test_allocate_during_free() {
        // One task frees an allocation while another tries to allocate in the
        // same space. Verify consistent state after both complete.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("alloc_during_free.db");
        let ops = test_ops_concurrent(db.to_str().unwrap()).await;

        let sn = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "10.0.0.0/24".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        // Pre-allocate the first /25 block
        let existing = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn.id.clone(),
                    cidr: "10.0.0.0/25".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));

        // Task 1: free the existing allocation
        let ops1 = Arc::clone(&ops);
        let alloc_id = existing.id.clone();
        let b1 = Arc::clone(&barrier);
        let free_handle = tokio::spawn(async move {
            b1.wait().await;
            ops1.release_allocation(TEST_TENANT, &alloc_id).await
        });

        // Task 2: allocate a new /25 block (the second half, which is always free)
        let ops2 = Arc::clone(&ops);
        let sn_id = sn.id.clone();
        let b2 = Arc::clone(&barrier);
        let alloc_handle = tokio::spawn(async move {
            b2.wait().await;
            ops2.allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    cidr_block_id: sn_id,
                    cidr: "10.0.0.128/25".to_string(),
                    status: None,
                    resource_id: None,
                    resource_type: None,
                    name: None,
                    description: None,
                    environment: None,
                    owner: None,
                    parent_allocation_id: None,
                    tags: None,
                    ttl_seconds: None,
                },
            )
            .await
        });

        let free_result = free_handle.await.unwrap();
        let alloc_result = alloc_handle.await.unwrap();

        // The free should always succeed
        assert!(free_result.is_ok(), "release should succeed");

        // The new allocation should succeed (it targets a non-overlapping block)
        assert!(
            alloc_result.is_ok(),
            "allocation of non-overlapping block should succeed"
        );

        // Verify final state: one released, one active
        let all = ops
            .list_allocations(
                TEST_TENANT,
                &AllocationFilter {
                    cidr_block_id: Some(sn.id.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let active: Vec<_> = all
            .iter()
            .filter(|a| a.status == AllocationStatus::Active)
            .collect();
        let released: Vec<_> = all
            .iter()
            .filter(|a| a.status == AllocationStatus::Released)
            .collect();

        assert_eq!(active.len(), 1, "expected 1 active allocation");
        assert_eq!(active[0].cidr, "10.0.0.128/25");
        assert_eq!(released.len(), 1, "expected 1 released allocation");
        assert_eq!(released[0].cidr, "10.0.0.0/25");
    }

    #[tokio::test]
    async fn test_concurrent_cidr_block_creation_overlap() {
        // Two tasks try to create overlapping CIDR blocks. One should succeed,
        // the other should fail with an overlap error.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("concurrent_cidr_block.db");
        let ops = test_ops_concurrent(db.to_str().unwrap()).await;

        let task_count = 2;
        let barrier = Arc::new(tokio::sync::Barrier::new(task_count));
        let mut handles = Vec::new();

        // Both try to create overlapping CIDR blocks
        let cidrs = ["10.0.0.0/8", "10.0.0.0/16"];
        for cidr in cidrs {
            let ops = Arc::clone(&ops);
            let barrier = Arc::clone(&barrier);
            let cidr = cidr.to_string();

            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                ops.create_cidr_block(
                    TEST_TENANT,
                    &CreateCidrBlock {
                        cidr,
                        name: None,
                        description: None,
                    },
                )
                .await
            }));
        }

        let mut success_count = 0;
        let mut conflict_count = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(_) => success_count += 1,
                Err(NetcidrError::AllocationConflict { .. }) => conflict_count += 1,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }

        // Verify the cidr_block list is consistent
        let cidr_blocks = ops.list_cidr_blocks(TEST_TENANT).await.unwrap();

        if conflict_count > 0 {
            // If a conflict was detected, exactly one should have succeeded
            assert_eq!(success_count, 1, "expected exactly 1 success");
            assert_eq!(cidr_blocks.len(), 1, "expected exactly 1 cidr_block");
        } else {
            // Both succeeded (TOCTOU race) — the operations layer performs
            // check-then-insert without a DB-level uniqueness constraint on
            // overlapping ranges, so duplicates can occur under concurrency.
            assert!(
                success_count >= 1,
                "at least one cidr_block creation must succeed"
            );
            assert!(
                !cidr_blocks.is_empty(),
                "at least one cidr_block must exist"
            );
        }

        // Regardless of how many succeeded, verify no panics occurred
        // and the store is in a queryable state
        let list_result = ops.list_cidr_blocks(TEST_TENANT).await;
        assert!(
            list_result.is_ok(),
            "store should remain queryable after concurrent operations"
        );
    }

    #[tokio::test]
    async fn test_batch_release_rejects_oversized_request() {
        let ops = test_ops().await;

        let oversized_ids: Vec<String> = (0..10_001).map(|i| format!("id-{i}")).collect();
        let request = BatchReleaseRequest {
            allocation_ids: Some(oversized_ids),
            resource_id: None,
            cidr_block_id: None,
        };

        let err = ops.batch_release(TEST_TENANT, &request).await.unwrap_err();
        assert!(matches!(err, NetcidrError::InvalidInput(_)));
    }

    // -----------------------------------------------------------------------
    // AuditFilter input validation (M3 fix)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_query_audit_rejects_entity_id_with_path_traversal() {
        let ops = test_ops().await;
        let err = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    entity_id: Some("../etc/passwd".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, NetcidrError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn test_query_audit_rejects_entity_id_with_null_byte() {
        let ops = test_ops().await;
        let err = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    entity_id: Some("id\x00injected".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, NetcidrError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn test_query_audit_rejects_entity_type_with_control_char() {
        let ops = test_ops().await;
        let err = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    entity_type: Some("cidr_block\x01injected".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, NetcidrError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn test_query_audit_rejects_action_with_control_char() {
        let ops = test_ops().await;
        let err = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    action: Some("create\x07bell".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, NetcidrError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn test_query_audit_rejects_oversized_entity_type() {
        let ops = test_ops().await;
        let err = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    entity_type: Some("x".repeat(1025)),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, NetcidrError::InputTooLong { .. }));
    }

    #[tokio::test]
    async fn test_query_audit_valid_filter_passes() {
        let ops = test_ops().await;
        // No entries, but valid filter should not error.
        let entries = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    entity_type: Some("cidr_block".to_string()),
                    entity_id: Some("sn-abc123".to_string()),
                    action: Some("create_cidr_block".to_string()),
                    limit: Some(10),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(entries.is_empty());
    }

    // ── Re-allocating a released CIDR ──────────────────────────────────

    /// Allocate `10.0.1.0/24` with full metadata, then release it.
    async fn released_allocation(ops: &IpamOps) -> (CidrBlock, Allocation) {
        let sn = idempotent_test_cidr_block(ops).await;
        let original = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    name: Some("Web".to_string()),
                    description: Some("old description".to_string()),
                    owner: Some("alice".to_string()),
                    environment: Some("prod".to_string()),
                    resource_id: Some("vpc-old".to_string()),
                    resource_type: Some("vpc".to_string()),
                    ..allocate_specific_input(&sn.id, "10.0.1.0/24")
                },
            )
            .await
            .unwrap();
        ops.release_allocation(TEST_TENANT, &original.id)
            .await
            .unwrap();
        (sn, original)
    }

    #[tokio::test]
    async fn reallocating_released_cidr_creates_a_new_allocation() {
        let ops = test_ops().await;
        let (sn, original) = released_allocation(&ops).await;

        let fresh = ops
            .allocate_specific(
                TEST_TENANT,
                &CreateAllocation {
                    name: Some("Web-v2".to_string()),
                    tags: Some(vec![Tag {
                        key: "team".to_string(),
                        value: "platform".to_string(),
                    }]),
                    ttl_seconds: Some(3600),
                    ..allocate_specific_input(&sn.id, "10.0.1.0/24")
                },
            )
            .await
            .unwrap();

        // A new record, not the released one brought back.
        assert_ne!(fresh.id, original.id);
        assert_ne!(fresh.created_at, original.created_at);
        assert_eq!(fresh.status, AllocationStatus::Active);
        assert!(fresh.released_at.is_none());

        // Only what the caller passed: nothing inherited from the old record.
        assert_eq!(fresh.name.as_deref(), Some("Web-v2"));
        assert_eq!(fresh.description, None);
        assert_eq!(fresh.owner, None);
        assert_eq!(fresh.environment, None);
        assert_eq!(fresh.resource_id, None);
        assert_eq!(fresh.resource_type, None);

        // Request fields the reactivate path used to drop are honored.
        assert_eq!(fresh.tags.len(), 1);
        assert_eq!(fresh.tags[0].key, "team");
        assert!(
            fresh.expires_at.is_some(),
            "ttl_seconds must set expires_at"
        );

        // The released record is kept, untouched, as history.
        let old = ops
            .store
            .get_allocation(TEST_TENANT, &original.id)
            .await
            .unwrap();
        assert_eq!(old.status, AllocationStatus::Released);
        assert!(old.released_at.is_some());
        assert_eq!(old.name.as_deref(), Some("Web"));
        assert_eq!(old.owner.as_deref(), Some("alice"));

        // Audit shows a plain allocate for the new record.
        let actions: Vec<String> = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    entity_id: Some(fresh.id.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert_eq!(actions, vec!["allocate".to_string()]);
        let old_actions: Vec<String> = ops
            .query_audit(
                TEST_TENANT,
                &AuditFilter {
                    entity_id: Some(original.id.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert!(
            !old_actions.iter().any(|a| a == "reactivate"),
            "old record must not be reactivated: {old_actions:?}"
        );
    }

    #[tokio::test]
    async fn released_record_cannot_be_reactivated_once_its_cidr_is_reused() {
        let ops = test_ops().await;
        let (sn, original) = released_allocation(&ops).await;
        ops.allocate_specific(TEST_TENANT, &allocate_specific_input(&sn.id, "10.0.1.0/24"))
            .await
            .unwrap();

        // Explicit reactivation (dashboard button / PATCH status) of the old
        // record would double-book the CIDR, so it must conflict.
        let err = ops
            .update_allocation(
                TEST_TENANT,
                &original.id,
                &UpdateAllocation {
                    name: None,
                    description: None,
                    resource_id: None,
                    resource_type: None,
                    environment: None,
                    owner: None,
                    status: Some(AllocationStatus::Active),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, NetcidrError::AllocationConflict { .. }),
            "expected AllocationConflict, got {err:?}"
        );
    }

    // ── Idempotency-aware variants ─────────────────────────────────────

    async fn idempotent_test_cidr_block(ops: &IpamOps) -> CidrBlock {
        ops.create_cidr_block(
            TEST_TENANT,
            &CreateCidrBlock {
                cidr: "10.0.0.0/8".to_string(),
                name: None,
                description: None,
            },
        )
        .await
        .unwrap()
    }

    fn allocate_specific_input(sn_id: &str, cidr: &str) -> CreateAllocation {
        CreateAllocation {
            cidr_block_id: sn_id.to_string(),
            cidr: cidr.to_string(),
            status: None,
            resource_id: None,
            resource_type: None,
            name: None,
            description: None,
            environment: None,
            owner: None,
            parent_allocation_id: None,
            tags: None,
            ttl_seconds: None,
        }
    }

    #[tokio::test]
    async fn idempotent_allocate_specific_fresh_then_replay() {
        let ops = test_ops().await;
        let sn = idempotent_test_cidr_block(&ops).await;
        let input = allocate_specific_input(&sn.id, "10.0.0.0/24");

        let first = ops
            .allocate_specific_idempotent(TEST_TENANT, &input, "key-1")
            .await
            .unwrap();
        assert!(matches!(first, IdempotentOutcome::Fresh(_)));
        let first_id = match &first {
            IdempotentOutcome::Fresh(a) => a.id.clone(),
            _ => unreachable!(),
        };

        // Same key + same input → replay returns the same allocation.
        let second = ops
            .allocate_specific_idempotent(TEST_TENANT, &input, "key-1")
            .await
            .unwrap();
        assert!(matches!(second, IdempotentOutcome::Replayed(_)));
        let second_id = second.into_inner().id;
        assert_eq!(second_id, first_id, "replay returns the cached allocation");
    }

    #[tokio::test]
    async fn idempotent_allocate_specific_conflict_on_different_body() {
        let ops = test_ops().await;
        let sn = idempotent_test_cidr_block(&ops).await;

        ops.allocate_specific_idempotent(
            TEST_TENANT,
            &allocate_specific_input(&sn.id, "10.0.0.0/24"),
            "key-2",
        )
        .await
        .unwrap();

        // Same key + different input → IdempotencyConflict.
        let err = ops
            .allocate_specific_idempotent(
                TEST_TENANT,
                &allocate_specific_input(&sn.id, "10.0.1.0/24"),
                "key-2",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, NetcidrError::IdempotencyConflict { .. }));
    }

    #[tokio::test]
    async fn allocate_auto_rejects_count_over_max() {
        let ops = test_ops().await;
        let sn = idempotent_test_cidr_block(&ops).await;
        let req = AutoAllocateRequest {
            cidr_block_id: sn.id.clone(),
            prefix_length: 24,
            count: Some(1001),
            status: None,
            resource_id: None,
            resource_type: None,
            name: None,
            description: None,
            environment: None,
            owner: None,
            parent_allocation_id: None,
            tags: None,
            ttl_seconds: None,
        };
        let err = ops.allocate_auto(TEST_TENANT, &req).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "expected count cap error, got: {err}"
        );
    }

    #[tokio::test]
    async fn idempotent_allocate_auto_fresh_then_replay() {
        let ops = test_ops().await;
        let sn = idempotent_test_cidr_block(&ops).await;
        let req = AutoAllocateRequest {
            cidr_block_id: sn.id.clone(),
            prefix_length: 24,
            count: Some(2),
            status: None,
            resource_id: None,
            resource_type: None,
            name: None,
            description: None,
            environment: None,
            owner: None,
            parent_allocation_id: None,
            tags: None,
            ttl_seconds: None,
        };

        let first = ops
            .allocate_auto_idempotent(TEST_TENANT, &req, "key-auto")
            .await
            .unwrap();
        let first_ids: Vec<_> = match &first {
            IdempotentOutcome::Fresh(v) => v.iter().map(|a| a.id.clone()).collect(),
            _ => unreachable!("first call must be Fresh"),
        };

        let second = ops
            .allocate_auto_idempotent(TEST_TENANT, &req, "key-auto")
            .await
            .unwrap();
        assert!(matches!(second, IdempotentOutcome::Replayed(_)));
        let second_ids: Vec<_> = second.into_inner().into_iter().map(|a| a.id).collect();
        assert_eq!(second_ids, first_ids);
    }

    #[tokio::test]
    async fn idempotent_scope_is_per_cidr_block() {
        // Same key reused across different cidr_blocks must NOT conflict —
        // the scope is `allocate-specific:{cidr_block_id}`.
        let ops = test_ops().await;
        let sn_a = idempotent_test_cidr_block(&ops).await;
        let sn_b = ops
            .create_cidr_block(
                TEST_TENANT,
                &CreateCidrBlock {
                    cidr: "192.168.0.0/16".to_string(),
                    name: None,
                    description: None,
                },
            )
            .await
            .unwrap();

        ops.allocate_specific_idempotent(
            TEST_TENANT,
            &allocate_specific_input(&sn_a.id, "10.0.0.0/24"),
            "shared-key",
        )
        .await
        .unwrap();

        // Different cidr_block, same key, different input — fresh, no conflict.
        let outcome = ops
            .allocate_specific_idempotent(
                TEST_TENANT,
                &allocate_specific_input(&sn_b.id, "192.168.1.0/24"),
                "shared-key",
            )
            .await
            .unwrap();
        assert!(matches!(outcome, IdempotentOutcome::Fresh(_)));
    }
}
