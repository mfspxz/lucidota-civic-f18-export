//! Repository traits (mission §9).
//!
//! Narrow, per-entity traits. Every query takes tenant context —
//! there is no tenant-less read in this trait surface, by
//! construction (§3). Mutations are commits against an expected
//! revision: `None` means "must not exist yet" (create), `Some(r)`
//! means "current revision must equal r". A mismatch is a typed
//! conflict, never a silent overwrite (ST-06).
//!
//! `locate_*` methods answer one question only — *which tenant, if
//! any, holds this id* — returning no entity data. They exist so
//! the kernel can distinguish a boundary violation (§3) from an
//! ordinary not-found without leaking cross-tenant content.

use crate::capability::{CapabilityGrant, Membership, Role};
use crate::domain::{Assignment, Dependency, Milestone, Organization, Project, WorkOrder};
use crate::id::{
    AssignmentId, DependencyId, MembershipId, MilestoneId, OrganizationId, PersonId, ProjectId,
    Revision, RoleId, TenantId, WorkOrderId,
};
use crate::identity::{IdentityBinding, Person};
use crate::receipt::Receipt;
use crate::tenant::Tenant;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// Commit expected-revision mismatch.
    RevisionConflict {
        entity: String,
        expected: u64,
        actual: u64,
    },
    /// Create attempted over an existing entity.
    AlreadyExists { entity: String },
    /// The backend cannot serve the request. The kernel maps this
    /// to `AuthorizationVerdict::Unknown` — infrastructure failure
    /// is never authorization (§23).
    Unavailable(String),
}

/// What a storage adapter can honestly advertise (§9: a backend
/// that cannot provide an invariant cannot advertise support for
/// the relevant capability). Checked by the kernel at bind time;
/// an unfenced adapter never binds (ST-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreCapabilities {
    /// Every query is fenced by tenant context.
    pub tenant_fenced: bool,
    /// Commits enforce expected revisions atomically.
    pub revision_checked_commits: bool,
}

pub trait TenantStore {
    fn capabilities(&self) -> StoreCapabilities;
    fn get_tenant(&self, id: &TenantId) -> Result<Option<Tenant>, StoreError>;
    fn commit_tenant(
        &mut self,
        expected: Option<Revision>,
        tenant: Tenant,
    ) -> Result<(), StoreError>;
}

pub trait PersonStore {
    fn get_person(&self, tenant: &TenantId, id: &PersonId) -> Result<Option<Person>, StoreError>;
    fn locate_person(&self, id: &PersonId) -> Result<Option<TenantId>, StoreError>;
    fn commit_person(
        &mut self,
        expected: Option<Revision>,
        person: Person,
    ) -> Result<(), StoreError>;
}

pub trait IdentityBindingStore {
    fn get_binding(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<IdentityBinding>, StoreError>;
    fn commit_binding(
        &mut self,
        expected: Option<Revision>,
        binding: IdentityBinding,
    ) -> Result<(), StoreError>;
    fn bindings_for_person(
        &self,
        tenant: &TenantId,
        person: &PersonId,
    ) -> Result<Vec<IdentityBinding>, StoreError>;
}

pub trait OrganizationStore {
    fn get_organization(
        &self,
        tenant: &TenantId,
        id: &OrganizationId,
    ) -> Result<Option<Organization>, StoreError>;
    fn locate_organization(&self, id: &OrganizationId) -> Result<Option<TenantId>, StoreError>;
    fn commit_organization(
        &mut self,
        expected: Option<Revision>,
        org: Organization,
    ) -> Result<(), StoreError>;
}

pub trait MembershipStore {
    fn get_membership(
        &self,
        tenant: &TenantId,
        id: &MembershipId,
    ) -> Result<Option<Membership>, StoreError>;
    fn locate_membership(&self, id: &MembershipId) -> Result<Option<TenantId>, StoreError>;
    fn memberships_of_person(
        &self,
        tenant: &TenantId,
        person: &PersonId,
    ) -> Result<Vec<Membership>, StoreError>;
    fn commit_membership(
        &mut self,
        expected: Option<Revision>,
        membership: Membership,
    ) -> Result<(), StoreError>;
}

pub trait RoleStore {
    fn get_role_by_name(&self, tenant: &TenantId, name: &str) -> Result<Option<Role>, StoreError>;
    fn get_role(&self, tenant: &TenantId, id: &RoleId) -> Result<Option<Role>, StoreError>;
    fn commit_role(&mut self, expected: Option<Revision>, role: Role) -> Result<(), StoreError>;
}

pub trait GrantStore {
    fn grants_for(
        &self,
        tenant: &TenantId,
        person: &PersonId,
    ) -> Result<Vec<CapabilityGrant>, StoreError>;
    fn all_grants(&self) -> Result<Vec<CapabilityGrant>, StoreError>;
    fn add_grant(&mut self, grant: CapabilityGrant) -> Result<(), StoreError>;
}

pub trait ProjectStore {
    fn get_project(&self, tenant: &TenantId, id: &ProjectId)
        -> Result<Option<Project>, StoreError>;
    fn locate_project(&self, id: &ProjectId) -> Result<Option<TenantId>, StoreError>;
    fn commit_project(
        &mut self,
        expected: Option<Revision>,
        project: Project,
    ) -> Result<(), StoreError>;
}

pub trait WorkOrderStore {
    fn get_work_order(
        &self,
        tenant: &TenantId,
        id: &WorkOrderId,
    ) -> Result<Option<WorkOrder>, StoreError>;
    fn locate_work_order(&self, id: &WorkOrderId) -> Result<Option<TenantId>, StoreError>;
    fn commit_work_order(
        &mut self,
        expected: Option<Revision>,
        work_order: WorkOrder,
    ) -> Result<(), StoreError>;
}

pub trait AssignmentStore {
    fn get_assignment(
        &self,
        tenant: &TenantId,
        id: &AssignmentId,
    ) -> Result<Option<Assignment>, StoreError>;
    fn locate_assignment(&self, id: &AssignmentId) -> Result<Option<TenantId>, StoreError>;
    /// Every assignment ever made for one work order in this
    /// tenant, in no promised order. The kernel reads this to find
    /// the live/completed assignment a verify or reject acts on —
    /// history included, because a declined or rejected assignment
    /// is still part of the work order's record.
    fn assignments_for_work_order(
        &self,
        tenant: &TenantId,
        work_order: &WorkOrderId,
    ) -> Result<Vec<Assignment>, StoreError>;
    fn commit_assignment(
        &mut self,
        expected: Option<Revision>,
        assignment: Assignment,
    ) -> Result<(), StoreError>;
}

pub trait DependencyStore {
    fn get_dependency(
        &self,
        tenant: &TenantId,
        id: &DependencyId,
    ) -> Result<Option<Dependency>, StoreError>;
    fn locate_dependency(&self, id: &DependencyId) -> Result<Option<TenantId>, StoreError>;
    /// Every dependency edge in the tenant. The kernel reads the
    /// whole graph to refuse cycles and to gate completion: both
    /// are graph properties, not single-edge lookups.
    fn dependencies_in_tenant(&self, tenant: &TenantId) -> Result<Vec<Dependency>, StoreError>;
    fn commit_dependency(
        &mut self,
        expected: Option<Revision>,
        dependency: Dependency,
    ) -> Result<(), StoreError>;
    /// Remove an edge. Removal is a commit like any other: the
    /// caller names the expected revision it read, so a removal
    /// racing an edit conflicts instead of silently winning.
    fn remove_dependency(
        &mut self,
        tenant: &TenantId,
        id: &DependencyId,
        expected: Revision,
    ) -> Result<(), StoreError>;
}

pub trait MilestoneStore {
    fn get_milestone(
        &self,
        tenant: &TenantId,
        id: &MilestoneId,
    ) -> Result<Option<Milestone>, StoreError>;
    fn locate_milestone(&self, id: &MilestoneId) -> Result<Option<TenantId>, StoreError>;
    fn commit_milestone(
        &mut self,
        expected: Option<Revision>,
        milestone: Milestone,
    ) -> Result<(), StoreError>;
}

pub trait ReceiptStore {
    fn receipts(&self) -> Result<Vec<Receipt>, StoreError>;
    fn append_receipt(&mut self, receipt: Receipt) -> Result<(), StoreError>;
}

/// The full repository surface the kernel binds to. One adapter
/// implements all of it; the traits stay narrow so a later phase
/// can split backends per entity without touching the kernel.
pub trait Repository:
    TenantStore
    + PersonStore
    + IdentityBindingStore
    + OrganizationStore
    + MembershipStore
    + RoleStore
    + GrantStore
    + ProjectStore
    + WorkOrderStore
    + AssignmentStore
    + DependencyStore
    + MilestoneStore
    + ReceiptStore
{
}
