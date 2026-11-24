//! Civic OS core — Phase 1: tenancy, identity, capability
//! authority, the typed command model, ONE mutation pipeline, and
//! the receipt chain.
//!
//! One canonical domain engine (mission §1): every interface —
//! web tenant, local browser, CLI, MCP, mesh peer, automation —
//! reaches the same mutation path in `kernel::Kernel`. Deployment
//! topology and tenant vocabulary vary; semantics do not.

pub mod capability;
pub mod command;
pub mod domain;
pub mod events;
pub mod id;
pub mod identity;
pub mod kernel;
pub mod policy;
pub mod receipt;
pub mod resources;
pub mod store;
pub mod tenant;
pub mod verdict;

pub use capability::{
    Capability, CapabilityGrant, CapabilityRequest, Membership, MembershipState, ObjectScope, Role,
    SubjectScope,
};
pub use command::{Command, Request};
pub use domain::{
    Assignment, AssignmentState, Dependency, DependencyKind, Milestone, MilestoneState,
    Organization, Project, WorkOrder, WorkOrderState,
};
pub use events::{
    expand, occurrence_id, Event, Place, Reservation, ReservationState, Schedule,
    ScheduleOccurrence, MAX_OCCURRENCES,
};
pub use id::{
    AssignmentId, DependencyId, EventId, InventoryObservationId, MembershipId, MilestoneId,
    OccurrenceId, OrganizationId, PersonId, PlaceId, ProjectId, ReservationId, ResourceCommitmentId,
    ResourceId, ResourceNeedId, ResourceOfferId, Revision, RoleId, ScheduleId, TenantId,
    WorkOrderId,
};
pub use identity::{AuthenticatedPrincipal, IdentityAssurance, IdentityBinding, Person};
pub use kernel::{BindError, Kernel};
pub use policy::TenantPolicy;
pub use resources::{
    committed_quantity, fulfilled_quantity, CommitmentState, InventoryObservation, Resource,
    ResourceCommitment, ResourceNeed, ResourceOffer,
};
pub use receipt::{
    verify_chain, verify_chain_jsonl, verify_tenant_export, Receipt, ReceiptDraft, ReceiptEvent,
};
pub use store::Repository;
pub use tenant::{RoleDefinition, Tenant, TenantBoundary, TenantConfiguration, TenantContext};
pub use verdict::{
    AuthorizationVerdict, BoundaryViolation, DenyReason, ExecutionOutcome, RevisionConflict,
    UnknownReason,
};
