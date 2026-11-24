//! Authorization verdicts and execution outcomes (mission §7).
//!
//! Verdicts are typed: `Allow` / `Deny(reason)` / `Unknown(reason)`.
//! `Unknown` never mutates. Cross-tenant access is a boundary
//! violation — a distinct outcome, not an ordinary failed lookup
//! (§3). A stale-revision write is a typed conflict, never a
//! silent overwrite (ST-06).

use crate::id::TenantId;
use crate::receipt::Receipt;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenyReason {
    /// No tenant context was supplied (§3: missing => DENY).
    MissingTenant,
    /// The named tenant does not exist (§3: unknown => DENY).
    UnknownTenant,
    /// Tenant context and command disagree (§3: ambiguous => DENY).
    AmbiguousTenant,
    /// No authenticated principal. Every mutation requires one (§5).
    Unauthenticated,
    /// The principal's session is bound to a different tenant.
    PrincipalBoundElsewhere,
    /// The command failed schema validation.
    SchemaInvalid(String),
    /// No effective capability permits the command.
    MissingCapability { action: String },
    /// Tenant policy denies the action.
    PolicyDenied(String),
    /// A tenant-policy additional requirement is unmet.
    PolicyRequirementUnmet { action: String },
    /// A referenced entity does not exist in this tenant.
    NotFound { entity: String },
    /// An entity with this id already exists in this tenant.
    AlreadyExists { entity: String },
    /// The entity is in a state that forbids the transition.
    InvalidState { entity: String, detail: String },
    /// A capped occurrence has no seat left (Phase 3). The claim
    /// was evaluated inside the claim transaction itself, so this
    /// denial is a fact about committed state, never about a
    /// stale read (ST-03).
    CapacityExhausted { entity: String, capacity: u32 },
    /// An offer has less unclaimed quantity than an accept
    /// requests (Phase 4). Like `CapacityExhausted`, the
    /// remainder was computed inside the claim transaction
    /// itself, so this denial is a fact about committed state,
    /// never about a stale read — and the claim is never
    /// partially applied.
    QuantityExhausted { entity: String, remaining: u64 },
    /// Tenant configuration is invalid (e.g. admin role undefined).
    Configuration(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnknownReason {
    /// The store could not be read; infrastructure failure is
    /// never converted into authorization (§23).
    StoreUnavailable(String),
    /// Tenant policy names an unresolvable requirement (§7).
    PolicyUnresolvable(String),
}

/// The §7 verdict of the authorization stages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationVerdict {
    Allow,
    Deny(DenyReason),
    Unknown(UnknownReason),
}

/// A cross-tenant access attempt: the entity exists, but under a
/// different tenant boundary than the command's context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryViolation {
    pub entity: String,
    pub entity_tenant: TenantId,
    pub context_tenant: TenantId,
}

/// A revision conflict: the writer's expected revision is stale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionConflict {
    pub entity: String,
    pub expected: u64,
    pub actual: u64,
}

/// The full outcome of `Kernel::execute`. Only `Executed` mutates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionOutcome {
    Executed(Receipt),
    Denied(DenyReason),
    Unknown(UnknownReason),
    BoundaryViolation(BoundaryViolation),
    Conflict(RevisionConflict),
}

impl ExecutionOutcome {
    pub fn is_executed(&self) -> bool {
        matches!(self, ExecutionOutcome::Executed(_))
    }
}
