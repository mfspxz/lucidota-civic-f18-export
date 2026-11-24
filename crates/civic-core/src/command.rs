//! Typed commands (mission §14). Every state change is one of
//! these; there is no stringly-typed `{action, stuff}` path.
//! Serde representations are transport projections of these Rust
//! contracts.
//!
//! The Phase 1 subset is exactly the §33 proving slice. Every
//! variant carries its tenant explicitly — a command without a
//! tenant cannot be constructed, and the *request* additionally
//! carries transport tenant context which must agree with it
//! (§3: disagreement is ambiguity, and ambiguity is DENY).

use crate::domain::DependencyKind;
use crate::events::MAX_OCCURRENCES;
use crate::id::{
    AssignmentId, DependencyId, EventId, InventoryObservationId, MembershipId, MilestoneId,
    OccurrenceId, OrganizationId, PersonId, PlaceId, ProjectId, ReservationId,
    ResourceCommitmentId, ResourceId, ResourceNeedId, ResourceOfferId, Revision, ScheduleId,
    TenantId, WorkOrderId,
};
use crate::tenant::TenantConfiguration;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    CreateTenant {
        tenant: TenantId,
        configuration: Box<TenantConfiguration>,
        founder: PersonId,
    },
    CreatePerson {
        tenant: TenantId,
        person: PersonId,
        display_name: String,
    },
    CreateOrganization {
        tenant: TenantId,
        organization: OrganizationId,
        name: String,
    },
    GrantMembership {
        tenant: TenantId,
        membership: MembershipId,
        person: PersonId,
        organization: OrganizationId,
    },
    AssignRole {
        tenant: TenantId,
        membership: MembershipId,
        role: String,
        expected_revision: Revision,
    },
    CreateProject {
        tenant: TenantId,
        project: ProjectId,
        organization: OrganizationId,
        name: String,
    },
    CreateWorkOrder {
        tenant: TenantId,
        work_order: WorkOrderId,
        project: ProjectId,
        title: String,
    },
    AssignWorkOrder {
        tenant: TenantId,
        assignment: AssignmentId,
        work_order: WorkOrderId,
        assignee: PersonId,
    },
    AcceptAssignment {
        tenant: TenantId,
        assignment: AssignmentId,
        expected_revision: Revision,
    },
    DeclineAssignment {
        tenant: TenantId,
        assignment: AssignmentId,
        expected_revision: Revision,
        /// Why the assignee declines. Required and non-empty: a
        /// decline without a reason is not evidence (§34's chain
        /// is inspectable; "no" alone explains nothing).
        reason: String,
    },
    CompleteWorkOrder {
        tenant: TenantId,
        work_order: WorkOrderId,
        assignment: AssignmentId,
        expected_revision: Revision,
    },
    VerifyWorkOrder {
        tenant: TenantId,
        work_order: WorkOrderId,
        expected_revision: Revision,
    },
    RejectAssignment {
        tenant: TenantId,
        assignment: AssignmentId,
        expected_revision: Revision,
        /// Why the verifier rejects the completed work. Required
        /// and non-empty, for the same reason as a decline.
        reason: String,
    },
    AddDependency {
        tenant: TenantId,
        dependency: DependencyId,
        from: WorkOrderId,
        to: WorkOrderId,
        kind: DependencyKind,
    },
    RemoveDependency {
        tenant: TenantId,
        dependency: DependencyId,
        expected_revision: Revision,
    },
    CreateMilestone {
        tenant: TenantId,
        milestone: MilestoneId,
        project: ProjectId,
        name: String,
    },
    AchieveMilestone {
        tenant: TenantId,
        milestone: MilestoneId,
        expected_revision: Revision,
    },
    CreatePlace {
        tenant: TenantId,
        place: PlaceId,
        name: String,
    },
    CreateEvent {
        tenant: TenantId,
        event: EventId,
        title: String,
        place: Option<PlaceId>,
    },
    DefineSchedule {
        tenant: TenantId,
        schedule: ScheduleId,
        event: EventId,
        /// Unix seconds at which occurrence 0 starts.
        first_start: i64,
        /// Days between consecutive occurrence starts (>= 1).
        interval_days: u32,
        /// Occurrences to materialise (1..=MAX_OCCURRENCES).
        occurrence_count: u32,
        /// Length of each occurrence, seconds (> 0).
        duration_seconds: i64,
        /// Per-occurrence reservation cap; `None` = uncapped,
        /// `Some(0)` is a schema error.
        capacity: Option<u32>,
    },
    ReserveOccurrence {
        tenant: TenantId,
        reservation: ReservationId,
        occurrence: OccurrenceId,
        /// Whose seat this is (subject-checked: a self-only
        /// capability may only reserve for the principal).
        person: PersonId,
        // Deliberately NO expected revision and NO observed
        // capacity: the claim is evaluated against committed
        // state inside the kernel transaction (ST-03). A
        // client-side capacity observation carried on the
        // command would be the source's count-then-insert race
        // wearing a typed costume.
    },
    CancelReservation {
        tenant: TenantId,
        reservation: ReservationId,
        expected_revision: Revision,
    },
    RegisterResource {
        tenant: TenantId,
        resource: ResourceId,
        name: String,
        /// What one quantity counts ("tent", "crate", "kg").
        /// Tenant vocabulary, carried as data (§4).
        unit: String,
    },
    PostNeed {
        tenant: TenantId,
        need: ResourceNeedId,
        resource: ResourceId,
        /// Target amount needed. Must be positive: a need for
        /// zero of something is not a need.
        quantity: u64,
        /// Who states the need (subject-checked: a self-only
        /// capability posts only its holder's needs).
        person: PersonId,
    },
    PostOffer {
        tenant: TenantId,
        offer: ResourceOfferId,
        resource: ResourceId,
        /// Total amount offered. Must be positive.
        quantity: u64,
        /// Who offers (subject-checked, as `PostNeed`). The
        /// commitments this offer later creates bind this
        /// person.
        person: PersonId,
        /// The need this offer answers, when targeted. Must be
        /// a need for the same resource (kernel-checked).
        need: Option<ResourceNeedId>,
    },
    AcceptOffer {
        tenant: TenantId,
        commitment: ResourceCommitmentId,
        offer: ResourceOfferId,
        /// The need this commitment answers, when the offer is
        /// untargeted and the accepter names one. A targeted
        /// offer's need governs; naming a different one is
        /// refused (kernel-checked).
        need: Option<ResourceNeedId>,
        /// Amount claimed against the offer. Must be positive
        /// and no more than the offer's unclaimed remainder.
        quantity: u64,
        // Deliberately NO expected revision and NO observed
        // remaining quantity: the claim is evaluated against
        // committed state inside the kernel transaction, the
        // same atomic-claim discipline as ReserveOccurrence
        // (ST-03). A client-side remainder observation carried
        // on the command would be a count-then-claim race in a
        // typed costume, and a partial claim is never applied:
        // the full quantity claims, or the command is denied.
    },
    FulfilCommitment {
        tenant: TenantId,
        commitment: ResourceCommitmentId,
        expected_revision: Revision,
    },
    CancelCommitment {
        tenant: TenantId,
        commitment: ResourceCommitmentId,
        expected_revision: Revision,
    },
    RecordObservation {
        tenant: TenantId,
        observation: InventoryObservationId,
        resource: ResourceId,
        /// Amount counted on hand. Zero is meaningful here
        /// ("the shed is empty") and schema-valid, unlike
        /// needs/offers/claims.
        quantity: u64,
        /// Who counted (subject-checked, as `PostNeed`).
        person: PersonId,
    },
}

/// The capability a command requires: `(action, object_type)`.
/// This table is part of the kernel contract — like the fabric's
/// manifest `required_capability`, it is not tenant configuration.
pub struct RequiredCapability {
    pub action: &'static str,
    pub object_type: &'static str,
}

/// Every capability action the kernel knows. Tenant policy
/// requirements and role definitions may only name actions from
/// this table (plus actions a role carries, which are themselves
/// drawn from it — enforced at tenant creation).
pub const KNOWN_ACTIONS: &[(&str, &str)] = &[
    ("tenant.create", "Tenant"),
    ("person.create", "Person"),
    ("organization.create", "Organization"),
    ("membership.grant", "Membership"),
    ("role.assign", "Membership"),
    ("project.create", "Project"),
    ("workorder.create", "WorkOrder"),
    ("workorder.assign", "WorkOrder"),
    ("assignment.accept", "Assignment"),
    ("assignment.decline", "Assignment"),
    ("workorder.complete", "WorkOrder"),
    ("workorder.verify", "WorkOrder"),
    ("assignment.reject", "Assignment"),
    ("dependency.create", "Dependency"),
    ("dependency.remove", "Dependency"),
    ("milestone.create", "Milestone"),
    ("milestone.achieve", "Milestone"),
    ("place.create", "Place"),
    ("event.create", "Event"),
    ("schedule.define", "Schedule"),
    ("reservation.create", "Reservation"),
    ("reservation.cancel", "Reservation"),
    ("resource.register", "Resource"),
    ("need.post", "ResourceNeed"),
    ("offer.post", "ResourceOffer"),
    ("offer.accept", "ResourceOffer"),
    ("commitment.fulfil", "ResourceCommitment"),
    ("commitment.cancel", "ResourceCommitment"),
    ("observation.record", "InventoryObservation"),
];

pub fn object_type_for_action(action: &str) -> Option<&'static str> {
    KNOWN_ACTIONS
        .iter()
        .find(|(a, _)| *a == action)
        .map(|(_, t)| *t)
}

impl Command {
    pub fn tenant(&self) -> &TenantId {
        match self {
            Command::CreateTenant { tenant, .. }
            | Command::CreatePerson { tenant, .. }
            | Command::CreateOrganization { tenant, .. }
            | Command::GrantMembership { tenant, .. }
            | Command::AssignRole { tenant, .. }
            | Command::CreateProject { tenant, .. }
            | Command::CreateWorkOrder { tenant, .. }
            | Command::AssignWorkOrder { tenant, .. }
            | Command::AcceptAssignment { tenant, .. }
            | Command::DeclineAssignment { tenant, .. }
            | Command::CompleteWorkOrder { tenant, .. }
            | Command::VerifyWorkOrder { tenant, .. }
            | Command::RejectAssignment { tenant, .. }
            | Command::AddDependency { tenant, .. }
            | Command::RemoveDependency { tenant, .. }
            | Command::CreateMilestone { tenant, .. }
            | Command::AchieveMilestone { tenant, .. }
            | Command::CreatePlace { tenant, .. }
            | Command::CreateEvent { tenant, .. }
            | Command::DefineSchedule { tenant, .. }
            | Command::ReserveOccurrence { tenant, .. }
            | Command::CancelReservation { tenant, .. }
            | Command::RegisterResource { tenant, .. }
            | Command::PostNeed { tenant, .. }
            | Command::PostOffer { tenant, .. }
            | Command::AcceptOffer { tenant, .. }
            | Command::FulfilCommitment { tenant, .. }
            | Command::CancelCommitment { tenant, .. }
            | Command::RecordObservation { tenant, .. } => tenant,
        }
    }

    /// The capability this command requires.
    pub fn required_capability(&self) -> RequiredCapability {
        let (action, object_type) = match self {
            Command::CreateTenant { .. } => ("tenant.create", "Tenant"),
            Command::CreatePerson { .. } => ("person.create", "Person"),
            Command::CreateOrganization { .. } => ("organization.create", "Organization"),
            Command::GrantMembership { .. } => ("membership.grant", "Membership"),
            Command::AssignRole { .. } => ("role.assign", "Membership"),
            Command::CreateProject { .. } => ("project.create", "Project"),
            Command::CreateWorkOrder { .. } => ("workorder.create", "WorkOrder"),
            Command::AssignWorkOrder { .. } => ("workorder.assign", "WorkOrder"),
            Command::AcceptAssignment { .. } => ("assignment.accept", "Assignment"),
            Command::DeclineAssignment { .. } => ("assignment.decline", "Assignment"),
            Command::CompleteWorkOrder { .. } => ("workorder.complete", "WorkOrder"),
            Command::VerifyWorkOrder { .. } => ("workorder.verify", "WorkOrder"),
            Command::RejectAssignment { .. } => ("assignment.reject", "Assignment"),
            Command::AddDependency { .. } => ("dependency.create", "Dependency"),
            Command::RemoveDependency { .. } => ("dependency.remove", "Dependency"),
            Command::CreateMilestone { .. } => ("milestone.create", "Milestone"),
            Command::AchieveMilestone { .. } => ("milestone.achieve", "Milestone"),
            Command::CreatePlace { .. } => ("place.create", "Place"),
            Command::CreateEvent { .. } => ("event.create", "Event"),
            Command::DefineSchedule { .. } => ("schedule.define", "Schedule"),
            Command::ReserveOccurrence { .. } => ("reservation.create", "Reservation"),
            Command::CancelReservation { .. } => ("reservation.cancel", "Reservation"),
            Command::RegisterResource { .. } => ("resource.register", "Resource"),
            Command::PostNeed { .. } => ("need.post", "ResourceNeed"),
            Command::PostOffer { .. } => ("offer.post", "ResourceOffer"),
            Command::AcceptOffer { .. } => ("offer.accept", "ResourceOffer"),
            Command::FulfilCommitment { .. } => ("commitment.fulfil", "ResourceCommitment"),
            Command::CancelCommitment { .. } => ("commitment.cancel", "ResourceCommitment"),
            Command::RecordObservation { .. } => ("observation.record", "InventoryObservation"),
        };
        RequiredCapability {
            action,
            object_type,
        }
    }

    /// Schema validation: structural well-formedness only (non-empty
    /// ids and names). Semantic checks (existence, state, boundary)
    /// belong to later pipeline stages.
    pub fn validate(&self) -> Result<(), String> {
        fn non_empty(what: &str, v: &str) -> Result<(), String> {
            if v.is_empty() {
                Err(format!("{what} must not be empty"))
            } else {
                Ok(())
            }
        }
        match self {
            Command::CreateTenant {
                tenant,
                configuration,
                founder,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("founder id", founder.as_str())?;
                non_empty("tenant display name", &configuration.display_name)?;
                non_empty("admin role", &configuration.admin_role)?;
                for role in &configuration.role_definitions {
                    non_empty("role name", &role.name)?;
                    if role.capability_actions.is_empty() {
                        return Err(format!(
                            "role {} must carry at least one capability action",
                            role.name
                        ));
                    }
                    for action in &role.capability_actions {
                        if object_type_for_action(action).is_none() {
                            return Err(format!(
                                "role {} names unknown capability action {action}",
                                role.name
                            ));
                        }
                    }
                }
                if configuration
                    .role_definition(&configuration.admin_role)
                    .is_none()
                {
                    return Err(format!(
                        "admin_role {} is not among role_definitions",
                        configuration.admin_role
                    ));
                }
            }
            Command::CreatePerson {
                tenant,
                person,
                display_name,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("person id", person.as_str())?;
                non_empty("display name", display_name)?;
            }
            Command::CreateOrganization {
                tenant,
                organization,
                name,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("organization id", organization.as_str())?;
                non_empty("organization name", name)?;
            }
            Command::GrantMembership {
                tenant,
                membership,
                person,
                organization,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("membership id", membership.as_str())?;
                non_empty("person id", person.as_str())?;
                non_empty("organization id", organization.as_str())?;
            }
            Command::AssignRole {
                tenant,
                membership,
                role,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("membership id", membership.as_str())?;
                non_empty("role name", role)?;
            }
            Command::CreateProject {
                tenant,
                project,
                organization,
                name,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("project id", project.as_str())?;
                non_empty("organization id", organization.as_str())?;
                non_empty("project name", name)?;
            }
            Command::CreateWorkOrder {
                tenant,
                work_order,
                project,
                title,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("work order id", work_order.as_str())?;
                non_empty("project id", project.as_str())?;
                non_empty("work order title", title)?;
            }
            Command::AssignWorkOrder {
                tenant,
                assignment,
                work_order,
                assignee,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("assignment id", assignment.as_str())?;
                non_empty("work order id", work_order.as_str())?;
                non_empty("assignee id", assignee.as_str())?;
            }
            Command::AcceptAssignment {
                tenant, assignment, ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("assignment id", assignment.as_str())?;
            }
            Command::CompleteWorkOrder {
                tenant,
                work_order,
                assignment,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("work order id", work_order.as_str())?;
                non_empty("assignment id", assignment.as_str())?;
            }
            Command::VerifyWorkOrder {
                tenant, work_order, ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("work order id", work_order.as_str())?;
            }
            Command::DeclineAssignment {
                tenant,
                assignment,
                reason,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("assignment id", assignment.as_str())?;
                non_empty("decline reason", reason)?;
            }
            Command::RejectAssignment {
                tenant,
                assignment,
                reason,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("assignment id", assignment.as_str())?;
                non_empty("reject reason", reason)?;
            }
            Command::AddDependency {
                tenant,
                dependency,
                from,
                to,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("dependency id", dependency.as_str())?;
                non_empty("dependency from id", from.as_str())?;
                non_empty("dependency to id", to.as_str())?;
            }
            Command::RemoveDependency {
                tenant, dependency, ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("dependency id", dependency.as_str())?;
            }
            Command::CreateMilestone {
                tenant,
                milestone,
                project,
                name,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("milestone id", milestone.as_str())?;
                non_empty("project id", project.as_str())?;
                non_empty("milestone name", name)?;
            }
            Command::AchieveMilestone {
                tenant, milestone, ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("milestone id", milestone.as_str())?;
            }
            Command::CreatePlace {
                tenant,
                place,
                name,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("place id", place.as_str())?;
                non_empty("place name", name)?;
            }
            Command::CreateEvent {
                tenant,
                event,
                title,
                place,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("event id", event.as_str())?;
                non_empty("event title", title)?;
                if let Some(p) = place {
                    non_empty("place id", p.as_str())?;
                }
            }
            Command::DefineSchedule {
                tenant,
                schedule,
                event,
                interval_days,
                occurrence_count,
                duration_seconds,
                capacity,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("schedule id", schedule.as_str())?;
                non_empty("event id", event.as_str())?;
                if *occurrence_count == 0 || *occurrence_count > MAX_OCCURRENCES {
                    return Err(format!("occurrence_count must be in 1..={MAX_OCCURRENCES}"));
                }
                if *interval_days == 0 {
                    return Err("interval_days must be at least 1".to_string());
                }
                if *duration_seconds <= 0 {
                    return Err("duration_seconds must be positive".to_string());
                }
                if *capacity == Some(0) {
                    return Err("capacity Some(0) admits no one; use None for uncapped".to_string());
                }
            }
            Command::ReserveOccurrence {
                tenant,
                reservation,
                occurrence,
                person,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("reservation id", reservation.as_str())?;
                non_empty("occurrence id", occurrence.as_str())?;
                non_empty("person id", person.as_str())?;
            }
            Command::CancelReservation {
                tenant,
                reservation,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("reservation id", reservation.as_str())?;
            }
            Command::RegisterResource {
                tenant,
                resource,
                name,
                unit,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("resource id", resource.as_str())?;
                non_empty("resource name", name)?;
                non_empty("resource unit", unit)?;
            }
            Command::PostNeed {
                tenant,
                need,
                resource,
                quantity,
                person,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("need id", need.as_str())?;
                non_empty("resource id", resource.as_str())?;
                non_empty("person id", person.as_str())?;
                if *quantity == 0 {
                    return Err("need quantity must be positive".to_string());
                }
            }
            Command::PostOffer {
                tenant,
                offer,
                resource,
                quantity,
                person,
                need,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("offer id", offer.as_str())?;
                non_empty("resource id", resource.as_str())?;
                non_empty("person id", person.as_str())?;
                if *quantity == 0 {
                    return Err("offer quantity must be positive".to_string());
                }
                if let Some(n) = need {
                    non_empty("need id", n.as_str())?;
                }
            }
            Command::AcceptOffer {
                tenant,
                commitment,
                offer,
                need,
                quantity,
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("commitment id", commitment.as_str())?;
                non_empty("offer id", offer.as_str())?;
                if *quantity == 0 {
                    return Err("claim quantity must be positive".to_string());
                }
                if let Some(n) = need {
                    non_empty("need id", n.as_str())?;
                }
            }
            Command::FulfilCommitment {
                tenant,
                commitment,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("commitment id", commitment.as_str())?;
            }
            Command::CancelCommitment {
                tenant,
                commitment,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("commitment id", commitment.as_str())?;
            }
            Command::RecordObservation {
                tenant,
                observation,
                resource,
                person,
                ..
            } => {
                non_empty("tenant id", tenant.as_str())?;
                non_empty("observation id", observation.as_str())?;
                non_empty("resource id", resource.as_str())?;
                non_empty("person id", person.as_str())?;
                // quantity is deliberately unchecked: zero is a
                // meaningful count ("the shed is empty").
            }
        }
        Ok(())
    }
}

/// A request as it arrives at the kernel: transport tenant context,
/// the authenticated principal (or its absence), and the typed
/// command. Both tenant fields must agree; either being absent or
/// unknown is a typed DENY (§3).
#[derive(Clone, Debug)]
pub struct Request {
    pub tenant: Option<TenantId>,
    pub principal: Option<crate::identity::AuthenticatedPrincipal>,
    pub command: Command,
}
