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
use crate::id::{
    AssignmentId, DependencyId, MembershipId, MilestoneId, OrganizationId, PersonId, ProjectId,
    Revision, TenantId, WorkOrderId,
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
            | Command::AchieveMilestone { tenant, .. } => tenant,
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
