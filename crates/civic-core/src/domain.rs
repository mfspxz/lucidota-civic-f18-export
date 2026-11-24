//! Organization, Project, WorkOrder, Assignment (mission §13).
//! The §33 proving-slice entities. No domain vocabulary lives here:
//! a tenant may *call* an Organization a "City Hall Department" or
//! a "Crew"; the engine sees `Organization` (§4).

use crate::id::{
    AssignmentId, OrganizationId, PersonId, ProjectId, Revision, TenantId, WorkOrderId,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: OrganizationId,
    pub tenant: TenantId,
    pub revision: Revision,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub id: ProjectId,
    pub tenant: TenantId,
    pub revision: Revision,
    pub organization: OrganizationId,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkOrderState {
    Open,
    Assigned,
    Completed,
    Verified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkOrder {
    pub id: WorkOrderId,
    pub tenant: TenantId,
    pub revision: Revision,
    pub project: ProjectId,
    pub title: String,
    pub state: WorkOrderState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssignmentState {
    Offered,
    Accepted,
    Completed,
}

/// An assignment of one work order to one person. Acceptance and
/// completion are the assignee's own acts (subject-scoped
/// capabilities); verification is a separate act by a separate
/// capability (§33 workflow).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    pub id: AssignmentId,
    pub tenant: TenantId,
    pub revision: Revision,
    pub work_order: WorkOrderId,
    pub assignee: PersonId,
    pub state: AssignmentState,
}
