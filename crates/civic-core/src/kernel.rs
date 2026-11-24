//! The kernel: ONE authority pipeline for every mutation
//! (mission §24).
//!
//! ```text
//! proposal (client concern — humans may enter below this layer)
//!   -> tenant resolution      (§3: missing/unknown/ambiguous = DENY)
//!   -> authentication         (§5: a principal is required)
//!   -> schema validation      (§14: typed commands only)
//!   -> capability lookup      (§6: capabilities are authority)
//!   -> tenant policy          (§7: Allow / Deny / Unknown)
//!   -> kernel authorization   (state, boundary, subject scope)
//!   -> transaction            (expected-revision commits, §9)
//!   -> receipt                (§34: hash-chained)
//! ```
//!
//! No stage may be bypassed, by any client, automation, or admin
//! (§24, §29). `Unknown` at any stage means no mutation.

use crate::capability::{
    Capability, CapabilityGrant, CapabilityRequest, MembershipState, ObjectScope, SubjectScope,
};
use crate::command::{object_type_for_action, Command, Request};
use crate::content::{content_revision_id, ContentDocument, ContentRevision, PublicationState};
use crate::domain::{
    Assignment, AssignmentState, Dependency, Milestone, MilestoneState, WorkOrder, WorkOrderState,
};
use crate::events::{
    expand, Event, Place, Reservation, ReservationState, Schedule, ScheduleOccurrence,
};
use crate::forms::{
    file_access_permitted, form_revision_id, validate_answers, AnswerValue, FileAccessGrant,
    FileAttachment, FileGrantState, FileReference, FileVisibility, FormDefinition, FormRevision,
    ReviewDecision, Submission, SubmissionState,
};
use crate::id::{
    AssignmentId, ContentDocumentId, DependencyId, EventId, FileReferenceId,
    FormDefinitionId, InventoryObservationId, MembershipId, MessageId, MilestoneId,
    NotificationPreferenceId, OccurrenceId, OrganizationId, OutboxEntryId, PersonId, PlaceId,
    ProjectId, ReservationId, ResourceCommitmentId, ResourceId, ResourceNeedId, ResourceOfferId,
    Revision, RoleId, ScheduleId, SubmissionId, TenantId, WorkOrderId,
};
use crate::identity::AuthenticatedPrincipal;
use crate::messaging::{
    delivery_decision, Message, NotificationPreference, OutboxEntry, OutboxState,
    SuppressionDecision, SuppressionReason,
};
use crate::policy::PolicyOutcome;
use crate::receipt::{Receipt, ReceiptDraft, ReceiptEvent};
use crate::resources::{
    CommitmentState, InventoryObservation, Resource, ResourceCommitment, ResourceNeed,
    ResourceOffer,
};
use crate::store::{Repository, StoreError};
use crate::sync::{SyncEntityKind, SyncRecord, SyncState};
use crate::tenant::{RoleDefinition, Tenant};
use crate::verdict::{
    BoundaryViolation, DenyReason, ExecutionOutcome, ReadOutcome, RevisionConflict, UnknownReason,
};
use organelle_manifest::MutationClass;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    /// The storage adapter cannot fence queries by tenant (ST-02).
    UnfencedStorage,
    /// The storage adapter does not enforce expected revisions.
    RevisionsNotChecked,
    /// Bootstrap grants could not be recorded.
    StoreUnavailable(String),
}

/// A failed read precondition, before any payload exists: the
/// failure half of a [`ReadOutcome`], kept separate so it can
/// be re-typed to whatever payload the question would have
/// granted. Reads never produce a boundary violation at this
/// stage — no entity has been named yet.
enum ReadDeny {
    Denied(DenyReason),
    Unknown(UnknownReason),
}

impl ReadDeny {
    fn into_outcome<T>(self) -> ReadOutcome<T> {
        match self {
            ReadDeny::Denied(r) => ReadOutcome::Denied(r),
            ReadDeny::Unknown(r) => ReadOutcome::Unknown(r),
        }
    }
}

/// Where an entity named by (kind, id) lives, relative to a
/// tenant context — the §3 distinction the sync commands and
/// the posture question are answered from: present here,
/// present under another boundary (a violation to touch), or
/// present nowhere (an ordinary not-found).
enum EntityPresence {
    Here,
    Elsewhere(TenantId),
    Nowhere,
}

pub struct Kernel<S: Repository> {
    store: S,
}

impl<S: Repository> Kernel<S> {
    /// Bind a store. The adapter's advertised capabilities are
    /// checked first: an adapter that cannot provide a kernel
    /// invariant cannot bind (§9, ST-02). Deployment bootstrap
    /// grants (e.g. a platform operator's `tenant.create`) are
    /// recorded here — deployment is the only source of grants
    /// outside authorised commands.
    pub fn bind(store: S, bootstrap_grants: Vec<CapabilityGrant>) -> Result<Self, BindError> {
        let caps = store.capabilities();
        if !caps.tenant_fenced {
            return Err(BindError::UnfencedStorage);
        }
        if !caps.revision_checked_commits {
            return Err(BindError::RevisionsNotChecked);
        }
        let mut kernel = Self { store };
        for grant in bootstrap_grants {
            kernel
                .store
                .add_grant(grant)
                .map_err(|e| BindError::StoreUnavailable(format!("{e:?}")))?;
        }
        Ok(kernel)
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn receipts(&self) -> Result<Vec<Receipt>, StoreError> {
        self.store.receipts()
    }

    /// Export one tenant's receipts, in chain order. The chain is
    /// global to the store (tenants interleave by sequence); an
    /// export is the tenant's subsequence of it, verifiable
    /// against the full chain with
    /// `receipt::verify_tenant_export`. Export is a read: it
    /// appends nothing and mutates nothing.
    pub fn export_receipts(&self, tenant: &TenantId) -> Result<Vec<Receipt>, StoreError> {
        Ok(self
            .store
            .receipts()?
            .into_iter()
            .filter(|r| &r.tenant == tenant)
            .collect())
    }

    /// Resolve the tenant + principal preconditions shared by
    /// the read questions below. Reads receipt nothing, so a
    /// failure here is returned, not chained — but the verdicts
    /// are the same typed ones the mutation pipeline produces.
    fn read_context(
        &self,
        tenant: &TenantId,
        principal: Option<&AuthenticatedPrincipal>,
    ) -> Result<AuthenticatedPrincipal, ReadDeny> {
        match self.store.get_tenant(tenant) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(ReadDeny::Denied(DenyReason::UnknownTenant)),
            Err(e) => {
                return Err(ReadDeny::Unknown(UnknownReason::StoreUnavailable(format!(
                    "{e:?}"
                ))))
            }
        }
        let principal = match principal {
            None => return Err(ReadDeny::Denied(DenyReason::Unauthenticated)),
            Some(p) => p.clone(),
        };
        if let Some(bound) = &principal.bound_tenant {
            if bound != tenant {
                return Err(ReadDeny::Denied(DenyReason::PrincipalBoundElsewhere));
            }
        }
        Ok(principal)
    }

    /// The file-access question (Phase 5, ST-04): may this
    /// principal use this private file reference?
    ///
    /// Answered from ownership and the grant record alone —
    /// there is no URL to fetch, no public-read path, and no
    /// ambient authority in the API: a client holding only the
    /// reference's *id* holds nothing usable. Fail-closed
    /// throughout: an unreadable grant record is `Unknown`,
    /// and `Unknown` grants nothing (§23). The storage adapter
    /// serves bytes, if at all, only behind a `Granted` here.
    pub fn file_access(
        &self,
        tenant: &TenantId,
        file: &FileReferenceId,
        principal: Option<&AuthenticatedPrincipal>,
    ) -> ReadOutcome<FileReference> {
        let principal = match self.read_context(tenant, principal) {
            Ok(p) => p,
            Err(e) => return e.into_outcome(),
        };
        let reference = match self.store.get_file_reference(tenant, file) {
            Ok(Some(r)) => r,
            Ok(None) => match self.store.locate_file_reference(file) {
                Ok(Some(other)) => {
                    return ReadOutcome::BoundaryViolation(BoundaryViolation {
                        entity: format!("file {file}"),
                        entity_tenant: other,
                        context_tenant: tenant.clone(),
                    })
                }
                Ok(None) => {
                    return ReadOutcome::Denied(DenyReason::NotFound {
                        entity: format!("file {file}"),
                    })
                }
                Err(e) => {
                    return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
                }
            },
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        let grants = match self.store.grants_for_file(tenant, file) {
            Ok(g) => g,
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        if file_access_permitted(&reference, &grants, &principal.person_id) {
            ReadOutcome::Granted(reference)
        } else {
            ReadOutcome::Denied(DenyReason::FileAccessDenied {
                entity: format!("file {file}"),
            })
        }
    }

    /// The submission-privacy question (Phase 5): may this
    /// principal read this submission's answers?
    ///
    /// Exactly two yeses exist: the submitter, and a principal
    /// holding the tenant's `submission.review` capability (a
    /// reviewer reads what they may review). Everyone else —
    /// authenticated, capable in other respects, a fellow
    /// member of the same tenant — receives a typed
    /// `MissingCapability` denial. Not an empty result: "you
    /// may not see this" and "there is nothing to see" are
    /// different facts, and conflating them is how private
    /// answers leak through list endpoints.
    ///
    /// The capability predicate here is read-shaped, unlike
    /// `Capability::permits`: a ReadOnly review capability
    /// authorises this read while never authorising the
    /// `ReviewSubmission` mutation, which the pipeline's own
    /// `permits` check continues to refuse it.
    pub fn submission_answers(
        &self,
        tenant: &TenantId,
        submission: &SubmissionId,
        principal: Option<&AuthenticatedPrincipal>,
        now: i64,
    ) -> ReadOutcome<Submission> {
        let principal = match self.read_context(tenant, principal) {
            Ok(p) => p,
            Err(e) => return e.into_outcome(),
        };
        let entity = match self.store.get_submission(tenant, submission) {
            Ok(Some(s)) => s,
            Ok(None) => match self.store.locate_submission(submission) {
                Ok(Some(other)) => {
                    return ReadOutcome::BoundaryViolation(BoundaryViolation {
                        entity: format!("submission {submission}"),
                        entity_tenant: other,
                        context_tenant: tenant.clone(),
                    })
                }
                Ok(None) => {
                    return ReadOutcome::Denied(DenyReason::NotFound {
                        entity: format!("submission {submission}"),
                    })
                }
                Err(e) => {
                    return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
                }
            },
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        if principal.person_id == entity.submitted_by {
            return ReadOutcome::Granted(entity);
        }
        let effective = match self.effective_capabilities(tenant, &principal.person_id) {
            Ok(c) => c,
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        let permitted = effective.iter().any(|c| {
            c.action == "submission.review"
                && c.object_type == "Submission"
                && c.tenant_scope == *tenant
                && c.expiry.is_none_or(|e| now < e)
                && match &c.object_scope {
                    ObjectScope::Any => true,
                    ObjectScope::Specific(id) => id == submission.as_str(),
                }
                && match &c.subject_scope {
                    SubjectScope::Any => true,
                    // SelfOnly reaches only the principal's own
                    // submissions — and the submitter case
                    // returned above, so here it permits nothing.
                    SubjectScope::SelfOnly => false,
                    SubjectScope::SpecificPerson(p) => principal.person_id == *p,
                }
        });
        if permitted {
            ReadOutcome::Granted(entity)
        } else {
            ReadOutcome::Denied(DenyReason::MissingCapability {
                action: "submission.review".to_string(),
            })
        }
    }

    /// The message-privacy question (Phase 6): may this
    /// principal read this message's content?
    ///
    /// Exactly three yeses exist: the sender, a named
    /// recipient, and a principal holding the tenant's
    /// `message.moderate` capability (a moderator reads what
    /// they may moderate). Everyone else — authenticated,
    /// capable in other respects, a fellow member of the same
    /// tenant — receives a typed `MissingCapability` denial.
    /// Not an empty result: "you may not see this" and "there
    /// is nothing to see" are different facts (the Phase 5
    /// rule, applied to content people wrote to each other).
    ///
    /// The capability predicate is read-shaped, as in
    /// `submission_answers`: a ReadOnly moderation capability
    /// authorises this read; no command requires
    /// `message.moderate`, so the mutation-shaped `permits`
    /// never sees it.
    pub fn message_content(
        &self,
        tenant: &TenantId,
        message: &MessageId,
        principal: Option<&AuthenticatedPrincipal>,
        now: i64,
    ) -> ReadOutcome<Message> {
        let principal = match self.read_context(tenant, principal) {
            Ok(p) => p,
            Err(e) => return e.into_outcome(),
        };
        let entity = match self.store.get_message(tenant, message) {
            Ok(Some(m)) => m,
            Ok(None) => match self.store.locate_message(message) {
                Ok(Some(other)) => {
                    return ReadOutcome::BoundaryViolation(BoundaryViolation {
                        entity: format!("message {message}"),
                        entity_tenant: other,
                        context_tenant: tenant.clone(),
                    })
                }
                Ok(None) => {
                    return ReadOutcome::Denied(DenyReason::NotFound {
                        entity: format!("message {message}"),
                    })
                }
                Err(e) => {
                    return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
                }
            },
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        if principal.person_id == entity.sender || entity.recipients.contains(&principal.person_id)
        {
            return ReadOutcome::Granted(entity);
        }
        let effective = match self.effective_capabilities(tenant, &principal.person_id) {
            Ok(c) => c,
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        let permitted = effective.iter().any(|c| {
            c.action == "message.moderate"
                && c.object_type == "Message"
                && c.tenant_scope == *tenant
                && c.expiry.is_none_or(|e| now < e)
                && match &c.object_scope {
                    ObjectScope::Any => true,
                    ObjectScope::Specific(id) => id == message.as_str(),
                }
                && match &c.subject_scope {
                    SubjectScope::Any => true,
                    // SelfOnly reaches only the principal's own
                    // messages — and the participant cases
                    // returned above, so here it permits nothing.
                    SubjectScope::SelfOnly => false,
                    SubjectScope::SpecificPerson(p) => principal.person_id == *p,
                }
        });
        if permitted {
            ReadOutcome::Granted(entity)
        } else {
            ReadOutcome::Denied(DenyReason::MissingCapability {
                action: "message.moderate".to_string(),
            })
        }
    }

    /// The published-content question (Phase 7): what body do
    /// readers see for this document?
    ///
    /// Answered from the publish pointer alone. While the
    /// document stands Published, the answer is exactly the
    /// [`ContentRevision`] the pointer names — a later revision
    /// an editor has already minted is *not* the answer, and
    /// no read path reaches it through this question. While the
    /// document is a Draft or Withdrawn, the answer is a typed
    /// `InvalidState` denial: "not published" is a fact about
    /// the document, stated as one — never an empty result a
    /// client could mistake for a missing document, and never
    /// the draft body leaking through the reader's door.
    ///
    /// Any authenticated principal of the tenant may ask:
    /// publication is the act that makes content the tenant's
    /// to read. (A deployment that wants a narrower readership
    /// models it as a separate tenant or a private document
    /// read through the draft question — publication here
    /// means what it says.)
    pub fn published_content(
        &self,
        tenant: &TenantId,
        document: &ContentDocumentId,
        principal: Option<&AuthenticatedPrincipal>,
    ) -> ReadOutcome<ContentRevision> {
        if let Err(e) = self.read_context(tenant, principal) {
            return e.into_outcome();
        }
        let doc = match self.store.get_document(tenant, document) {
            Ok(Some(d)) => d,
            Ok(None) => match self.store.locate_document(document) {
                Ok(Some(other)) => {
                    return ReadOutcome::BoundaryViolation(BoundaryViolation {
                        entity: format!("document {document}"),
                        entity_tenant: other,
                        context_tenant: tenant.clone(),
                    })
                }
                Ok(None) => {
                    return ReadOutcome::Denied(DenyReason::NotFound {
                        entity: format!("document {document}"),
                    })
                }
                Err(e) => {
                    return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
                }
            },
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        let published = match doc.state {
            PublicationState::Published => match doc.published_revision {
                Some(n) => n,
                // A Published document with no pointer is a
                // store inconsistency, not a client error:
                // Unknown, and Unknown grants nothing (§23).
                None => {
                    return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!(
                        "document {document} is Published with no publish pointer"
                    )))
                }
            },
            PublicationState::Draft => {
                return ReadOutcome::Denied(DenyReason::InvalidState {
                    entity: format!("document {document}"),
                    detail: "document is a draft; nothing is published".to_string(),
                })
            }
            PublicationState::Withdrawn => {
                return ReadOutcome::Denied(DenyReason::InvalidState {
                    entity: format!("document {document}"),
                    detail: "document is withdrawn; its last-published revision is \
                             history, not current content"
                        .to_string(),
                })
            }
        };
        match self
            .store
            .get_content_revision(tenant, &content_revision_id(document, published))
        {
            Ok(Some(r)) => ReadOutcome::Granted(r),
            Ok(None) => ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!(
                "document {document} published revision {published} missing"
            ))),
            Err(e) => ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}"))),
        }
    }

    /// The draft-content question (Phase 7): may this principal
    /// read this document's *current* body — the latest minted
    /// revision, published or not?
    ///
    /// Exactly two yeses exist: the author, and a principal
    /// holding the tenant's `content.review` capability (a
    /// reviewer reads what they may review and publish).
    /// Everyone else — authenticated, capable in other
    /// respects, a fellow member of the same tenant — receives
    /// a typed `MissingCapability` denial. Not an empty result:
    /// "you may not see this draft" and "there is nothing to
    /// see" are different facts, and conflating them is how
    /// unpublished content leaks through list endpoints (the
    /// Phase 5 rule, applied to content).
    ///
    /// The capability predicate is read-shaped, as in
    /// `message_content`: a ReadOnly review capability
    /// authorises this read; no command requires
    /// `content.review`, so the mutation-shaped `permits`
    /// never sees it.
    pub fn document_content(
        &self,
        tenant: &TenantId,
        document: &ContentDocumentId,
        principal: Option<&AuthenticatedPrincipal>,
        now: i64,
    ) -> ReadOutcome<(ContentDocument, ContentRevision)> {
        let principal = match self.read_context(tenant, principal) {
            Ok(p) => p,
            Err(e) => return e.into_outcome(),
        };
        let doc = match self.store.get_document(tenant, document) {
            Ok(Some(d)) => d,
            Ok(None) => match self.store.locate_document(document) {
                Ok(Some(other)) => {
                    return ReadOutcome::BoundaryViolation(BoundaryViolation {
                        entity: format!("document {document}"),
                        entity_tenant: other,
                        context_tenant: tenant.clone(),
                    })
                }
                Ok(None) => {
                    return ReadOutcome::Denied(DenyReason::NotFound {
                        entity: format!("document {document}"),
                    })
                }
                Err(e) => {
                    return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
                }
            },
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        if principal.person_id != doc.author {
            let effective = match self.effective_capabilities(tenant, &principal.person_id) {
                Ok(c) => c,
                Err(e) => {
                    return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
                }
            };
            let permitted = effective.iter().any(|c| {
                c.action == "content.review"
                    && c.object_type == "ContentDocument"
                    && c.tenant_scope == *tenant
                    && c.expiry.is_none_or(|e| now < e)
                    && match &c.object_scope {
                        ObjectScope::Any => true,
                        ObjectScope::Specific(id) => id == document.as_str(),
                    }
                    && match &c.subject_scope {
                        SubjectScope::Any => true,
                        // SelfOnly reaches only the principal's
                        // own documents — and the author case
                        // returned above, so here it permits
                        // nothing.
                        SubjectScope::SelfOnly => false,
                        SubjectScope::SpecificPerson(p) => principal.person_id == *p,
                    }
            });
            if !permitted {
                return ReadOutcome::Denied(DenyReason::MissingCapability {
                    action: "content.review".to_string(),
                });
            }
        }
        match self
            .store
            .get_content_revision(tenant, &content_revision_id(document, doc.current_revision))
        {
            Ok(Some(r)) => ReadOutcome::Granted((doc, r)),
            Ok(None) => ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!(
                "document {document} current revision {} missing",
                doc.current_revision
            ))),
            Err(e) => ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}"))),
        }
    }

    /// Where an entity named by (kind, id) lives relative to
    /// `tenant`: the fenced read first, the boundary-locating
    /// read only when the fenced read finds nothing — the
    /// same load discipline as the mutation arms (§3).
    fn entity_presence(
        &self,
        tenant: &TenantId,
        kind: SyncEntityKind,
        entity_id: &str,
    ) -> Result<EntityPresence, StoreError> {
        macro_rules! probe {
            ($id_ty:ty, $get:ident, $locate:ident) => {{
                let id = <$id_ty>::new(entity_id);
                match self.store.$get(tenant, &id)? {
                    Some(_) => EntityPresence::Here,
                    None => match self.store.$locate(&id)? {
                        Some(other) => EntityPresence::Elsewhere(other),
                        None => EntityPresence::Nowhere,
                    },
                }
            }};
        }
        Ok(match kind {
            SyncEntityKind::Person => probe!(PersonId, get_person, locate_person),
            SyncEntityKind::Organization => {
                probe!(OrganizationId, get_organization, locate_organization)
            }
            SyncEntityKind::Membership => probe!(MembershipId, get_membership, locate_membership),
            SyncEntityKind::Project => probe!(ProjectId, get_project, locate_project),
            SyncEntityKind::WorkOrder => probe!(WorkOrderId, get_work_order, locate_work_order),
            SyncEntityKind::Assignment => probe!(AssignmentId, get_assignment, locate_assignment),
            SyncEntityKind::Dependency => probe!(DependencyId, get_dependency, locate_dependency),
            SyncEntityKind::Milestone => probe!(MilestoneId, get_milestone, locate_milestone),
            SyncEntityKind::Place => probe!(PlaceId, get_place, locate_place),
            SyncEntityKind::Event => probe!(EventId, get_event, locate_event),
            SyncEntityKind::Schedule => probe!(ScheduleId, get_schedule, locate_schedule),
            SyncEntityKind::Occurrence => probe!(OccurrenceId, get_occurrence, locate_occurrence),
            SyncEntityKind::Reservation => {
                probe!(ReservationId, get_reservation, locate_reservation)
            }
            SyncEntityKind::Resource => probe!(ResourceId, get_resource, locate_resource),
            SyncEntityKind::ResourceNeed => probe!(ResourceNeedId, get_need, locate_need),
            SyncEntityKind::ResourceOffer => probe!(ResourceOfferId, get_offer, locate_offer),
            SyncEntityKind::ResourceCommitment => {
                probe!(ResourceCommitmentId, get_commitment, locate_commitment)
            }
            SyncEntityKind::InventoryObservation => {
                probe!(InventoryObservationId, get_observation, locate_observation)
            }
            SyncEntityKind::FormDefinition => probe!(FormDefinitionId, get_form, locate_form),
            SyncEntityKind::Submission => probe!(SubmissionId, get_submission, locate_submission),
            SyncEntityKind::FileReference => {
                probe!(FileReferenceId, get_file_reference, locate_file_reference)
            }
            SyncEntityKind::Message => probe!(MessageId, get_message, locate_message),
            SyncEntityKind::NotificationPreference => {
                probe!(NotificationPreferenceId, get_preference, locate_preference)
            }
            SyncEntityKind::OutboxEntry => {
                probe!(OutboxEntryId, get_outbox_entry, locate_outbox_entry)
            }
            SyncEntityKind::ContentDocument => {
                probe!(ContentDocumentId, get_document, locate_document)
            }
        })
    }

    /// The replication-posture question (Phase 9, §12): what
    /// is this entity's sync state?
    ///
    /// The authority rule is stated plainly because it is
    /// wider than the Phase 5–7 questions': posture is
    /// operational metadata — one of four states, no content —
    /// so any authenticated principal bound to the tenant may
    /// ask it about any entity in the tenant. What the answer
    /// never does is leak across the boundary: an entity under
    /// another tenant is a boundary violation, and one that
    /// exists nowhere is a typed not-found, exactly as the
    /// mutation arms treat them. An entity with no sync
    /// record answers `LocalOnly` — absence IS that state,
    /// not a gap the reader must default (§12).
    pub fn sync_state(
        &self,
        tenant: &TenantId,
        kind: SyncEntityKind,
        entity_id: &str,
        principal: Option<&AuthenticatedPrincipal>,
    ) -> ReadOutcome<SyncState> {
        if let Err(e) = self.read_context(tenant, principal) {
            return e.into_outcome();
        }
        let what = format!("{} {entity_id}", kind.name());
        match self.entity_presence(tenant, kind, entity_id) {
            Ok(EntityPresence::Here) => {}
            Ok(EntityPresence::Elsewhere(other)) => {
                return ReadOutcome::BoundaryViolation(BoundaryViolation {
                    entity: what,
                    entity_tenant: other,
                    context_tenant: tenant.clone(),
                })
            }
            Ok(EntityPresence::Nowhere) => {
                return ReadOutcome::Denied(DenyReason::NotFound { entity: what })
            }
            Err(e) => {
                return ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        }
        match self.store.get_sync_record(tenant, kind, entity_id) {
            Ok(Some(record)) => ReadOutcome::Granted(record.state),
            Ok(None) => ReadOutcome::Granted(SyncState::LocalOnly),
            Err(e) => ReadOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}"))),
        }
    }

    /// Execute one typed command through the pipeline.
    pub fn execute(&mut self, req: &Request, now: i64) -> ExecutionOutcome {
        if let Command::CreateTenant { .. } = &req.command {
            return self.execute_create_tenant(req, now);
        }
        // Stage 1 — tenant resolution (§3). Failures here are
        // pre-chain: no tenant exists to receipt under, and the
        // store must remain byte-identical (ST-01).
        let tenant_id = match &req.tenant {
            None => return ExecutionOutcome::Denied(DenyReason::MissingTenant),
            Some(t) => t.clone(),
        };
        if &tenant_id != req.command.tenant() {
            return ExecutionOutcome::Denied(DenyReason::AmbiguousTenant);
        }
        let tenant = match self.store.get_tenant(&tenant_id) {
            Ok(Some(t)) => t,
            Ok(None) => return ExecutionOutcome::Denied(DenyReason::UnknownTenant),
            Err(e) => {
                return ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        // Stage 2 — authentication (§5).
        let principal = match &req.principal {
            None => {
                return self.deny_receipted(
                    &tenant_id,
                    None,
                    &req.command,
                    DenyReason::Unauthenticated,
                    now,
                )
            }
            Some(p) => p.clone(),
        };
        if let Some(bound) = &principal.bound_tenant {
            if bound != &tenant_id {
                return self.deny_receipted(
                    &tenant_id,
                    Some(&principal),
                    &req.command,
                    DenyReason::PrincipalBoundElsewhere,
                    now,
                );
            }
        }
        // Stage 3 — schema validation (§14).
        if let Err(detail) = req.command.validate() {
            return self.deny_receipted(
                &tenant_id,
                Some(&principal),
                &req.command,
                DenyReason::SchemaInvalid(detail),
                now,
            );
        }
        // Stage 4 — capability lookup (§6).
        let effective = match self.effective_capabilities(&tenant_id, &principal.person_id) {
            Ok(c) => c,
            Err(e) => {
                return ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        let required = req.command.required_capability();
        let object_id = command_object_id(&req.command);
        let stage_a_request = CapabilityRequest {
            action: required.action,
            object_type: required.object_type,
            object_id: Some(object_id.as_str()),
            subject: command_carried_subject(&req.command),
            tenant: &tenant_id,
            principal: &principal.person_id,
            now,
        };
        let candidates: Vec<&Capability> = effective
            .iter()
            .filter(|c| c.permits(&stage_a_request))
            .collect();
        if candidates.is_empty() {
            return self.deny_receipted(
                &tenant_id,
                Some(&principal),
                &req.command,
                DenyReason::MissingCapability {
                    action: required.action.to_string(),
                },
                now,
            );
        }
        // Stage 5 — tenant policy (§7).
        let mut resolvable: BTreeSet<String> = crate::command::KNOWN_ACTIONS
            .iter()
            .map(|(a, _)| a.to_string())
            .collect();
        for def in &tenant.configuration.role_definitions {
            for a in &def.capability_actions {
                resolvable.insert(a.clone());
            }
        }
        match tenant
            .configuration
            .policy
            .evaluate(required.action, &resolvable)
        {
            PolicyOutcome::Deny(detail) => {
                return self.deny_receipted(
                    &tenant_id,
                    Some(&principal),
                    &req.command,
                    DenyReason::PolicyDenied(detail),
                    now,
                )
            }
            PolicyOutcome::Unknown(detail) => {
                return ExecutionOutcome::Unknown(UnknownReason::PolicyUnresolvable(detail))
            }
            PolicyOutcome::Pass => {}
        }
        for extra in tenant
            .configuration
            .policy
            .additional_requirements_for(required.action)
        {
            let met = effective.iter().any(|c| {
                c.action == *extra
                    && c.tenant_scope == tenant_id
                    && c.mutation_class != MutationClass::ReadOnly
                    && c.expiry.is_none_or(|e| now < e)
            });
            if !met {
                return self.deny_receipted(
                    &tenant_id,
                    Some(&principal),
                    &req.command,
                    DenyReason::PolicyRequirementUnmet {
                        action: extra.clone(),
                    },
                    now,
                );
            }
        }
        // Stages 6–8 — kernel authorization over state, transaction,
        // receipt. Per command.
        self.execute_authorized(req, &principal, &tenant_id, &candidates, now)
    }

    /// `CreateTenant` has its own resolution path: the tenant does
    /// not exist yet, so resolution checks the *request* context
    /// against the command, and capability is checked against
    /// deployment bootstrap grants keyed by the new tenant id.
    fn execute_create_tenant(&mut self, req: &Request, now: i64) -> ExecutionOutcome {
        let (tenant_id, configuration, founder) = match &req.command {
            Command::CreateTenant {
                tenant,
                configuration,
                founder,
            } => (tenant.clone(), configuration.clone(), founder.clone()),
            _ => unreachable!("guarded by caller"),
        };
        match &req.tenant {
            None => return ExecutionOutcome::Denied(DenyReason::MissingTenant),
            Some(t) if *t != tenant_id => {
                return ExecutionOutcome::Denied(DenyReason::AmbiguousTenant)
            }
            _ => {}
        }
        let principal = match &req.principal {
            None => return ExecutionOutcome::Denied(DenyReason::Unauthenticated),
            Some(p) => p.clone(),
        };
        if let Some(bound) = &principal.bound_tenant {
            if bound != &tenant_id {
                return ExecutionOutcome::Denied(DenyReason::PrincipalBoundElsewhere);
            }
        }
        if let Err(detail) = req.command.validate() {
            return ExecutionOutcome::Denied(DenyReason::SchemaInvalid(detail));
        }
        let grants = match self.store.grants_for(&tenant_id, &principal.person_id) {
            Ok(g) => g,
            Err(e) => {
                return ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        };
        let cap_req = CapabilityRequest {
            action: "tenant.create",
            object_type: "Tenant",
            object_id: Some(tenant_id.as_str()),
            subject: None,
            tenant: &tenant_id,
            principal: &principal.person_id,
            now,
        };
        if !grants.iter().any(|g| g.capability.permits(&cap_req)) {
            return ExecutionOutcome::Denied(DenyReason::MissingCapability {
                action: "tenant.create".to_string(),
            });
        }
        match self.store.get_tenant(&tenant_id) {
            Ok(Some(_)) => {
                return ExecutionOutcome::Denied(DenyReason::AlreadyExists {
                    entity: format!("tenant {tenant_id}"),
                })
            }
            Ok(None) => {}
            Err(e) => {
                return ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
            }
        }
        let admin_def = match configuration.role_definition(&configuration.admin_role) {
            Some(d) => d.clone(),
            None => {
                return ExecutionOutcome::Denied(DenyReason::Configuration(format!(
                    "admin_role {} not defined",
                    configuration.admin_role
                )))
            }
        };
        // Transaction: tenant, materialised roles, founder grant.
        let tenant = Tenant {
            id: tenant_id.clone(),
            revision: Revision::initial(),
            configuration: (*configuration).clone(),
        };
        if let Err(e) = self.store.commit_tenant(None, tenant) {
            return self.map_store_error(e, "tenant");
        }
        for def in &configuration.role_definitions {
            let role = materialise_role(&tenant_id, def);
            if let Err(e) = self.store.commit_role(None, role) {
                return self.map_store_error(e, "role");
            }
        }
        let admin_role = materialise_role(&tenant_id, &admin_def);
        for capability in admin_role.capabilities {
            let grant = CapabilityGrant {
                tenant: tenant_id.clone(),
                person: founder.clone(),
                capability,
                granted_by: "tenant-bootstrap".to_string(),
            };
            if let Err(e) = self.store.add_grant(grant) {
                return self.map_store_error(e, "grant");
            }
        }
        match self.append_receipt(ReceiptDraft {
            event: ReceiptEvent::TenantCreated,
            tenant: tenant_id.clone(),
            actor: principal.person_id.clone(),
            action: "tenant.create".to_string(),
            entity: tenant_id.to_string(),
            revision: 1,
            timestamp: now,
            detail: format!("founder={} name={}", founder, configuration.display_name),
        }) {
            Ok(r) => ExecutionOutcome::Executed(r),
            Err(e) => ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}"))),
        }
    }

    /// Stages 6–8 for commands against an existing tenant.
    fn execute_authorized(
        &mut self,
        req: &Request,
        principal: &AuthenticatedPrincipal,
        tenant_id: &TenantId,
        candidates: &[&Capability],
        now: i64,
    ) -> ExecutionOutcome {
        let cmd = &req.command;
        macro_rules! load {
            ($get:expr, $locate:expr, $what:expr) => {
                match $get {
                    Ok(Some(e)) => e,
                    Ok(None) => match $locate {
                        Ok(Some(other)) => {
                            return ExecutionOutcome::BoundaryViolation(BoundaryViolation {
                                entity: $what.to_string(),
                                entity_tenant: other,
                                context_tenant: tenant_id.clone(),
                            })
                        }
                        Ok(None) => {
                            return self.deny_receipted(
                                tenant_id,
                                Some(principal),
                                cmd,
                                DenyReason::NotFound {
                                    entity: $what.to_string(),
                                },
                                now,
                            )
                        }
                        Err(e) => return self.unknown_store(e),
                    },
                    Err(e) => return self.unknown_store(e),
                }
            };
        }
        macro_rules! subject_check {
            ($subject:expr) => {
                if !subject_permitted(candidates, cmd, tenant_id, principal, $subject, now) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::MissingCapability {
                            action: cmd.required_capability().action.to_string(),
                        },
                        now,
                    );
                }
            };
        }

        match cmd {
            Command::CreatePerson {
                person,
                display_name,
                ..
            } => {
                if let Ok(Some(_)) = self.store.get_person(tenant_id, person) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("person {person}"),
                        },
                        now,
                    );
                }
                let entity = crate::identity::Person {
                    id: person.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    display_name: display_name.clone(),
                };
                if let Err(e) = self.store.commit_person(None, entity) {
                    return self.map_store_error(e, "person");
                }
                self.executed(
                    ReceiptEvent::PersonCreated,
                    tenant_id,
                    principal,
                    cmd,
                    person.as_str(),
                    1,
                    now,
                    "",
                )
            }
            Command::CreateOrganization {
                organization, name, ..
            } => {
                if let Ok(Some(_)) = self.store.get_organization(tenant_id, organization) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("organization {organization}"),
                        },
                        now,
                    );
                }
                let entity = crate::domain::Organization {
                    id: organization.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    name: name.clone(),
                };
                if let Err(e) = self.store.commit_organization(None, entity) {
                    return self.map_store_error(e, "organization");
                }
                self.executed(
                    ReceiptEvent::OrganizationCreated,
                    tenant_id,
                    principal,
                    cmd,
                    organization.as_str(),
                    1,
                    now,
                    "",
                )
            }
            Command::GrantMembership {
                membership,
                person,
                organization,
                ..
            } => {
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, person),
                    self.store.locate_person(person),
                    format!("person {person}")
                );
                let _o: crate::domain::Organization = load!(
                    self.store.get_organization(tenant_id, organization),
                    self.store.locate_organization(organization),
                    format!("organization {organization}")
                );
                if let Ok(Some(_)) = self.store.get_membership(tenant_id, membership) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("membership {membership}"),
                        },
                        now,
                    );
                }
                let entity = crate::capability::Membership {
                    id: membership.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    person: person.clone(),
                    organization: organization.clone(),
                    roles: Vec::new(),
                    state: MembershipState::Active,
                };
                if let Err(e) = self.store.commit_membership(None, entity) {
                    return self.map_store_error(e, "membership");
                }
                self.executed(
                    ReceiptEvent::MembershipGranted,
                    tenant_id,
                    principal,
                    cmd,
                    membership.as_str(),
                    1,
                    now,
                    &format!("person={person} organization={organization}"),
                )
            }
            Command::AssignRole {
                membership,
                role,
                expected_revision,
                ..
            } => {
                let mut m: crate::capability::Membership = load!(
                    self.store.get_membership(tenant_id, membership),
                    self.store.locate_membership(membership),
                    format!("membership {membership}")
                );
                subject_check!(Some(&m.person));
                match self.store.get_role_by_name(tenant_id, role) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        return self.deny_receipted(
                            tenant_id,
                            Some(principal),
                            cmd,
                            DenyReason::NotFound {
                                entity: format!("role {role}"),
                            },
                            now,
                        )
                    }
                    Err(e) => return self.unknown_store(e),
                }
                if m.roles.contains(role) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("membership {membership}"),
                            detail: format!("role {role} already assigned"),
                        },
                        now,
                    );
                }
                if m.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("membership {membership}"),
                        expected: expected_revision.0,
                        actual: m.revision.0,
                    });
                }
                m.roles.push(role.clone());
                m.revision = m.revision.next();
                let new_rev = m.revision.0;
                if let Err(e) = self.store.commit_membership(Some(*expected_revision), m) {
                    return self.map_store_error(e, "membership");
                }
                self.executed(
                    ReceiptEvent::RoleGranted,
                    tenant_id,
                    principal,
                    cmd,
                    membership.as_str(),
                    new_rev,
                    now,
                    &format!("role={role}"),
                )
            }
            Command::CreateProject {
                project,
                organization,
                name,
                ..
            } => {
                let _o: crate::domain::Organization = load!(
                    self.store.get_organization(tenant_id, organization),
                    self.store.locate_organization(organization),
                    format!("organization {organization}")
                );
                if let Ok(Some(_)) = self.store.get_project(tenant_id, project) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("project {project}"),
                        },
                        now,
                    );
                }
                let entity = crate::domain::Project {
                    id: project.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    organization: organization.clone(),
                    name: name.clone(),
                };
                if let Err(e) = self.store.commit_project(None, entity) {
                    return self.map_store_error(e, "project");
                }
                self.executed(
                    ReceiptEvent::ProjectCreated,
                    tenant_id,
                    principal,
                    cmd,
                    project.as_str(),
                    1,
                    now,
                    "",
                )
            }
            Command::CreateWorkOrder {
                work_order,
                project,
                title,
                ..
            } => {
                let _p: crate::domain::Project = load!(
                    self.store.get_project(tenant_id, project),
                    self.store.locate_project(project),
                    format!("project {project}")
                );
                if let Ok(Some(_)) = self.store.get_work_order(tenant_id, work_order) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("work order {work_order}"),
                        },
                        now,
                    );
                }
                let entity = WorkOrder {
                    id: work_order.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    project: project.clone(),
                    title: title.clone(),
                    state: WorkOrderState::Open,
                };
                if let Err(e) = self.store.commit_work_order(None, entity) {
                    return self.map_store_error(e, "work order");
                }
                self.executed(
                    ReceiptEvent::WorkOrderCreated,
                    tenant_id,
                    principal,
                    cmd,
                    work_order.as_str(),
                    1,
                    now,
                    "",
                )
            }
            Command::AssignWorkOrder {
                assignment,
                work_order,
                assignee,
                ..
            } => {
                let mut wo: WorkOrder = load!(
                    self.store.get_work_order(tenant_id, work_order),
                    self.store.locate_work_order(work_order),
                    format!("work order {work_order}")
                );
                let _a: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, assignee),
                    self.store.locate_person(assignee),
                    format!("person {assignee}")
                );
                if wo.state != WorkOrderState::Open {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("work order {work_order}"),
                            detail: format!("state {:?} is not Open", wo.state),
                        },
                        now,
                    );
                }
                if let Ok(Some(_)) = self.store.get_assignment(tenant_id, assignment) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("assignment {assignment}"),
                        },
                        now,
                    );
                }
                let entity = Assignment {
                    id: assignment.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    work_order: work_order.clone(),
                    assignee: assignee.clone(),
                    state: AssignmentState::Offered,
                    resolution_note: None,
                };
                if let Err(e) = self.store.commit_assignment(None, entity) {
                    return self.map_store_error(e, "assignment");
                }
                let wo_rev = wo.revision;
                wo.state = WorkOrderState::Assigned;
                wo.revision = wo.revision.next();
                if let Err(e) = self.store.commit_work_order(Some(wo_rev), wo) {
                    return self.map_store_error(e, "work order");
                }
                self.executed(
                    ReceiptEvent::AssignmentCreated,
                    tenant_id,
                    principal,
                    cmd,
                    assignment.as_str(),
                    1,
                    now,
                    &format!("work_order={work_order} assignee={assignee}"),
                )
            }
            Command::AcceptAssignment {
                assignment,
                expected_revision,
                ..
            } => {
                let mut a: Assignment = load!(
                    self.store.get_assignment(tenant_id, assignment),
                    self.store.locate_assignment(assignment),
                    format!("assignment {assignment}")
                );
                subject_check!(Some(&a.assignee));
                if a.state != AssignmentState::Offered {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("assignment {assignment}"),
                            detail: format!("state {:?} is not Offered", a.state),
                        },
                        now,
                    );
                }
                if a.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("assignment {assignment}"),
                        expected: expected_revision.0,
                        actual: a.revision.0,
                    });
                }
                a.state = AssignmentState::Accepted;
                a.revision = a.revision.next();
                let new_rev = a.revision.0;
                if let Err(e) = self.store.commit_assignment(Some(*expected_revision), a) {
                    return self.map_store_error(e, "assignment");
                }
                self.executed(
                    ReceiptEvent::AssignmentAccepted,
                    tenant_id,
                    principal,
                    cmd,
                    assignment.as_str(),
                    new_rev,
                    now,
                    "",
                )
            }
            Command::DeclineAssignment {
                assignment,
                expected_revision,
                reason,
                ..
            } => {
                let mut a: Assignment = load!(
                    self.store.get_assignment(tenant_id, assignment),
                    self.store.locate_assignment(assignment),
                    format!("assignment {assignment}")
                );
                subject_check!(Some(&a.assignee));
                if a.state != AssignmentState::Offered {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("assignment {assignment}"),
                            detail: format!("state {:?} is not Offered", a.state),
                        },
                        now,
                    );
                }
                if a.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("assignment {assignment}"),
                        expected: expected_revision.0,
                        actual: a.revision.0,
                    });
                }
                // Declining releases the work (the source's
                // suspension semantics, autopsy row 8, applied to
                // the assignment itself): the work order returns
                // to Open and may be offered to someone else.
                let mut wo: WorkOrder = load!(
                    self.store.get_work_order(tenant_id, &a.work_order),
                    self.store.locate_work_order(&a.work_order),
                    format!("work order {}", a.work_order)
                );
                let a_rev = a.revision;
                a.state = AssignmentState::Declined;
                a.resolution_note = Some(reason.clone());
                a.revision = a.revision.next();
                let new_rev = a.revision.0;
                if let Err(e) = self.store.commit_assignment(Some(a_rev), a) {
                    return self.map_store_error(e, "assignment");
                }
                if wo.state == WorkOrderState::Assigned {
                    let wo_rev = wo.revision;
                    wo.state = WorkOrderState::Open;
                    wo.revision = wo.revision.next();
                    if let Err(e) = self.store.commit_work_order(Some(wo_rev), wo) {
                        return self.map_store_error(e, "work order");
                    }
                }
                self.executed(
                    ReceiptEvent::AssignmentDeclined,
                    tenant_id,
                    principal,
                    cmd,
                    assignment.as_str(),
                    new_rev,
                    now,
                    &format!("reason={reason}"),
                )
            }
            Command::CompleteWorkOrder {
                work_order,
                assignment,
                expected_revision,
                ..
            } => {
                let mut wo: WorkOrder = load!(
                    self.store.get_work_order(tenant_id, work_order),
                    self.store.locate_work_order(work_order),
                    format!("work order {work_order}")
                );
                let mut a: Assignment = load!(
                    self.store.get_assignment(tenant_id, assignment),
                    self.store.locate_assignment(assignment),
                    format!("assignment {assignment}")
                );
                subject_check!(Some(&a.assignee));
                if a.work_order != *work_order {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("assignment {assignment}"),
                            detail: "assignment is for a different work order".to_string(),
                        },
                        now,
                    );
                }
                if a.state != AssignmentState::Accepted {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("assignment {assignment}"),
                            detail: format!("state {:?} is not Accepted", a.state),
                        },
                        now,
                    );
                }
                if wo.state != WorkOrderState::Assigned {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("work order {work_order}"),
                            detail: format!("state {:?} is not Assigned", wo.state),
                        },
                        now,
                    );
                }
                if wo.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("work order {work_order}"),
                        expected: expected_revision.0,
                        actual: wo.revision.0,
                    });
                }
                // Dependency gate: work with an incomplete blocker
                // cannot complete. The gate reads the tenant's
                // whole edge set; a blocker counts as complete
                // when it is Completed or Verified.
                let edges = match self.store.dependencies_in_tenant(tenant_id) {
                    Ok(d) => d,
                    Err(e) => return self.unknown_store(e),
                };
                for edge in edges.iter().filter(|d| &d.blocked == work_order) {
                    let blocker: WorkOrder = load!(
                        self.store.get_work_order(tenant_id, &edge.blocker),
                        self.store.locate_work_order(&edge.blocker),
                        format!("work order {}", edge.blocker)
                    );
                    if !matches!(
                        blocker.state,
                        WorkOrderState::Completed | WorkOrderState::Verified
                    ) {
                        return self.deny_receipted(
                            tenant_id,
                            Some(principal),
                            cmd,
                            DenyReason::InvalidState {
                                entity: format!("work order {work_order}"),
                                detail: format!(
                                    "blocked by work order {} in state {:?}",
                                    edge.blocker, blocker.state
                                ),
                            },
                            now,
                        );
                    }
                }
                let a_rev = a.revision;
                a.state = AssignmentState::Completed;
                a.revision = a.revision.next();
                if let Err(e) = self.store.commit_assignment(Some(a_rev), a) {
                    return self.map_store_error(e, "assignment");
                }
                wo.state = WorkOrderState::Completed;
                wo.revision = wo.revision.next();
                let new_rev = wo.revision.0;
                if let Err(e) = self.store.commit_work_order(Some(*expected_revision), wo) {
                    return self.map_store_error(e, "work order");
                }
                self.executed(
                    ReceiptEvent::WorkOrderCompleted,
                    tenant_id,
                    principal,
                    cmd,
                    work_order.as_str(),
                    new_rev,
                    now,
                    "",
                )
            }
            Command::VerifyWorkOrder {
                work_order,
                expected_revision,
                ..
            } => {
                let mut wo: WorkOrder = load!(
                    self.store.get_work_order(tenant_id, work_order),
                    self.store.locate_work_order(work_order),
                    format!("work order {work_order}")
                );
                if wo.state != WorkOrderState::Completed {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("work order {work_order}"),
                            detail: format!("state {:?} is not Completed", wo.state),
                        },
                        now,
                    );
                }
                if wo.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("work order {work_order}"),
                        expected: expected_revision.0,
                        actual: wo.revision.0,
                    });
                }
                // Verifying the work verifies the assignment that
                // did it: the completed assignment transitions to
                // Verified in the same act, under the same receipt
                // (§34 has one verification event, not two).
                let history = match self.store.assignments_for_work_order(tenant_id, work_order) {
                    Ok(h) => h,
                    Err(e) => return self.unknown_store(e),
                };
                if let Some(mut done) = history
                    .into_iter()
                    .find(|x| x.state == AssignmentState::Completed)
                {
                    let done_rev = done.revision;
                    done.state = AssignmentState::Verified;
                    done.revision = done.revision.next();
                    if let Err(e) = self.store.commit_assignment(Some(done_rev), done) {
                        return self.map_store_error(e, "assignment");
                    }
                }
                wo.state = WorkOrderState::Verified;
                wo.revision = wo.revision.next();
                let new_rev = wo.revision.0;
                if let Err(e) = self.store.commit_work_order(Some(*expected_revision), wo) {
                    return self.map_store_error(e, "work order");
                }
                self.executed(
                    ReceiptEvent::WorkOrderVerified,
                    tenant_id,
                    principal,
                    cmd,
                    work_order.as_str(),
                    new_rev,
                    now,
                    "",
                )
            }
            Command::RejectAssignment {
                assignment,
                expected_revision,
                reason,
                ..
            } => {
                let mut a: Assignment = load!(
                    self.store.get_assignment(tenant_id, assignment),
                    self.store.locate_assignment(assignment),
                    format!("assignment {assignment}")
                );
                if a.state != AssignmentState::Completed {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("assignment {assignment}"),
                            detail: format!("state {:?} is not Completed", a.state),
                        },
                        now,
                    );
                }
                if a.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("assignment {assignment}"),
                        expected: expected_revision.0,
                        actual: a.revision.0,
                    });
                }
                let mut wo: WorkOrder = load!(
                    self.store.get_work_order(tenant_id, &a.work_order),
                    self.store.locate_work_order(&a.work_order),
                    format!("work order {}", a.work_order)
                );
                if wo.state != WorkOrderState::Completed {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("work order {}", a.work_order),
                            detail: format!("state {:?} is not Completed", wo.state),
                        },
                        now,
                    );
                }
                // Rejection sends the work back: the assignment is
                // terminally Rejected with its reason, and the
                // work order returns to Open to be re-offered —
                // never silently re-completable by the rejected
                // assignment.
                let a_rev = a.revision;
                a.state = AssignmentState::Rejected;
                a.resolution_note = Some(reason.clone());
                a.revision = a.revision.next();
                let new_rev = a.revision.0;
                if let Err(e) = self.store.commit_assignment(Some(a_rev), a) {
                    return self.map_store_error(e, "assignment");
                }
                let wo_rev = wo.revision;
                wo.state = WorkOrderState::Open;
                wo.revision = wo.revision.next();
                if let Err(e) = self.store.commit_work_order(Some(wo_rev), wo) {
                    return self.map_store_error(e, "work order");
                }
                self.executed(
                    ReceiptEvent::AssignmentRejected,
                    tenant_id,
                    principal,
                    cmd,
                    assignment.as_str(),
                    new_rev,
                    now,
                    &format!("reason={reason}"),
                )
            }
            Command::AddDependency {
                dependency,
                from,
                to,
                kind,
                ..
            } => {
                let _f: WorkOrder = load!(
                    self.store.get_work_order(tenant_id, from),
                    self.store.locate_work_order(from),
                    format!("work order {from}")
                );
                let _t: WorkOrder = load!(
                    self.store.get_work_order(tenant_id, to),
                    self.store.locate_work_order(to),
                    format!("work order {to}")
                );
                let (blocker, blocked) = kind.normalise(from, to);
                if blocker == blocked {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("work order {blocker}"),
                            detail: "a work order cannot depend on itself".to_string(),
                        },
                        now,
                    );
                }
                if let Ok(Some(_)) = self.store.get_dependency(tenant_id, dependency) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("dependency {dependency}"),
                        },
                        now,
                    );
                }
                let edges = match self.store.dependencies_in_tenant(tenant_id) {
                    Ok(d) => d,
                    Err(e) => return self.unknown_store(e),
                };
                if let Some(existing) = edges
                    .iter()
                    .find(|d| d.blocker == blocker && d.blocked == blocked)
                {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("dependency {}", existing.id),
                            detail: format!(
                                "work order {blocker} already blocks work order {blocked}"
                            ),
                        },
                        now,
                    );
                }
                // A cycle is a set of work orders none of which can
                // ever complete; refuse to construct one. The new
                // edge blocker -> blocked closes a cycle iff
                // `blocked` already reaches `blocker` along
                // blocks-edges.
                if dependency_reaches(&edges, &blocked, &blocker) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("dependency {dependency}"),
                            detail: format!(
                                "edge {blocker} blocks {blocked} would close a dependency cycle"
                            ),
                        },
                        now,
                    );
                }
                let entity = Dependency {
                    id: dependency.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    blocker: blocker.clone(),
                    blocked: blocked.clone(),
                    declared_kind: *kind,
                };
                if let Err(e) = self.store.commit_dependency(None, entity) {
                    return self.map_store_error(e, "dependency");
                }
                self.executed(
                    ReceiptEvent::DependencyAdded,
                    tenant_id,
                    principal,
                    cmd,
                    dependency.as_str(),
                    1,
                    now,
                    &format!("blocker={blocker} blocked={blocked}"),
                )
            }
            Command::RemoveDependency {
                dependency,
                expected_revision,
                ..
            } => {
                let d: Dependency = load!(
                    self.store.get_dependency(tenant_id, dependency),
                    self.store.locate_dependency(dependency),
                    format!("dependency {dependency}")
                );
                let removed_rev = d.revision.0;
                let detail = format!("blocker={} blocked={}", d.blocker, d.blocked);
                if let Err(e) =
                    self.store
                        .remove_dependency(tenant_id, dependency, *expected_revision)
                {
                    return self.map_store_error(e, "dependency");
                }
                self.executed(
                    ReceiptEvent::DependencyRemoved,
                    tenant_id,
                    principal,
                    cmd,
                    dependency.as_str(),
                    removed_rev,
                    now,
                    &detail,
                )
            }
            Command::CreateMilestone {
                milestone,
                project,
                name,
                ..
            } => {
                let _p: crate::domain::Project = load!(
                    self.store.get_project(tenant_id, project),
                    self.store.locate_project(project),
                    format!("project {project}")
                );
                if let Ok(Some(_)) = self.store.get_milestone(tenant_id, milestone) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("milestone {milestone}"),
                        },
                        now,
                    );
                }
                let entity = Milestone {
                    id: milestone.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    project: project.clone(),
                    name: name.clone(),
                    state: MilestoneState::Open,
                };
                if let Err(e) = self.store.commit_milestone(None, entity) {
                    return self.map_store_error(e, "milestone");
                }
                self.executed(
                    ReceiptEvent::MilestoneCreated,
                    tenant_id,
                    principal,
                    cmd,
                    milestone.as_str(),
                    1,
                    now,
                    &format!("project={project}"),
                )
            }
            Command::AchieveMilestone {
                milestone,
                expected_revision,
                ..
            } => {
                let mut m: Milestone = load!(
                    self.store.get_milestone(tenant_id, milestone),
                    self.store.locate_milestone(milestone),
                    format!("milestone {milestone}")
                );
                if m.state != MilestoneState::Open {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("milestone {milestone}"),
                            detail: format!("state {:?} is not Open", m.state),
                        },
                        now,
                    );
                }
                if m.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("milestone {milestone}"),
                        expected: expected_revision.0,
                        actual: m.revision.0,
                    });
                }
                m.state = MilestoneState::Achieved;
                m.revision = m.revision.next();
                let new_rev = m.revision.0;
                if let Err(e) = self.store.commit_milestone(Some(*expected_revision), m) {
                    return self.map_store_error(e, "milestone");
                }
                self.executed(
                    ReceiptEvent::MilestoneAchieved,
                    tenant_id,
                    principal,
                    cmd,
                    milestone.as_str(),
                    new_rev,
                    now,
                    "",
                )
            }
            Command::CreatePlace { place, name, .. } => {
                if let Ok(Some(_)) = self.store.get_place(tenant_id, place) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("place {place}"),
                        },
                        now,
                    );
                }
                let entity = Place {
                    id: place.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    name: name.clone(),
                };
                if let Err(e) = self.store.commit_place(None, entity) {
                    return self.map_store_error(e, "place");
                }
                self.executed(
                    ReceiptEvent::PlaceCreated,
                    tenant_id,
                    principal,
                    cmd,
                    place.as_str(),
                    1,
                    now,
                    "",
                )
            }
            Command::CreateEvent {
                event,
                title,
                place,
                ..
            } => {
                if let Some(p) = place {
                    let _pl: Place = load!(
                        self.store.get_place(tenant_id, p),
                        self.store.locate_place(p),
                        format!("place {p}")
                    );
                }
                if let Ok(Some(_)) = self.store.get_event(tenant_id, event) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("event {event}"),
                        },
                        now,
                    );
                }
                let entity = Event {
                    id: event.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    title: title.clone(),
                    place: place.clone(),
                };
                if let Err(e) = self.store.commit_event(None, entity) {
                    return self.map_store_error(e, "event");
                }
                self.executed(
                    ReceiptEvent::EventCreated,
                    tenant_id,
                    principal,
                    cmd,
                    event.as_str(),
                    1,
                    now,
                    &match place {
                        Some(p) => format!("place={p}"),
                        None => String::new(),
                    },
                )
            }
            Command::DefineSchedule {
                schedule,
                event,
                first_start,
                interval_days,
                occurrence_count,
                duration_seconds,
                capacity,
                ..
            } => {
                let _e: Event = load!(
                    self.store.get_event(tenant_id, event),
                    self.store.locate_event(event),
                    format!("event {event}")
                );
                if let Ok(Some(_)) = self.store.get_schedule(tenant_id, schedule) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("schedule {schedule}"),
                        },
                        now,
                    );
                }
                let entity = Schedule {
                    id: schedule.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    event: event.clone(),
                    first_start: *first_start,
                    interval_days: *interval_days,
                    occurrence_count: *occurrence_count,
                    duration_seconds: *duration_seconds,
                    capacity: *capacity,
                };
                // Expansion happens here, inside the transaction:
                // the occurrences are materialised as part of the
                // same act that defines the schedule, so a defined
                // schedule never exists without its occurrences.
                let occurrences = expand(&entity);
                if let Err(e) = self.store.commit_schedule(None, entity) {
                    return self.map_store_error(e, "schedule");
                }
                for occ in occurrences {
                    if let Err(e) = self.store.commit_occurrence(None, occ) {
                        return self.map_store_error(e, "occurrence");
                    }
                }
                self.executed(
                    ReceiptEvent::ScheduleDefined,
                    tenant_id,
                    principal,
                    cmd,
                    schedule.as_str(),
                    1,
                    now,
                    &format!(
                        "event={event} occurrences={occurrence_count} first_start={first_start} capacity={}",
                        match capacity {
                            Some(c) => c.to_string(),
                            None => "uncapped".to_string(),
                        }
                    ),
                )
            }
            Command::ReserveOccurrence {
                reservation,
                occurrence,
                person,
                ..
            } => {
                let mut occ: ScheduleOccurrence = load!(
                    self.store.get_occurrence(tenant_id, occurrence),
                    self.store.locate_occurrence(occurrence),
                    format!("occurrence {occurrence}")
                );
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, person),
                    self.store.locate_person(person),
                    format!("person {person}")
                );
                // One live hold per person per occurrence: a
                // second hold is not a second seat.
                let held = match self
                    .store
                    .reservations_for_occurrence(tenant_id, occurrence)
                {
                    Ok(rs) => rs,
                    Err(e) => return self.unknown_store(e),
                };
                if let Some(existing) = held
                    .iter()
                    .find(|r| &r.person == person && r.state == ReservationState::Held)
                {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("reservation {}", existing.id),
                            detail: format!(
                                "person {person} already holds a reservation on occurrence {occurrence}"
                            ),
                        },
                        now,
                    );
                }
                if let Ok(Some(_)) = self.store.get_reservation(tenant_id, reservation) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("reservation {reservation}"),
                        },
                        now,
                    );
                }
                // THE CAPACITY CLAIM (ST-03). The check reads the
                // occurrence as loaded *inside this transaction*
                // and the increment commits against the revision
                // just read — `execute` is the transaction boundary
                // (§9), so no other claim can interleave between
                // the check and the commit. There is no earlier
                // read to race: the command carried no capacity
                // observation, and the store surface offers none.
                if let Some(cap) = occ.capacity {
                    if occ.seats_taken >= cap {
                        return self.deny_receipted(
                            tenant_id,
                            Some(principal),
                            cmd,
                            DenyReason::CapacityExhausted {
                                entity: format!("occurrence {occurrence}"),
                                capacity: cap,
                            },
                            now,
                        );
                    }
                }
                // Claim the seat BEFORE recording the holder: if
                // the second commit fails, a seat leaks (fail
                // closed — a lost seat, never an oversell).
                let occ_rev = occ.revision;
                occ.seats_taken += 1;
                occ.revision = occ.revision.next();
                let seat = occ.seats_taken;
                if let Err(e) = self.store.commit_occurrence(Some(occ_rev), occ) {
                    return self.map_store_error(e, "occurrence");
                }
                let entity = Reservation {
                    id: reservation.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    occurrence: occurrence.clone(),
                    person: person.clone(),
                    state: ReservationState::Held,
                };
                if let Err(e) = self.store.commit_reservation(None, entity) {
                    return self.map_store_error(e, "reservation");
                }
                self.executed(
                    ReceiptEvent::OccurrenceReserved,
                    tenant_id,
                    principal,
                    cmd,
                    reservation.as_str(),
                    1,
                    now,
                    &format!("occurrence={occurrence} person={person} seat={seat}"),
                )
            }
            Command::CancelReservation {
                reservation,
                expected_revision,
                ..
            } => {
                let mut r: Reservation = load!(
                    self.store.get_reservation(tenant_id, reservation),
                    self.store.locate_reservation(reservation),
                    format!("reservation {reservation}")
                );
                subject_check!(Some(&r.person));
                if r.state != ReservationState::Held {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("reservation {reservation}"),
                            detail: format!("state {:?} is not Held", r.state),
                        },
                        now,
                    );
                }
                if r.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("reservation {reservation}"),
                        expected: expected_revision.0,
                        actual: r.revision.0,
                    });
                }
                let mut occ: ScheduleOccurrence = load!(
                    self.store.get_occurrence(tenant_id, &r.occurrence),
                    self.store.locate_occurrence(&r.occurrence),
                    format!("occurrence {}", r.occurrence)
                );
                // Release in the fail-closed order: cancel the
                // hold first, then free the seat. A failure
                // between the two leaks a seat; the reverse order
                // could free a seat whose hold still stands.
                // Invariant: a Held reservation implies
                // seats_taken >= 1 — every Held hold incremented
                // exactly once, inside its own claim transaction.
                debug_assert!(occ.seats_taken >= 1);
                let r_rev = r.revision;
                r.state = ReservationState::Cancelled;
                r.revision = r.revision.next();
                let new_rev = r.revision.0;
                if let Err(e) = self.store.commit_reservation(Some(r_rev), r) {
                    return self.map_store_error(e, "reservation");
                }
                let occ_rev = occ.revision;
                occ.seats_taken = occ.seats_taken.saturating_sub(1);
                occ.revision = occ.revision.next();
                if let Err(e) = self.store.commit_occurrence(Some(occ_rev), occ) {
                    return self.map_store_error(e, "occurrence");
                }
                self.executed(
                    ReceiptEvent::ReservationCancelled,
                    tenant_id,
                    principal,
                    cmd,
                    reservation.as_str(),
                    new_rev,
                    now,
                    "",
                )
            }
            Command::RegisterResource {
                resource,
                name,
                unit,
                ..
            } => {
                if let Ok(Some(_)) = self.store.get_resource(tenant_id, resource) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("resource {resource}"),
                        },
                        now,
                    );
                }
                let entity = Resource {
                    id: resource.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    name: name.clone(),
                    unit: unit.clone(),
                };
                if let Err(e) = self.store.commit_resource(None, entity) {
                    return self.map_store_error(e, "resource");
                }
                self.executed(
                    ReceiptEvent::ResourceRegistered,
                    tenant_id,
                    principal,
                    cmd,
                    resource.as_str(),
                    1,
                    now,
                    &format!("unit={unit}"),
                )
            }
            Command::PostNeed {
                need,
                resource,
                quantity,
                person,
                ..
            } => {
                let _r: Resource = load!(
                    self.store.get_resource(tenant_id, resource),
                    self.store.locate_resource(resource),
                    format!("resource {resource}")
                );
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, person),
                    self.store.locate_person(person),
                    format!("person {person}")
                );
                if let Ok(Some(_)) = self.store.get_need(tenant_id, need) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("need {need}"),
                        },
                        now,
                    );
                }
                let entity = ResourceNeed {
                    id: need.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    resource: resource.clone(),
                    quantity: *quantity,
                    requested_by: person.clone(),
                };
                if let Err(e) = self.store.commit_need(None, entity) {
                    return self.map_store_error(e, "need");
                }
                self.executed(
                    ReceiptEvent::NeedPosted,
                    tenant_id,
                    principal,
                    cmd,
                    need.as_str(),
                    1,
                    now,
                    &format!("resource={resource} quantity={quantity} by={person}"),
                )
            }
            Command::PostOffer {
                offer,
                resource,
                quantity,
                person,
                need,
                ..
            } => {
                let _r: Resource = load!(
                    self.store.get_resource(tenant_id, resource),
                    self.store.locate_resource(resource),
                    format!("resource {resource}")
                );
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, person),
                    self.store.locate_person(person),
                    format!("person {person}")
                );
                if let Some(n) = need {
                    let target: ResourceNeed = load!(
                        self.store.get_need(tenant_id, n),
                        self.store.locate_need(n),
                        format!("need {n}")
                    );
                    if target.resource != *resource {
                        return self.deny_receipted(
                            tenant_id,
                            Some(principal),
                            cmd,
                            DenyReason::InvalidState {
                                entity: format!("need {n}"),
                                detail: format!(
                                    "offer is for resource {resource} but need {n} is for resource {}",
                                    target.resource
                                ),
                            },
                            now,
                        );
                    }
                }
                if let Ok(Some(_)) = self.store.get_offer(tenant_id, offer) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("offer {offer}"),
                        },
                        now,
                    );
                }
                let entity = ResourceOffer {
                    id: offer.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    resource: resource.clone(),
                    quantity: *quantity,
                    claimed: 0,
                    offered_by: person.clone(),
                    need: need.clone(),
                };
                if let Err(e) = self.store.commit_offer(None, entity) {
                    return self.map_store_error(e, "offer");
                }
                self.executed(
                    ReceiptEvent::OfferPosted,
                    tenant_id,
                    principal,
                    cmd,
                    offer.as_str(),
                    1,
                    now,
                    &format!(
                        "resource={resource} quantity={quantity} by={person}{}",
                        match need {
                            Some(n) => format!(" need={n}"),
                            None => String::new(),
                        }
                    ),
                )
            }
            Command::AcceptOffer {
                commitment,
                offer,
                need,
                quantity,
                ..
            } => {
                let mut off: ResourceOffer = load!(
                    self.store.get_offer(tenant_id, offer),
                    self.store.locate_offer(offer),
                    format!("offer {offer}")
                );
                // Resolve which need this commitment answers.
                // A targeted offer's target governs — naming a
                // different need is a redirect, and a redirect
                // would let an accepter move a claim off the
                // need it was offered to.
                let effective_need = match (&off.need, need) {
                    (Some(target), Some(named)) if target != named => {
                        return self.deny_receipted(
                            tenant_id,
                            Some(principal),
                            cmd,
                            DenyReason::InvalidState {
                                entity: format!("offer {offer}"),
                                detail: format!(
                                    "offer is targeted at need {target}; it cannot be accepted against need {named}"
                                ),
                            },
                            now,
                        );
                    }
                    (Some(target), _) => Some(target.clone()),
                    (None, named) => named.clone(),
                };
                if let Some(n) = &effective_need {
                    let target: ResourceNeed = load!(
                        self.store.get_need(tenant_id, n),
                        self.store.locate_need(n),
                        format!("need {n}")
                    );
                    if target.resource != off.resource {
                        return self.deny_receipted(
                            tenant_id,
                            Some(principal),
                            cmd,
                            DenyReason::InvalidState {
                                entity: format!("need {n}"),
                                detail: format!(
                                    "offer is for resource {} but need {n} is for resource {}",
                                    off.resource, target.resource
                                ),
                            },
                            now,
                        );
                    }
                }
                if let Ok(Some(_)) = self.store.get_commitment(tenant_id, commitment) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("commitment {commitment}"),
                        },
                        now,
                    );
                }
                // THE QUANTITY CLAIM. The check reads the offer
                // as loaded *inside this transaction* and the
                // increment commits against the revision just
                // read — `execute` is the transaction boundary
                // (§9), so no other claim can interleave between
                // the check and the commit. There is no earlier
                // read to race: the command carried no remainder
                // observation, and the store surface offers
                // none. The claim is all-or-nothing — a partial
                // claim would silently rewrite what the accepter
                // agreed to.
                let remaining = off.quantity - off.claimed;
                if *quantity > remaining {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::QuantityExhausted {
                            entity: format!("offer {offer}"),
                            remaining,
                        },
                        now,
                    );
                }
                // Claim the quantity BEFORE recording the
                // commitment: if the second commit fails, claim
                // leaks (fail closed — quantity stays claimed
                // with no commitment, never over-committed).
                let off_rev = off.revision;
                off.claimed += quantity;
                off.revision = off.revision.next();
                if let Err(e) = self.store.commit_offer(Some(off_rev), off.clone()) {
                    return self.map_store_error(e, "offer");
                }
                let entity = ResourceCommitment {
                    id: commitment.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    offer: offer.clone(),
                    need: effective_need.clone(),
                    quantity: *quantity,
                    person: off.offered_by.clone(),
                    state: CommitmentState::Active,
                };
                if let Err(e) = self.store.commit_commitment(None, entity) {
                    return self.map_store_error(e, "commitment");
                }
                self.executed(
                    ReceiptEvent::OfferAccepted,
                    tenant_id,
                    principal,
                    cmd,
                    commitment.as_str(),
                    1,
                    now,
                    &format!(
                        "offer={offer} quantity={quantity} bound={}{}",
                        off.offered_by,
                        match &effective_need {
                            Some(n) => format!(" need={n}"),
                            None => String::new(),
                        }
                    ),
                )
            }
            Command::FulfilCommitment {
                commitment,
                expected_revision,
                ..
            } => {
                let mut c: ResourceCommitment = load!(
                    self.store.get_commitment(tenant_id, commitment),
                    self.store.locate_commitment(commitment),
                    format!("commitment {commitment}")
                );
                subject_check!(Some(&c.person));
                if c.state != CommitmentState::Active {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("commitment {commitment}"),
                            detail: format!("state {:?} is not Active", c.state),
                        },
                        now,
                    );
                }
                if c.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("commitment {commitment}"),
                        expected: expected_revision.0,
                        actual: c.revision.0,
                    });
                }
                c.state = CommitmentState::Fulfilled;
                c.revision = c.revision.next();
                let new_rev = c.revision.0;
                if let Err(e) = self.store.commit_commitment(Some(*expected_revision), c) {
                    return self.map_store_error(e, "commitment");
                }
                self.executed(
                    ReceiptEvent::CommitmentFulfilled,
                    tenant_id,
                    principal,
                    cmd,
                    commitment.as_str(),
                    new_rev,
                    now,
                    "",
                )
            }
            Command::CancelCommitment {
                commitment,
                expected_revision,
                ..
            } => {
                let mut c: ResourceCommitment = load!(
                    self.store.get_commitment(tenant_id, commitment),
                    self.store.locate_commitment(commitment),
                    format!("commitment {commitment}")
                );
                subject_check!(Some(&c.person));
                if c.state != CommitmentState::Active {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("commitment {commitment}"),
                            detail: format!("state {:?} is not Active", c.state),
                        },
                        now,
                    );
                }
                if c.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("commitment {commitment}"),
                        expected: expected_revision.0,
                        actual: c.revision.0,
                    });
                }
                let mut off: ResourceOffer = load!(
                    self.store.get_offer(tenant_id, &c.offer),
                    self.store.locate_offer(&c.offer),
                    format!("offer {}", c.offer)
                );
                // Release in the fail-closed order: cancel the
                // commitment first, then return its quantity to
                // the offer. A failure between the two leaks the
                // claim (quantity stays claimed, commitment
                // gone); the reverse order could free quantity
                // whose commitment still stands, and a second
                // cancel is a state denial — so the quantity can
                // never be released twice. Invariant: an Active
                // commitment implies the offer's `claimed`
                // includes its quantity exactly once.
                debug_assert!(off.claimed >= c.quantity);
                let c_rev = c.revision;
                let quantity = c.quantity;
                c.state = CommitmentState::Cancelled;
                c.revision = c.revision.next();
                let new_rev = c.revision.0;
                if let Err(e) = self.store.commit_commitment(Some(c_rev), c) {
                    return self.map_store_error(e, "commitment");
                }
                let off_rev = off.revision;
                off.claimed = off.claimed.saturating_sub(quantity);
                off.revision = off.revision.next();
                if let Err(e) = self.store.commit_offer(Some(off_rev), off) {
                    return self.map_store_error(e, "offer");
                }
                self.executed(
                    ReceiptEvent::CommitmentCancelled,
                    tenant_id,
                    principal,
                    cmd,
                    commitment.as_str(),
                    new_rev,
                    now,
                    &format!("released={quantity}"),
                )
            }
            Command::RecordObservation {
                observation,
                resource,
                quantity,
                person,
                ..
            } => {
                let _r: Resource = load!(
                    self.store.get_resource(tenant_id, resource),
                    self.store.locate_resource(resource),
                    format!("resource {resource}")
                );
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, person),
                    self.store.locate_person(person),
                    format!("person {person}")
                );
                if let Ok(Some(_)) = self.store.get_observation(tenant_id, observation) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("observation {observation}"),
                        },
                        now,
                    );
                }
                // An observation is evidence, not state: this
                // arm writes exactly one new record and touches
                // no need, offer, or commitment — there is no
                // total here to update, because totals are
                // derived (autopsy row 34).
                let entity = InventoryObservation {
                    id: observation.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    resource: resource.clone(),
                    quantity: *quantity,
                    observed_by: person.clone(),
                    observed_at: now,
                };
                if let Err(e) = self.store.commit_observation(None, entity) {
                    return self.map_store_error(e, "observation");
                }
                self.executed(
                    ReceiptEvent::ObservationRecorded,
                    tenant_id,
                    principal,
                    cmd,
                    observation.as_str(),
                    1,
                    now,
                    &format!("resource={resource} quantity={quantity} by={person}"),
                )
            }
            Command::DefineForm {
                form,
                name,
                fields,
                expected_revision,
                ..
            } => {
                match expected_revision {
                    None => {
                        if let Ok(Some(_)) = self.store.get_form(tenant_id, form) {
                            return self.deny_receipted(
                                tenant_id,
                                Some(principal),
                                cmd,
                                DenyReason::AlreadyExists {
                                    entity: format!("form {form}"),
                                },
                                now,
                            );
                        }
                        // Mint the schema before the definition
                        // points at it: a definition whose
                        // current revision is missing would be a
                        // form nothing can answer, while an
                        // orphaned FormRevision is inert data no
                        // read path reaches (every read goes
                        // through the definition).
                        let revision = FormRevision {
                            id: form_revision_id(form, 1),
                            tenant: tenant_id.clone(),
                            revision: Revision::initial(),
                            form: form.clone(),
                            form_revision: 1,
                            fields: fields.clone(),
                        };
                        if let Err(e) = self.store.commit_form_revision(None, revision) {
                            return self.map_store_error(e, "form revision");
                        }
                        let entity = FormDefinition {
                            id: form.clone(),
                            tenant: tenant_id.clone(),
                            revision: Revision::initial(),
                            name: name.clone(),
                            current_revision: 1,
                        };
                        if let Err(e) = self.store.commit_form(None, entity) {
                            return self.map_store_error(e, "form");
                        }
                        self.executed(
                            ReceiptEvent::FormDefined,
                            tenant_id,
                            principal,
                            cmd,
                            form.as_str(),
                            1,
                            now,
                            &format!("form_revision=1 fields={}", fields.len()),
                        )
                    }
                    Some(expected) => {
                        let mut def: FormDefinition = load!(
                            self.store.get_form(tenant_id, form),
                            self.store.locate_form(form),
                            format!("form {form}")
                        );
                        if def.revision != *expected {
                            return ExecutionOutcome::Conflict(RevisionConflict {
                                entity: format!("form {form}"),
                                expected: expected.0,
                                actual: def.revision.0,
                            });
                        }
                        let n = def.current_revision + 1;
                        let revision = FormRevision {
                            id: form_revision_id(form, n),
                            tenant: tenant_id.clone(),
                            revision: Revision::initial(),
                            form: form.clone(),
                            form_revision: n,
                            fields: fields.clone(),
                        };
                        if let Err(e) = self.store.commit_form_revision(None, revision) {
                            return self.map_store_error(e, "form revision");
                        }
                        def.name = name.clone();
                        def.current_revision = n;
                        def.revision = def.revision.next();
                        let new_rev = def.revision.0;
                        if let Err(e) = self.store.commit_form(Some(*expected), def) {
                            return self.map_store_error(e, "form");
                        }
                        self.executed(
                            ReceiptEvent::FormDefined,
                            tenant_id,
                            principal,
                            cmd,
                            form.as_str(),
                            new_rev,
                            now,
                            &format!("form_revision={n} fields={}", fields.len()),
                        )
                    }
                }
            }
            Command::SubmitForm {
                submission,
                form,
                answers,
                person,
                ..
            } => {
                let def: FormDefinition = load!(
                    self.store.get_form(tenant_id, form),
                    self.store.locate_form(form),
                    format!("form {form}")
                );
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, person),
                    self.store.locate_person(person),
                    format!("person {person}")
                );
                if let Ok(Some(_)) = self.store.get_submission(tenant_id, submission) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("submission {submission}"),
                        },
                        now,
                    );
                }
                // The submission pins the form's CURRENT
                // definition revision, and the answers are
                // validated against exactly that revision's
                // fields. A missing revision record is a store
                // inconsistency, not a client error: Unknown,
                // and Unknown does not mutate.
                let pinned = def.current_revision;
                let revision = match self
                    .store
                    .get_form_revision(tenant_id, &form_revision_id(form, pinned))
                {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        return ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!(
                            "form {form} revision {pinned} missing"
                        )))
                    }
                    Err(e) => return self.unknown_store(e),
                };
                if let Err(detail) = validate_answers(&revision, answers) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::SchemaInvalid(detail),
                        now,
                    );
                }
                // A file answer files a document under the
                // submitter's name, so the referenced file must
                // be the submitter's own, bound to this
                // submission or to the submitter. A grant to
                // *read* someone else's file is not a basis to
                // file it as your answer.
                for answer in answers {
                    if let AnswerValue::File(fid) = &answer.value {
                        let reference: FileReference = load!(
                            self.store.get_file_reference(tenant_id, fid),
                            self.store.locate_file_reference(fid),
                            format!("file {fid}")
                        );
                        if reference.owner != *person {
                            return self.deny_receipted(
                                tenant_id,
                                Some(principal),
                                cmd,
                                DenyReason::FileAccessDenied {
                                    entity: format!("file {fid}"),
                                },
                                now,
                            );
                        }
                        let bound_ok = match &reference.attached_to {
                            FileAttachment::Submission(s) => s == submission,
                            FileAttachment::Person(p) => p == person,
                        };
                        if !bound_ok {
                            return self.deny_receipted(
                                tenant_id,
                                Some(principal),
                                cmd,
                                DenyReason::InvalidState {
                                    entity: format!("file {fid}"),
                                    detail: "file is bound elsewhere; it cannot answer \
                                             this submission"
                                        .to_string(),
                                },
                                now,
                            );
                        }
                    }
                }
                let entity = Submission {
                    id: submission.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    form: form.clone(),
                    form_revision: pinned,
                    submitted_by: person.clone(),
                    answers: answers.clone(),
                    state: SubmissionState::Submitted,
                    review_note: None,
                    reviewed_by: None,
                    submitted_at: now,
                };
                if let Err(e) = self.store.commit_submission(None, entity) {
                    return self.map_store_error(e, "submission");
                }
                self.executed(
                    ReceiptEvent::FormSubmitted,
                    tenant_id,
                    principal,
                    cmd,
                    submission.as_str(),
                    1,
                    now,
                    &format!("form={form} form_revision={pinned} by={person}"),
                )
            }
            Command::ReviewSubmission {
                submission,
                decision,
                reason,
                expected_revision,
                ..
            } => {
                let mut s: Submission = load!(
                    self.store.get_submission(tenant_id, submission),
                    self.store.locate_submission(submission),
                    format!("submission {submission}")
                );
                subject_check!(Some(&s.submitted_by));
                if s.state != SubmissionState::Submitted {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("submission {submission}"),
                            detail: format!("state {:?} is not Submitted", s.state),
                        },
                        now,
                    );
                }
                if s.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("submission {submission}"),
                        expected: expected_revision.0,
                        actual: s.revision.0,
                    });
                }
                s.state = match decision {
                    ReviewDecision::Accept => SubmissionState::Accepted,
                    ReviewDecision::Decline => SubmissionState::Declined,
                };
                s.review_note = reason.clone();
                s.reviewed_by = Some(principal.person_id.clone());
                s.revision = s.revision.next();
                let new_rev = s.revision.0;
                if let Err(e) = self.store.commit_submission(Some(*expected_revision), s) {
                    return self.map_store_error(e, "submission");
                }
                self.executed(
                    ReceiptEvent::SubmissionReviewed,
                    tenant_id,
                    principal,
                    cmd,
                    submission.as_str(),
                    new_rev,
                    now,
                    &format!(
                        "decision={decision:?}{}",
                        match reason {
                            Some(r) => format!(" reason={r}"),
                            None => String::new(),
                        }
                    ),
                )
            }
            Command::AttachFile {
                file,
                owner,
                content_digest,
                media_type,
                size_bytes,
                attached_to,
                ..
            } => {
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, owner),
                    self.store.locate_person(owner),
                    format!("person {owner}")
                );
                match attached_to {
                    FileAttachment::Submission(s) => {
                        let _s: Submission = load!(
                            self.store.get_submission(tenant_id, s),
                            self.store.locate_submission(s),
                            format!("submission {s}")
                        );
                    }
                    FileAttachment::Person(p) => {
                        let _bp: crate::identity::Person = load!(
                            self.store.get_person(tenant_id, p),
                            self.store.locate_person(p),
                            format!("person {p}")
                        );
                    }
                }
                if let Ok(Some(_)) = self.store.get_file_reference(tenant_id, file) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("file {file}"),
                        },
                        now,
                    );
                }
                // The reference is all the core ever holds:
                // owner, tenant, digest, binding. Visibility is
                // not taken from the command — the type has one
                // value, and this is it (ST-04).
                let entity = FileReference {
                    id: file.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    owner: owner.clone(),
                    content_digest: content_digest.clone(),
                    media_type: media_type.clone(),
                    size_bytes: *size_bytes,
                    visibility: FileVisibility::Private,
                    attached_to: attached_to.clone(),
                    attached_at: now,
                };
                if let Err(e) = self.store.commit_file_reference(None, entity) {
                    return self.map_store_error(e, "file reference");
                }
                self.executed(
                    ReceiptEvent::FileAttached,
                    tenant_id,
                    principal,
                    cmd,
                    file.as_str(),
                    1,
                    now,
                    &format!("owner={owner} digest={content_digest}"),
                )
            }
            Command::GrantFileAccess {
                grant,
                file,
                grantee,
                ..
            } => {
                let reference: FileReference = load!(
                    self.store.get_file_reference(tenant_id, file),
                    self.store.locate_file_reference(file),
                    format!("file {file}")
                );
                // Only the owner, or an any-subject holder of
                // the grant capability, may give a file away:
                // the subject of this command is the owner, and
                // the check runs against them (the
                // FulfilCommitment shape).
                subject_check!(Some(&reference.owner));
                let _g: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, grantee),
                    self.store.locate_person(grantee),
                    format!("person {grantee}")
                );
                if let Ok(Some(_)) = self.store.get_file_grant(tenant_id, grant) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("file grant {grant}"),
                        },
                        now,
                    );
                }
                let existing = match self.store.grants_for_file(tenant_id, file) {
                    Ok(g) => g,
                    Err(e) => return self.unknown_store(e),
                };
                if existing
                    .iter()
                    .any(|g| g.grantee == *grantee && g.state == FileGrantState::Active)
                {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("active file grant for {grantee} on file {file}"),
                        },
                        now,
                    );
                }
                let entity = FileAccessGrant {
                    id: grant.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    file: file.clone(),
                    grantee: grantee.clone(),
                    granted_by: principal.person_id.clone(),
                    state: FileGrantState::Active,
                };
                if let Err(e) = self.store.commit_file_grant(None, entity) {
                    return self.map_store_error(e, "file grant");
                }
                self.executed(
                    ReceiptEvent::FileAccessGranted,
                    tenant_id,
                    principal,
                    cmd,
                    grant.as_str(),
                    1,
                    now,
                    &format!("file={file} grantee={grantee}"),
                )
            }
            Command::RevokeFileAccess {
                grant,
                expected_revision,
                ..
            } => {
                let mut g: FileAccessGrant = load!(
                    self.store.get_file_grant(tenant_id, grant),
                    self.store.locate_file_grant(grant),
                    format!("file grant {grant}")
                );
                let reference: FileReference = load!(
                    self.store.get_file_reference(tenant_id, &g.file),
                    self.store.locate_file_reference(&g.file),
                    format!("file {}", g.file)
                );
                subject_check!(Some(&reference.owner));
                if g.state != FileGrantState::Active {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("file grant {grant}"),
                            detail: format!("state {:?} is not Active", g.state),
                        },
                        now,
                    );
                }
                if g.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("file grant {grant}"),
                        expected: expected_revision.0,
                        actual: g.revision.0,
                    });
                }
                g.state = FileGrantState::Revoked;
                g.revision = g.revision.next();
                let new_rev = g.revision.0;
                let detail = format!("file={} grantee={}", g.file, g.grantee);
                if let Err(e) = self.store.commit_file_grant(Some(*expected_revision), g) {
                    return self.map_store_error(e, "file grant");
                }
                self.executed(
                    ReceiptEvent::FileAccessRevoked,
                    tenant_id,
                    principal,
                    cmd,
                    grant.as_str(),
                    new_rev,
                    now,
                    &detail,
                )
            }
            Command::SendMessage {
                message,
                sender,
                recipients,
                subject,
                body,
                ..
            } => {
                let _s: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, sender),
                    self.store.locate_person(sender),
                    format!("person {sender}")
                );
                for recipient in recipients {
                    let _r: crate::identity::Person = load!(
                        self.store.get_person(tenant_id, recipient),
                        self.store.locate_person(recipient),
                        format!("person {recipient}")
                    );
                }
                if let Ok(Some(_)) = self.store.get_message(tenant_id, message) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("message {message}"),
                        },
                        now,
                    );
                }
                let entity = Message {
                    id: message.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    sender: sender.clone(),
                    recipients: recipients.clone(),
                    subject: subject.clone(),
                    body: body.clone(),
                    sent_at: now,
                };
                if let Err(e) = self.store.commit_message(None, entity) {
                    return self.map_store_error(e, "message");
                }
                let to = recipients
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                self.executed(
                    ReceiptEvent::MessageSent,
                    tenant_id,
                    principal,
                    cmd,
                    message.as_str(),
                    1,
                    now,
                    &format!("from={sender} to={to}"),
                )
            }
            Command::SetNotificationPreference {
                preference,
                person,
                channel,
                category,
                opted_in,
                expected_revision,
                ..
            } => {
                let _p: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, person),
                    self.store.locate_person(person),
                    format!("person {person}")
                );
                match expected_revision {
                    None => {
                        // First record for this triple: no
                        // preference may already exist under
                        // any id, and the named id must be
                        // unused. Consent has exactly one
                        // current record per triple.
                        match self
                            .store
                            .preference_for(tenant_id, person, *channel, category)
                        {
                            Ok(Some(existing)) => {
                                return self.deny_receipted(
                                    tenant_id,
                                    Some(principal),
                                    cmd,
                                    DenyReason::AlreadyExists {
                                        entity: format!(
                                            "notification preference {} for person {person} \
                                             channel {channel:?} category {category}",
                                            existing.id
                                        ),
                                    },
                                    now,
                                )
                            }
                            Ok(None) => {}
                            Err(e) => return self.unknown_store(e),
                        }
                        if let Ok(Some(_)) = self.store.get_preference(tenant_id, preference) {
                            return self.deny_receipted(
                                tenant_id,
                                Some(principal),
                                cmd,
                                DenyReason::AlreadyExists {
                                    entity: format!("notification preference {preference}"),
                                },
                                now,
                            );
                        }
                        let entity = NotificationPreference {
                            id: preference.clone(),
                            tenant: tenant_id.clone(),
                            revision: Revision::initial(),
                            person: person.clone(),
                            channel: *channel,
                            category: category.clone(),
                            opted_in: *opted_in,
                            updated_at: now,
                        };
                        if let Err(e) = self.store.commit_preference(None, entity) {
                            return self.map_store_error(e, "notification preference");
                        }
                        self.executed(
                            ReceiptEvent::NotificationPreferenceSet,
                            tenant_id,
                            principal,
                            cmd,
                            preference.as_str(),
                            1,
                            now,
                            &format!(
                                "person={person} channel={channel:?} category={category} \
                                 opted_in={opted_in}"
                            ),
                        )
                    }
                    Some(expected) => {
                        let mut p: NotificationPreference = load!(
                            self.store.get_preference(tenant_id, preference),
                            self.store.locate_preference(preference),
                            format!("notification preference {preference}")
                        );
                        // The id names the record; the command
                        // restates its triple. A disagreement
                        // means the command is about a different
                        // preference than the one it names —
                        // refuse it as malformed, do not guess
                        // which half to believe.
                        if p.person != *person || p.channel != *channel || p.category != *category {
                            return self.deny_receipted(
                                tenant_id,
                                Some(principal),
                                cmd,
                                DenyReason::SchemaInvalid(format!(
                                    "preference {preference} records person {} channel {:?} \
                                     category {}, not person {person} channel {channel:?} \
                                     category {category}",
                                    p.person, p.channel, p.category
                                )),
                                now,
                            );
                        }
                        if p.revision != *expected {
                            return ExecutionOutcome::Conflict(RevisionConflict {
                                entity: format!("notification preference {preference}"),
                                expected: expected.0,
                                actual: p.revision.0,
                            });
                        }
                        p.opted_in = *opted_in;
                        p.updated_at = now;
                        p.revision = p.revision.next();
                        let new_rev = p.revision.0;
                        if let Err(e) = self.store.commit_preference(Some(*expected), p) {
                            return self.map_store_error(e, "notification preference");
                        }
                        self.executed(
                            ReceiptEvent::NotificationPreferenceSet,
                            tenant_id,
                            principal,
                            cmd,
                            preference.as_str(),
                            new_rev,
                            now,
                            &format!(
                                "person={person} channel={channel:?} category={category} \
                                 opted_in={opted_in}"
                            ),
                        )
                    }
                }
            }
            Command::QueueNotification {
                entry,
                recipient,
                channel,
                category,
                class,
                subject,
                body,
                related_message,
                ..
            } => {
                let _r: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, recipient),
                    self.store.locate_person(recipient),
                    format!("person {recipient}")
                );
                if let Some(m) = related_message {
                    let _m: Message = load!(
                        self.store.get_message(tenant_id, m),
                        self.store.locate_message(m),
                        format!("message {m}")
                    );
                }
                if let Ok(Some(_)) = self.store.get_outbox_entry(tenant_id, entry) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("outbox entry {entry}"),
                        },
                        now,
                    );
                }
                // THE consent question (ST-05). The kernel
                // reads the preference from committed state,
                // inside this transaction — the command carries
                // no observation of it. A read failure is not
                // an error of this command and not a default:
                // it is an input to the decision, and the
                // decision it produces is Suppress, with the
                // Unknown recorded on the entry and on the
                // receipt. The entry is created either way —
                // suppressed entries are the inspectable
                // record that the question was asked and
                // answered closed.
                let decision = match self
                    .store
                    .preference_for(tenant_id, recipient, *channel, category)
                {
                    Ok(pref) => delivery_decision(
                        tenant_id,
                        recipient,
                        *channel,
                        category,
                        *class,
                        pref.as_ref(),
                    ),
                    Err(e) => SuppressionDecision::Suppress(SuppressionReason::PreferenceUnknown(
                        format!("preference read failed: {e:?}"),
                    )),
                };
                let (state, decision_detail) = match &decision {
                    SuppressionDecision::Send => (OutboxState::Pending, "pending".to_string()),
                    SuppressionDecision::Suppress(reason) => (
                        OutboxState::Suppressed(reason.clone()),
                        format!("suppressed:{reason:?}"),
                    ),
                };
                let entity = OutboxEntry {
                    id: entry.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    recipient: recipient.clone(),
                    channel: *channel,
                    category: category.clone(),
                    class: *class,
                    subject: subject.clone(),
                    body: body.clone(),
                    related_message: related_message.clone(),
                    state,
                    queued_by: principal.person_id.clone(),
                    queued_at: now,
                };
                if let Err(e) = self.store.commit_outbox_entry(None, entity) {
                    return self.map_store_error(e, "outbox entry");
                }
                self.executed(
                    ReceiptEvent::NotificationQueued,
                    tenant_id,
                    principal,
                    cmd,
                    entry.as_str(),
                    1,
                    now,
                    &format!(
                        "to={recipient} channel={channel:?} category={category} \
                         class={class:?} decision={decision_detail}"
                    ),
                )
            }
            Command::MarkDelivered {
                entry,
                expected_revision,
                ..
            } => {
                let mut e: OutboxEntry = load!(
                    self.store.get_outbox_entry(tenant_id, entry),
                    self.store.locate_outbox_entry(entry),
                    format!("outbox entry {entry}")
                );
                subject_check!(Some(&e.recipient));
                if e.state != OutboxState::Pending {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("outbox entry {entry}"),
                            detail: format!(
                                "state {:?} is not Pending; only a pending entry can be \
                                 reported delivered",
                                e.state
                            ),
                        },
                        now,
                    );
                }
                if e.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("outbox entry {entry}"),
                        expected: expected_revision.0,
                        actual: e.revision.0,
                    });
                }
                e.state = OutboxState::Sent;
                e.revision = e.revision.next();
                let new_rev = e.revision.0;
                let detail = format!(
                    "to={} channel={:?} category={}",
                    e.recipient, e.channel, e.category
                );
                if let Err(e2) = self.store.commit_outbox_entry(Some(*expected_revision), e) {
                    return self.map_store_error(e2, "outbox entry");
                }
                self.executed(
                    ReceiptEvent::NotificationDelivered,
                    tenant_id,
                    principal,
                    cmd,
                    entry.as_str(),
                    new_rev,
                    now,
                    &detail,
                )
            }
            Command::MarkFailed {
                entry,
                reason,
                expected_revision,
                ..
            } => {
                let mut e: OutboxEntry = load!(
                    self.store.get_outbox_entry(tenant_id, entry),
                    self.store.locate_outbox_entry(entry),
                    format!("outbox entry {entry}")
                );
                subject_check!(Some(&e.recipient));
                if e.state != OutboxState::Pending {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("outbox entry {entry}"),
                            detail: format!(
                                "state {:?} is not Pending; only a pending entry can be \
                                 reported failed",
                                e.state
                            ),
                        },
                        now,
                    );
                }
                if e.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("outbox entry {entry}"),
                        expected: expected_revision.0,
                        actual: e.revision.0,
                    });
                }
                e.state = OutboxState::Failed(reason.clone());
                e.revision = e.revision.next();
                let new_rev = e.revision.0;
                let detail = format!(
                    "to={} channel={:?} category={} reason={reason}",
                    e.recipient, e.channel, e.category
                );
                if let Err(e2) = self.store.commit_outbox_entry(Some(*expected_revision), e) {
                    return self.map_store_error(e2, "outbox entry");
                }
                self.executed(
                    ReceiptEvent::NotificationFailed,
                    tenant_id,
                    principal,
                    cmd,
                    entry.as_str(),
                    new_rev,
                    now,
                    &detail,
                )
            }
            Command::CreateDocument {
                document,
                kind,
                title,
                author,
                sections,
                ..
            } => {
                let _a: crate::identity::Person = load!(
                    self.store.get_person(tenant_id, author),
                    self.store.locate_person(author),
                    format!("person {author}")
                );
                if let Ok(Some(_)) = self.store.get_document(tenant_id, document) {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::AlreadyExists {
                            entity: format!("document {document}"),
                        },
                        now,
                    );
                }
                // Mint the body before the document points at
                // it: a document whose first revision is missing
                // would be a draft nothing can read, while an
                // orphaned ContentRevision is inert data no read
                // path reaches (every read goes through the
                // document). The DefineForm order, Phase 5.
                let revision = ContentRevision {
                    id: content_revision_id(document, 1),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    document: document.clone(),
                    content_revision: 1,
                    sections: sections.clone(),
                    revised_by: principal.person_id.clone(),
                    revised_at: now,
                };
                if let Err(e) = self.store.commit_content_revision(None, revision) {
                    return self.map_store_error(e, "content revision");
                }
                let entity = ContentDocument {
                    id: document.clone(),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    kind: kind.clone(),
                    title: title.clone(),
                    author: author.clone(),
                    current_revision: 1,
                    published_revision: None,
                    state: PublicationState::Draft,
                    created_at: now,
                    updated_at: now,
                };
                if let Err(e) = self.store.commit_document(None, entity) {
                    return self.map_store_error(e, "document");
                }
                self.executed(
                    ReceiptEvent::DocumentCreated,
                    tenant_id,
                    principal,
                    cmd,
                    document.as_str(),
                    1,
                    now,
                    &format!("kind={kind} author={author} sections={}", sections.len()),
                )
            }
            Command::ReviseDocument {
                document,
                sections,
                expected_revision,
                ..
            } => {
                let mut doc: ContentDocument = load!(
                    self.store.get_document(tenant_id, document),
                    self.store.locate_document(document),
                    format!("document {document}")
                );
                subject_check!(Some(&doc.author));
                // The revision check comes BEFORE anything is
                // minted: a stale editor's attempt leaves no
                // orphan revision behind, and the conflict names
                // the revision the winning editor created.
                if doc.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("document {document}"),
                        expected: expected_revision.0,
                        actual: doc.revision.0,
                    });
                }
                let n = doc.current_revision + 1;
                let revision = ContentRevision {
                    id: content_revision_id(document, n),
                    tenant: tenant_id.clone(),
                    revision: Revision::initial(),
                    document: document.clone(),
                    content_revision: n,
                    sections: sections.clone(),
                    revised_by: principal.person_id.clone(),
                    revised_at: now,
                };
                if let Err(e) = self.store.commit_content_revision(None, revision) {
                    return self.map_store_error(e, "content revision");
                }
                doc.current_revision = n;
                doc.revision = doc.revision.next();
                doc.updated_at = now;
                let new_rev = doc.revision.0;
                if let Err(e) = self.store.commit_document(Some(*expected_revision), doc) {
                    return self.map_store_error(e, "document");
                }
                self.executed(
                    ReceiptEvent::DocumentRevised,
                    tenant_id,
                    principal,
                    cmd,
                    document.as_str(),
                    new_rev,
                    now,
                    &format!("content_revision={n} sections={}", sections.len()),
                )
            }
            Command::PublishDocument {
                document,
                content_revision,
                expected_revision,
                ..
            } => {
                let mut doc: ContentDocument = load!(
                    self.store.get_document(tenant_id, document),
                    self.store.locate_document(document),
                    format!("document {document}")
                );
                subject_check!(Some(&doc.author));
                if doc.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("document {document}"),
                        expected: expected_revision.0,
                        actual: doc.revision.0,
                    });
                }
                if *content_revision > doc.current_revision {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("document {document}"),
                            detail: format!(
                                "content revision {content_revision} does not exist; \
                                 the latest minted revision is {}",
                                doc.current_revision
                            ),
                        },
                        now,
                    );
                }
                // The named revision must be on record, not
                // merely in range: a gap in the revision record
                // is a store inconsistency, and publishing a
                // pointer at a missing body would hand readers
                // an Unknown — refuse it here instead (the
                // SubmitForm pinned-revision discipline).
                match self.store.get_content_revision(
                    tenant_id,
                    &content_revision_id(document, *content_revision),
                ) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        return ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!(
                            "document {document} content revision {content_revision} missing"
                        )))
                    }
                    Err(e) => return self.unknown_store(e),
                }
                doc.published_revision = Some(*content_revision);
                doc.state = PublicationState::Published;
                doc.revision = doc.revision.next();
                doc.updated_at = now;
                let new_rev = doc.revision.0;
                if let Err(e) = self.store.commit_document(Some(*expected_revision), doc) {
                    return self.map_store_error(e, "document");
                }
                self.executed(
                    ReceiptEvent::DocumentPublished,
                    tenant_id,
                    principal,
                    cmd,
                    document.as_str(),
                    new_rev,
                    now,
                    &format!("content_revision={content_revision}"),
                )
            }
            Command::WithdrawDocument {
                document,
                expected_revision,
                ..
            } => {
                let mut doc: ContentDocument = load!(
                    self.store.get_document(tenant_id, document),
                    self.store.locate_document(document),
                    format!("document {document}")
                );
                subject_check!(Some(&doc.author));
                if doc.revision != *expected_revision {
                    return ExecutionOutcome::Conflict(RevisionConflict {
                        entity: format!("document {document}"),
                        expected: expected_revision.0,
                        actual: doc.revision.0,
                    });
                }
                if doc.state != PublicationState::Published {
                    return self.deny_receipted(
                        tenant_id,
                        Some(principal),
                        cmd,
                        DenyReason::InvalidState {
                            entity: format!("document {document}"),
                            detail: format!(
                                "state {:?} is not Published; only a published document \
                                 can be withdrawn",
                                doc.state
                            ),
                        },
                        now,
                    );
                }
                // The last-published revision stays on the
                // record: withdrawal changes what readers see
                // now, not what was public then.
                let last = doc.published_revision;
                doc.state = PublicationState::Withdrawn;
                doc.revision = doc.revision.next();
                doc.updated_at = now;
                let new_rev = doc.revision.0;
                if let Err(e) = self.store.commit_document(Some(*expected_revision), doc) {
                    return self.map_store_error(e, "document");
                }
                self.executed(
                    ReceiptEvent::DocumentWithdrawn,
                    tenant_id,
                    principal,
                    cmd,
                    document.as_str(),
                    new_rev,
                    now,
                    &format!(
                        "last_published_revision={}",
                        last.map(|n| n.to_string())
                            .unwrap_or_else(|| "none".to_string())
                    ),
                )
            }
            Command::QueueForSync {
                entity_kind,
                entity_id,
                ..
            } => self.execute_sync_transition(
                principal,
                tenant_id,
                cmd,
                *entity_kind,
                entity_id,
                SyncState::PendingSync,
                ReceiptEvent::SyncQueued,
                now,
            ),
            Command::WithdrawFromSync {
                entity_kind,
                entity_id,
                ..
            } => self.execute_sync_transition(
                principal,
                tenant_id,
                cmd,
                *entity_kind,
                entity_id,
                SyncState::LocalOnly,
                ReceiptEvent::SyncWithdrawn,
                now,
            ),
            Command::CreateTenant { .. } => {
                unreachable!("CreateTenant handled by its own path")
            }
        }
    }

    /// One posture transition, shared by the two sync commands:
    /// the target entity must exist under this tenant's
    /// boundary (elsewhere is a violation, nowhere is a
    /// not-found — posture for a phantom is refused), the
    /// transition must be an edge of the one table
    /// ([`SyncState::can_transition_to`]), and the record —
    /// created on first use, since absence is `LocalOnly` —
    /// commits against its own expected revision. The
    /// entity's own revision is never touched: posture is
    /// bookkeeping about the entity, not a mutation of it.
    #[allow(clippy::too_many_arguments)]
    fn execute_sync_transition(
        &mut self,
        principal: &AuthenticatedPrincipal,
        tenant_id: &TenantId,
        cmd: &Command,
        kind: SyncEntityKind,
        entity_id: &str,
        target: SyncState,
        event: ReceiptEvent,
        now: i64,
    ) -> ExecutionOutcome {
        let what = format!("{} {entity_id}", kind.name());
        match self.entity_presence(tenant_id, kind, entity_id) {
            Ok(EntityPresence::Here) => {}
            Ok(EntityPresence::Elsewhere(other)) => {
                return ExecutionOutcome::BoundaryViolation(BoundaryViolation {
                    entity: what,
                    entity_tenant: other,
                    context_tenant: tenant_id.clone(),
                })
            }
            Ok(EntityPresence::Nowhere) => {
                return self.deny_receipted(
                    tenant_id,
                    Some(principal),
                    cmd,
                    DenyReason::NotFound { entity: what },
                    now,
                )
            }
            Err(e) => return self.unknown_store(e),
        }
        let existing = match self.store.get_sync_record(tenant_id, kind, entity_id) {
            Ok(r) => r,
            Err(e) => return self.unknown_store(e),
        };
        let current = existing
            .as_ref()
            .map(|r| r.state)
            .unwrap_or(SyncState::LocalOnly);
        if !current.can_transition_to(target) {
            return self.deny_receipted(
                tenant_id,
                Some(principal),
                cmd,
                DenyReason::InvalidState {
                    entity: what,
                    detail: format!("sync state {current:?} cannot become {target:?}"),
                },
                now,
            );
        }
        let (expected, revision) = match &existing {
            Some(r) => (Some(r.revision), r.revision.next()),
            None => (None, Revision::initial()),
        };
        let record = SyncRecord {
            tenant: tenant_id.clone(),
            revision,
            entity_kind: kind,
            entity_id: entity_id.to_string(),
            state: target,
        };
        if let Err(e) = self.store.commit_sync_record(expected, record) {
            return self.map_store_error(e, "sync record");
        }
        self.executed(
            event,
            tenant_id,
            principal,
            cmd,
            entity_id,
            revision.0,
            now,
            &format!("kind={} from={current:?} to={target:?}", kind.name()),
        )
    }

    /// The principal's effective capabilities in a tenant: direct
    /// grants plus the capabilities of every role on every *active*
    /// membership they hold in the tenant. A suspended membership
    /// contributes nothing (autopsy row 8: suspension releases the
    /// member's commitments; authority pauses with it).
    fn effective_capabilities(
        &self,
        tenant: &TenantId,
        person: &PersonId,
    ) -> Result<Vec<Capability>, StoreError> {
        let mut caps = Vec::new();
        for grant in self.store.grants_for(tenant, person)? {
            caps.push(grant.capability);
        }
        for membership in self.store.memberships_of_person(tenant, person)? {
            if membership.state != MembershipState::Active {
                continue;
            }
            for role_name in &membership.roles {
                if let Some(role) = self.store.get_role_by_name(tenant, role_name)? {
                    caps.extend(role.capabilities.iter().cloned());
                }
            }
        }
        Ok(caps)
    }

    fn append_receipt(&mut self, draft: ReceiptDraft) -> Result<Receipt, StoreError> {
        let existing = self.store.receipts()?;
        let (seq, prev) = match existing.last() {
            Some(r) => (r.seq + 1, r.id.clone()),
            None => (0, "GENESIS".to_string()),
        };
        let receipt = Receipt::seal(draft, seq, prev);
        self.store.append_receipt(receipt.clone())?;
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn executed(
        &mut self,
        event: ReceiptEvent,
        tenant: &TenantId,
        principal: &AuthenticatedPrincipal,
        cmd: &Command,
        entity: &str,
        revision: u64,
        now: i64,
        detail: &str,
    ) -> ExecutionOutcome {
        match self.append_receipt(ReceiptDraft {
            event,
            tenant: tenant.clone(),
            actor: principal.person_id.clone(),
            action: cmd.required_capability().action.to_string(),
            entity: entity.to_string(),
            revision,
            timestamp: now,
            detail: detail.to_string(),
        }) {
            Ok(r) => ExecutionOutcome::Executed(r),
            Err(e) => ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}"))),
        }
    }

    /// Record a denial on the tenant's chain (best effort: if the
    /// log itself is failing, the denial still stands) and return it.
    fn deny_receipted(
        &mut self,
        tenant: &TenantId,
        principal: Option<&AuthenticatedPrincipal>,
        cmd: &Command,
        reason: DenyReason,
        now: i64,
    ) -> ExecutionOutcome {
        let actor = principal
            .map(|p| p.person_id.clone())
            .unwrap_or_else(|| PersonId::new("unauthenticated"));
        let _ = self.append_receipt(ReceiptDraft {
            event: ReceiptEvent::AuthorizationDenied,
            tenant: tenant.clone(),
            actor,
            action: cmd.required_capability().action.to_string(),
            entity: String::new(),
            revision: 0,
            timestamp: now,
            detail: format!("{reason:?}"),
        });
        ExecutionOutcome::Denied(reason)
    }

    fn unknown_store(&self, e: StoreError) -> ExecutionOutcome {
        ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(format!("{e:?}")))
    }

    fn map_store_error(&self, e: StoreError, what: &str) -> ExecutionOutcome {
        match e {
            StoreError::RevisionConflict {
                expected, actual, ..
            } => ExecutionOutcome::Conflict(RevisionConflict {
                entity: what.to_string(),
                expected,
                actual,
            }),
            StoreError::AlreadyExists { entity } => {
                ExecutionOutcome::Denied(DenyReason::AlreadyExists { entity })
            }
            StoreError::Unavailable(detail) => {
                ExecutionOutcome::Unknown(UnknownReason::StoreUnavailable(detail))
            }
            StoreError::CorruptLog { line, detail } => ExecutionOutcome::Unknown(
                UnknownReason::StoreUnavailable(format!(
                    "corrupt append log at line {line}: {detail}"
                )),
            ),
        }
    }
}

/// Materialise a `Role` entity from a tenant configuration
/// definition. Subject scope comes from the definition: roles that
/// may act on any subject get `Any`; the rest get `SelfOnly`
/// (which constrains only subject-bearing commands).
fn materialise_role(tenant: &TenantId, def: &RoleDefinition) -> crate::capability::Role {
    let subject_scope = if def.any_subject {
        crate::capability::SubjectScope::Any
    } else {
        crate::capability::SubjectScope::SelfOnly
    };
    let capabilities = def
        .capability_actions
        .iter()
        .map(|action| Capability {
            action: action.clone(),
            object_type: object_type_for_action(action)
                .unwrap_or("Unknown")
                .to_string(),
            object_scope: crate::capability::ObjectScope::Any,
            subject_scope: subject_scope.clone(),
            tenant_scope: tenant.clone(),
            mutation_class: MutationClass::Write,
            constraints: Default::default(),
            expiry: None,
        })
        .collect();
    crate::capability::Role {
        id: RoleId::new(format!("{}/{}", tenant.as_str(), def.name)),
        tenant: tenant.clone(),
        revision: Revision::initial(),
        name: def.name.clone(),
        capabilities,
    }
}

/// The id of the entity a command primarily acts on (for object
/// scope checks).
fn command_object_id(cmd: &Command) -> String {
    match cmd {
        Command::CreateTenant { tenant, .. } => tenant.to_string(),
        Command::CreatePerson { person, .. } => person.to_string(),
        Command::CreateOrganization { organization, .. } => organization.to_string(),
        Command::GrantMembership { membership, .. } => membership.to_string(),
        Command::AssignRole { membership, .. } => membership.to_string(),
        Command::CreateProject { project, .. } => project.to_string(),
        Command::CreateWorkOrder { work_order, .. } => work_order.to_string(),
        Command::AssignWorkOrder { work_order, .. } => work_order.to_string(),
        Command::AcceptAssignment { assignment, .. } => assignment.to_string(),
        Command::DeclineAssignment { assignment, .. } => assignment.to_string(),
        Command::CompleteWorkOrder { work_order, .. } => work_order.to_string(),
        Command::VerifyWorkOrder { work_order, .. } => work_order.to_string(),
        Command::RejectAssignment { assignment, .. } => assignment.to_string(),
        Command::AddDependency { dependency, .. } => dependency.to_string(),
        Command::RemoveDependency { dependency, .. } => dependency.to_string(),
        Command::CreateMilestone { milestone, .. } => milestone.to_string(),
        Command::AchieveMilestone { milestone, .. } => milestone.to_string(),
        Command::CreatePlace { place, .. } => place.to_string(),
        Command::CreateEvent { event, .. } => event.to_string(),
        Command::DefineSchedule { schedule, .. } => schedule.to_string(),
        Command::ReserveOccurrence { occurrence, .. } => occurrence.to_string(),
        Command::CancelReservation { reservation, .. } => reservation.to_string(),
        Command::RegisterResource { resource, .. } => resource.to_string(),
        Command::PostNeed { need, .. } => need.to_string(),
        Command::PostOffer { offer, .. } => offer.to_string(),
        Command::AcceptOffer { offer, .. } => offer.to_string(),
        Command::FulfilCommitment { commitment, .. } => commitment.to_string(),
        Command::CancelCommitment { commitment, .. } => commitment.to_string(),
        Command::RecordObservation { observation, .. } => observation.to_string(),
        Command::DefineForm { form, .. } => form.to_string(),
        Command::SubmitForm { submission, .. } => submission.to_string(),
        Command::ReviewSubmission { submission, .. } => submission.to_string(),
        Command::AttachFile { file, .. } => file.to_string(),
        Command::GrantFileAccess { file, .. } => file.to_string(),
        Command::RevokeFileAccess { grant, .. } => grant.to_string(),
        Command::SendMessage { message, .. } => message.to_string(),
        Command::SetNotificationPreference { preference, .. } => preference.to_string(),
        Command::QueueNotification { entry, .. } => entry.to_string(),
        Command::MarkDelivered { entry, .. } => entry.to_string(),
        Command::MarkFailed { entry, .. } => entry.to_string(),
        Command::CreateDocument { document, .. } => document.to_string(),
        Command::ReviseDocument { document, .. } => document.to_string(),
        Command::PublishDocument { document, .. } => document.to_string(),
        Command::WithdrawDocument { document, .. } => document.to_string(),
        Command::QueueForSync { entity_id, .. } => entity_id.clone(),
        Command::WithdrawFromSync { entity_id, .. } => entity_id.clone(),
    }
}

/// Reachability along blocks-edges: does `from` reach `target`
/// by following "X blocks Y" edges? Used to refuse cycles when
/// adding a dependency: the graph stays acyclic by construction,
/// so this walk always terminates.
fn dependency_reaches(
    edges: &[Dependency],
    from: &crate::id::WorkOrderId,
    target: &crate::id::WorkOrderId,
) -> bool {
    let mut seen: BTreeSet<&crate::id::WorkOrderId> = BTreeSet::new();
    let mut frontier: Vec<&crate::id::WorkOrderId> = vec![from];
    while let Some(node) = frontier.pop() {
        if node == target {
            return true;
        }
        if !seen.insert(node) {
            continue;
        }
        for edge in edges.iter().filter(|d| &d.blocker == node) {
            frontier.push(&edge.blocked);
        }
    }
    false
}

/// The subject a command carries on its face, when it has one
/// (no state load needed). Subject-bearing commands whose subject
/// lives in state (accept / complete / assign-role) are checked
/// again in the kernel-authorization stage.
fn command_carried_subject(cmd: &Command) -> Option<&PersonId> {
    match cmd {
        Command::GrantMembership { person, .. } => Some(person),
        Command::ReserveOccurrence { person, .. } => Some(person),
        Command::PostNeed { person, .. } => Some(person),
        Command::PostOffer { person, .. } => Some(person),
        Command::RecordObservation { person, .. } => Some(person),
        Command::SubmitForm { person, .. } => Some(person),
        Command::AttachFile { owner, .. } => Some(owner),
        Command::SendMessage { sender, .. } => Some(sender),
        Command::SetNotificationPreference { person, .. } => Some(person),
        Command::QueueNotification { recipient, .. } => Some(recipient),
        Command::CreateDocument { author, .. } => Some(author),
        // MarkDelivered / MarkFailed carry no subject on their
        // face: their subject (the entry's recipient) lives in
        // state and is checked in the kernel-authorization
        // stage.
        // ReviewSubmission and GrantFileAccess/RevokeFileAccess
        // carry no subject on their face: their subjects (the
        // submitter, the file's owner) live in state and are
        // checked in the kernel-authorization stage.
        // ReviseDocument / PublishDocument / WithdrawDocument
        // carry no subject on their face: their subject (the
        // document's author) lives in state and is checked in
        // the kernel-authorization stage.
        _ => None,
    }
}

/// Full capability check with the state-loaded subject, for the
/// kernel-authorization stage.
fn subject_permitted(
    candidates: &[&Capability],
    cmd: &Command,
    tenant: &TenantId,
    principal: &AuthenticatedPrincipal,
    subject: Option<&PersonId>,
    now: i64,
) -> bool {
    let required = cmd.required_capability();
    let req = CapabilityRequest {
        action: required.action,
        object_type: required.object_type,
        object_id: Some(&command_object_id(cmd)),
        subject,
        tenant,
        principal: &principal.person_id,
        now,
    };
    candidates.iter().any(|c| c.permits(&req))
}
