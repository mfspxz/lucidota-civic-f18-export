//! The receipt chain (mission §34).
//!
//! One receipt per executed command, content-addressed and
//! hash-chained, in the shape the organelle fabric's host receipts
//! already prove (005 §11): `id` = sha256 over the canonical JSON
//! of every other field; `prev` links to the previous receipt id,
//! `"GENESIS"` at the head. `verify_chain` recomputes the whole
//! chain; tampering fails. Receipts that cross a trust boundary
//! (mesh, Phase 10) get wrapped in the `lucidota-receipt/1`
//! envelope at the boundary — this chain is the one receipt model,
//! not a second one.
//!
//! Denials after tenant resolution are also receipted
//! (`AuthorizationDenied`), following the host's doctrine that
//! denials and failures are receipted too. Denials *before* tenant
//! resolution (missing / unknown / ambiguous tenant) cannot join a
//! tenant's chain and are not receipted — see ST-01's test, which
//! requires those paths to leave the store byte-identical.

use crate::id::{PersonId, TenantId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain receipt events. The first eleven are mission §34's
/// chain, verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReceiptEvent {
    TenantCreated,
    PersonCreated,
    OrganizationCreated,
    MembershipGranted,
    RoleGranted,
    ProjectCreated,
    WorkOrderCreated,
    AssignmentCreated,
    AssignmentAccepted,
    WorkOrderCompleted,
    WorkOrderVerified,
    /// An authorized-context command was denied. Carries the reason
    /// in the receipt's `detail`.
    AuthorizationDenied,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// Position in the chain, starting at 0.
    pub seq: u64,
    /// sha256 over the canonical JSON of all fields except `id`.
    pub id: String,
    /// Previous receipt id, or "GENESIS".
    pub prev: String,
    pub event: ReceiptEvent,
    pub tenant: TenantId,
    /// The principal who acted.
    pub actor: PersonId,
    /// The command action, e.g. "workorder.complete".
    pub action: String,
    /// The entity the command acted on (id string).
    pub entity: String,
    /// The entity's revision after the mutation (0 for denials).
    pub revision: u64,
    /// Caller-supplied time (unix seconds). The core never reads
    /// a clock.
    pub timestamp: i64,
    /// Free-form detail: deny reasons, role names, vocabulary —
    /// evidence, never authority.
    pub detail: String,
}

/// A receipt before it is sealed into the chain: everything
/// except `seq`, `prev`, and the content `id`, which the chain
/// position determines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptDraft {
    pub event: ReceiptEvent,
    pub tenant: TenantId,
    pub actor: PersonId,
    pub action: String,
    pub entity: String,
    pub revision: u64,
    pub timestamp: i64,
    pub detail: String,
}

impl Receipt {
    /// Seal a draft at a chain position: compute the content id
    /// and produce the receipt.
    pub fn seal(draft: ReceiptDraft, seq: u64, prev: String) -> Receipt {
        let id = Self::compute_id(
            seq,
            &prev,
            draft.event,
            &draft.tenant,
            &draft.actor,
            &draft.action,
            &draft.entity,
            draft.revision,
            draft.timestamp,
            &draft.detail,
        );
        Receipt {
            seq,
            id,
            prev,
            event: draft.event,
            tenant: draft.tenant,
            actor: draft.actor,
            action: draft.action,
            entity: draft.entity,
            revision: draft.revision,
            timestamp: draft.timestamp,
            detail: draft.detail,
        }
    }

    /// Compute the content id for a receipt body.
    #[allow(clippy::too_many_arguments)]
    fn compute_id(
        seq: u64,
        prev: &str,
        event: ReceiptEvent,
        tenant: &TenantId,
        actor: &PersonId,
        action: &str,
        entity: &str,
        revision: u64,
        timestamp: i64,
        detail: &str,
    ) -> String {
        // serde_json without preserve_order serialises maps with
        // sorted keys; a struct serialises in field order. Either
        // way the encoding is deterministic for a fixed shape.
        let body = serde_json::json!({
            "seq": seq,
            "prev": prev,
            "event": event,
            "tenant": tenant,
            "actor": actor,
            "action": action,
            "entity": entity,
            "revision": revision,
            "timestamp": timestamp,
            "detail": detail,
        });
        let canonical = serde_json::to_string(&body).expect("receipt body serialises");
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }

    pub fn recompute_id(&self) -> String {
        Self::compute_id(
            self.seq,
            &self.prev,
            self.event,
            &self.tenant,
            &self.actor,
            &self.action,
            &self.entity,
            self.revision,
            self.timestamp,
            &self.detail,
        )
    }
}

/// Verify an entire chain: sequence numbers, prev links, and every
/// content id recomputed. Returns the number of receipts verified.
pub fn verify_chain(receipts: &[Receipt]) -> Result<u64, String> {
    let mut prev = "GENESIS".to_string();
    for (i, r) in receipts.iter().enumerate() {
        if r.seq != i as u64 {
            return Err(format!("receipt {i}: seq {} out of order", r.seq));
        }
        if r.prev != prev {
            return Err(format!("receipt {i}: prev link broken"));
        }
        if r.id != r.recompute_id() {
            return Err(format!("receipt {i}: content id mismatch (tampered)"));
        }
        prev = r.id.clone();
    }
    Ok(receipts.len() as u64)
}
