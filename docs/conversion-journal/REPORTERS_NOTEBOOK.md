# Reporter's Notebook — Civic OS conversion

Short observations, captured while coding (mission §19).
Chronological; never rewritten, only appended to.

## Phase 1 — tenancy/identity core (2026-11-24)

Interesting:
`AuthenticatedPrincipal` — the one type §5 makes canonical —
took ~40 lines to define. Three generations of estate key
machinery (keystore, AdhKey, host grants) all stop one step
short of *person*. The gap was never effort; it was that nobody
had needed the type by name before.

Interesting:
MutationClass was a genuine drop-in. civic-core depends on
organelle-manifest by path and `Capability.mutation_class` *is*
the fabric enum. Zero adaptation code. This is what the
conversion thesis looks like when it works.

Bad result:
Expected organelle-host to absorb the §24 pipeline (005 called
it FITS, stage for stage). It could not absorb Phase 1's core,
because the host's grants are capability *strings*
(`Vec<String>` in the invocation binding) and §6 capabilities
are scoped, expiring, constraint-carrying values. Encoding them
as strings would repeat the stringly-typed move §14 forbids.
Phase 1 implements the pipeline natively in civic-core; host
binding is an open adapter task. Required ~1,400 lines of kernel
the map hoped to reuse. The thesis takes a real hit here —
recorded, not smoothed.

Bad result (smaller):
Same shape, policy side: ref-policy-gate evaluates ordered
gates over named numeric inputs; §7 policy is requirements over
capabilities. TenantPolicy is a small native type; the gate
composition is owed. Two of 005's "thin compositions" were not
thin.

Interesting:
The bootstrap problem is real and the source had it too — it
solved it with a default tenant and admin booleans. Ours:
deployment grants at kernel bind + a founder grant inside the
CreateTenant transaction, both inspectable data. "Who authorised
the first admin?" now has a receipt-shaped answer.

Security:
ST-01 became structural in a way the test then proved for free:
a request denied at tenant resolution cannot even append a
denial receipt, because receipts live on a tenant's chain and
there is no tenant yet. The store-digest assertion (byte-
identical after absent/unknown/ambiguous attempts) passes
because there is no code path that could make it fail.

Interesting:
Suspension fell out of a definition. Effective capabilities =
grants ∪ roles over *active* memberships; a suspended membership
contributes nothing, so "suspension pauses authority" needed no
code of its own. Autopsy row 8's release semantics will still
need explicit work when commitments land (Phase 4), but the
authority half was free.

Interesting:
The append-log store needed no format design. Because every
commit already carries an expected revision, a replay line is
just the committed entity, and the expected revision on replay
is `revision - 1`. The §9 contract designed the log format
before anyone wrote it.

Interesting:
Clippy caught the design, once: `Receipt::compute_id` and the
kernel's receipt appender grew to 9–10 arguments and the gate
refused them. The fix was a type the domain wanted anyway —
`ReceiptDraft` (a receipt before chain position seals it). The
lint improved the model; noted because §38's gates are usually
described as hygiene, and this one was architecture.

Unknown:
Whether the host's grant payload can grow typed capabilities
without a manifest v2 (005's open question). Phase 1 routed
around it. Phase 8/10 will have to answer it.
