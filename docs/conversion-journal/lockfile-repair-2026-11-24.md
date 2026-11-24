# Lockfile Repair — STOPPED at the brief's own gate (2026-11-24)

Lane: lockfile-repair (verification first; commit only on a
clean verdict). Question: headcheck-2026-11-24.md proved
HEAD's committed `Cargo.lock` is stale by two dependency
edges (civic-host's committed `Cargo.toml` declares
`civic-organelle` + `organelle-host`; the committed lock
lists neither), and a regenerated lock sits uncommitted in
the main worktree. Is that candidate exactly the
regeneration of HEAD's committed manifests — the only
condition under which this lane was to commit it?

## Verdict

**NOT COMMITTED — the stop condition fired.** The
candidate lock is the faithful regeneration of the
*worktree* manifests, not of HEAD's. Its diff against the
committed lock is +4 lines, not +2: alongside the two
edges HEAD is owed (`civic-organelle`, `organelle-host`)
it carries two more — `civic-project` and `civic-skin` —
that no committed manifest declares. Committing it would
put a lock in HEAD that HEAD's own `--locked` check
rejects (proven below, exit 101). Nothing was committed;
the candidate is left exactly as found (` M Cargo.lock`,
byte-identical before and after this lane).

## The three lock states (all measured in a pristine export)

Method: detached `git worktree` export of HEAD `d82066b`
into `~/workspace/civic-lockrepair-scratch/` (committed
content only), cargo sequential, RAM gate held (≥1.7 GB
available throughout). Scratch removed clean at the end.

| Lock | sha256 | Against HEAD's manifests |
|---|---|---|
| Committed at HEAD | `884d7e3540cd…` | `cargo check --locked --workspace` → exit 101 (stale, as headcheck found) |
| Worktree candidate | `da7591ef4d64…` | `cargo check --locked --workspace` → exit 101 (not HEAD's regeneration) |
| Regenerated from HEAD in scratch | `93cc0a0ea4bc…` | `cargo metadata --locked` → exit 0; `cargo check --locked --workspace` → exit 0 (full workspace, 5m21s) |

Diffs, exactly:

- Regenerated vs committed: **+2 lines only** — 
  `"civic-organelle",` and `"organelle-host",` added to
  civic-host's `dependencies` list. No transitive
  consequences (both packages already stand as lock
  entries). This is the lock HEAD-as-committed wants.
- Candidate vs regenerated: **+2 lines only** —
  `"civic-project",` and `"civic-skin",` in the same
  list. This is the whole of the excess.

## Whose edges the extra two are

The main worktree's uncommitted `crates/civic-host/
Cargo.toml` diff adds exactly `civic-project` and
`civic-skin` path dependencies to civic-host — the
hosted-skin wiring (follow-up 15: a host route serving
the civic-skin page needs civic-project's projection
view and civic-skin's renderer; follow-up 15's untracked
`crates/civic-tools/tests/serve_skin.rs` stands in the
same worktree, and headcheck already named that suite as
follow-up 15's). Some lane's ordinary cargo run in the
shared worktree then regenerated the lock against those
edited manifests. The candidate is correct — for the
tree as the siblings are building it. It is not correct
for HEAD as committed, and this lane commits nothing on
a contested base.

## The obligation, restated for whoever lands it

- When follow-up 15's `crates/civic-host/Cargo.toml`
  change commits, this candidate lock (or a fresh
  regeneration, which must then equal it) should be
  committed with it: at that point its diff against the
  stale committed lock is +4 lines, every one of them
  declared in the manifest it lands beside.
- A lock for HEAD-as-it-stands also exists and is
  reproducible in one cargo run at HEAD (sha256
  `93cc0a0ea4bc…`, +2 lines). Committing that instead is
  a coordinator call this lane does not take: the
  brief's condition named the candidate, the candidate
  failed it, and substituting a different lock would
  paper over the fact that two lanes' work is entangled
  in one uncommitted file.

## Disclosures

Diagnosis and record only: no code fixed, no lock
committed, no sibling file touched — the main worktree's
`Cargo.lock` sha256 is identical at lane start and lane
end (`da7591ef4d64…`), and its `git status` is unchanged.
The scratch worktree's regenerated lock was restored
before removal; the removal was a plain
`git worktree remove` on a verified-clean tree.

## §16 row

Lockfile repair | the uncommitted candidate lock vs
HEAD's committed manifests | STOPPED, not committed:
candidate = worktree regeneration (+4 lines: HEAD's 2 +
follow-up 15's 2), `--locked` rejects it at HEAD
(exit 101); HEAD's own regeneration (+2 lines, sha256
`93cc0a0ea4bc…`) proven `--locked`-clean (metadata +
full check, exit 0) | receipts lr-001, lr-002.
