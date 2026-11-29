# ADR-0154: Retire admitted Native workers with an owned shrink parent

- **Status:** Proposed
- **Date:** 2026-11-29
- **Deciders:** DaKasa platform owner
- **Scope:** Native worker member retirement and zero-idle workloads
- **Supersedes:** —
- **Superseded by:** —

## Context

The member recovery path closes workers which never completed admission. Its
Abort parent rejects a completed release of quarantine. An admitted worker
therefore needs a distinct authorization before the planner can reduce its pool.
The workload's replica controller can independently desire zero while unbound
Pods still exist. Neither a minimum replica bound nor an active-Pod count proves
that an admitted Node is empty or safe to destroy.

## Decision

Use the real planner's separately claimed down intent and retained dispatch as
the immutable parent of an admitted retirement plan. The public provider action
remains `destroy_native_worker`; the optional destroy-only origin
`admitted_retirement_v1` selects a separate fixed read/redeem/receive resource.
Omission retains the pre-admission protocol. Reads always return both permission
flags false. Only the protected Go owner can select, issue, dispatch or reconcile
this plan. It cannot borrow an AbortPermit or renew an issued child's deadline.

Keep the ordered sequence cordon, PDB-aware UID/RV Eviction, independent zero ALL
target Pods, one provider dispatch with private original custody, independent
physical absence and closed ancillary charges, actual Node deletion, registry
CAS and network removal. Commit the final absent Attempt, live-IPAM release,
retained plan and composed destroyed events together. Unknown exposure, missing
originals, changed policy/epoch/catalog, rebound and incomplete reads retain HOLD.

Retain the original target, decision digest and down hysteresis while continuing
an owned shrink. Re-read all protected demand ranges and actual remaining useful
capacity. An owned cordon does not restart the down clock or fabricate useful
capacity. Every effect also requires a fresh independently verified current cut
and the database clock after the last locks.

Sign zero-idle as an explicit `zero_idle` PodContract opt-in. False/omitted keeps
the old encoding and minimum of one; true requires minimum zero. Seal the actual
Deployment UID/RV/generations, desired count, active revision and complete minimal
workload roster from the same cut. Preserve Pending, terminal and deleting Pods,
empty node/phase facts and changed-label owner claims. PDB/storage checks remain
separate real member reads. A signed actual DP0 is observable but cannot authorize
Bind. Its unbound/off-target Pending Pods are retained for separate cleanup and
are not up-demand. All target-Node Pods still prevent provider destruction.

Serialize member Bind/Eviction and workload-only cleanup through the same realm
and Pod UID arbiter. Issued, redeemed and UNKNOWN rights remain barriers after
expiry. Cancel only rights with proof that neither dispatch nor redemption began.

## Consequences

The production installer and protected runtimes remain mandatory; DTOs, file
flags, startup arrays and synthetic CI facts cannot install authority. The
file-backed constructor retains the concrete network runtime. Its small internal
Go port permits explicitly synthetic external SDK fixtures in PostgreSQL CI.

Private originals use distinct AEAD purposes and immutable token joins. Receiving
after expiry preserves custody only. Stop/seal joins borrowers and original tails
before releasing keys or lower dependencies. Supported ordinary formatting and
JSON paths redact opaque carriers; formatting a struct value with `%p` remains
unsupported. Historical Go/TLS copies are not promised to be erased.

Each child is bounded by the original dispatch, current shrink lease, current
facts and its own immutable deadline. An unresolved exposed right is retained;
there is no timeout-to-absence, automatic replay or fallback to pre-admission
recovery. Finite roster/custody bounds remain explicit. Source authorship and CI
fixtures do not establish provider deletion, live billing closure or adoption.

## Related

- ADR-0152 (current independent member authority)
- ADR-0153 (approved workload revision identity)
- scratch: docs/superpowers/2026-11-29-native-admitted-retirement-handoff.md
