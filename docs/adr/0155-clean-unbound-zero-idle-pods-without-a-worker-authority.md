# ADR-0155: Clean unbound zero-idle Pods without a worker authority

- **Status:** Proposed
- **Date:** 2026-11-29
- **Deciders:** DaKasa platform maintainers
- **Scope:** Core / Native workload lifecycle
- **Supersedes:** —
- **Superseded by:** —

## Context

A signed Native Deployment may legitimately desire zero before any Native VM
has been reserved. A still unbound Pod from that Deployment has no Worker
Attempt, admission, Node or provider identity. Reusing the Member lifecycle by
inventing those identities would manufacture authority and prevent convergence
at zero. KEDA continues to own the Deployment scale; direct Pod deletion guards
continue to apply.

## Decision

Use a separate `workload_zero_idle_v1` permit family, durable observation UUIDs
and a policy/contract owner lease. Its protected factory accepts only actual
policy, catalog, Source and workload transport bindings. It has no Worker,
Phase, Creator or provider port and cannot construct a verified Member fence.

Independently verify System's retained signed custody and complete actual
Namespace, Deployment, ReplicaSet, Pod and PDB originals between two associated
host observations. Verify the API and transport certificate chains and the full
protected revision binding with the selected signed catalog. Enforcement,
legacy-controller and owner-enrollment facts remain outside this distinct
schema. An actual positive desired count is useful only for observation and
UID closure; it never supplies an Eviction candidate.

Issue only for a signed zero-idle contract, actual desired zero, one currently
unbound Pod UID/resourceVersion and its approved revision. Re-read before
redemption, retain the original deadline and perform the final database clock
check after policy/catalog, owner, revision and realm/Pod locks. Clamp the
original deadline to every actual evidence expiry and at most thirty seconds.

Share a realm/Pod advisory arbiter with Member Bind and Evict. Persist one SDK
dispatch; only the original atomic redemption returns a private token. Every
read reports false authorization flags. The SDK repeats current Pod, workload,
PDB and storage preflight after redemption and sends one policy/v1 Eviction.
It retains the original before interpreting it. An HTTP success proves neither
Pod absence nor provider/billing closure.

Encrypt original custody and verified snapshots in the durable journal.
Historical receiving does not refresh authorization. Close exposed custody
only from an authenticated original proving no request was sent, or a new
complete namespace inventory proving that the immutable old UID is absent.
An explicit issuer cancellation must atomically prove that no redemption token
was exposed and retain its new verified cut. Time alone releases no right.
Retain the closure's actual request and snapshot digest. A lost result remains
UNKNOWN until independent closure; an owner shutdown retains receiving keys
and dependencies if original custody cannot join.

Keep the existing SDK capabilities and reader/writer role listeners. Private
configuration selects two distinct workload binding names with the same
actual adapter, Source and scope pins as their Member roles. The fixed callback
path is `/internal/capacity/native-workers/workload-eviction-permits/`; it exposes
only read, redeem and receive. Reconciliation remains Go-only. Absence of the
optional protected configuration preserves the existing behavior.

## Consequences

Zero-idle cleanup can converge without creating a VM or weakening the stock
scheduler and Pod deletion guards. The separate factory, custody, SQL history
and lifecycle must be qualified together with their SDK/System counterparts.
This protocol does not grant provider retirement, claim unlimited provider
capacity or establish production readiness by Source publication alone.

## Related

- ADR-0153 (retained signed workload revision history)
- ADR-0154 (distinct admitted-worker shrink authority)
