# ADR-0156: Own Native profile transitions with one durable parent

- **Status:** Proposed
- **Date:** 2026-11-30
- **Deciders:** Giovanni Martins
- **Scope:** Core Native capacity planner, private runtime and custody
- **Supersedes:** —
- **Superseded by:** —

## Context

An ordinary Native pool intentionally refuses mixed profiles. A cheaper offer
cannot therefore be adopted by changing the pool label or issuing a normal grow
followed by an unrelated drain. Those operations would lose the original demand
decision, undercount overlap charges and permit competing controllers to borrow
old rights after their leases expire. An empty pool also needs an independently
authorized registry CAS before a different profile can be created.

## Decision

Use the explicit optional `native_worker_profile_transition_v1` lifecycle
binding to install one protected, durable transition owner. Omission preserves
ordinary planning and its strict pool checks. Both the empty path and the live
overlap path belong to this mode; enabling only the empty path is insufficient.

Give the transition separate reader and registry-writer instances, catalog
tuples, types, principals and protected RPC configuration. Preserve the ordinary
pool/member/provider installations. The new reader retains a complete registry
and ALL-Node inventory, including unregistered claimants and registrations whose
Nodes are absent. Neither an omitted list nor an ordinary-reader failure proves
emptiness. Hash the exact registry annotation string, not a normalized object.

The planner makes the original profile/target decision. Reserve the entire
replacement group and its overlap charges before introducing any new child.
Choose replacement units conservatively from the original target and both the
incumbent CPU and memory vectors. This resource bound is not a business workload
or throughput equivalence claim. Preserve every unrelated reservation and
UNKNOWN effect, with no expiry filter or boolean coverage that hides extras.

Migration 126 retains the immutable original prepare, initial admitted cohort,
reservation and decision separately from the current controller claim. Each new
child has a new UUID and captures the exact current claim and original caller
deadline under the publication, market, owner, dispatch and row locks. Use a
fresh database clock after the last lock. Same-holder availability may renew
within the actual dispatch lease; already issued contexts never gain time.

The empty path performs its one registry CAS, independently observes the exact
returned Lease and then grows. The overlap path grows and independently proves
useful replacement CPU/memory before cordoning and gracefully evicting the old
admitted cohort. Reuse admitted retirement's distinct authorization and original
provider send, billing, Node deletion, registry retirement and network closure.
The public admitted-provider context stays in its own family. A private typed
profile parent must never fabricate a drain intent or borrow pre-admission Abort
authority. Final profile CAS follows settlement of every incumbent and closure
of all old rights and originals. Final promotion additionally requires a fresh,
independent ordinary pool read of the unmixed replacement group.

Preserve migration 124/125 files. Migration 126 adds explicit profile branches
to their current guards and restores the exact former definitions on Down only
when all 126 history is empty. Historical plan headers remain immutable. A real
takeover requires every old family/right/original closed, monotone owner fencing,
an actual new dispatch and an append-only claim-change journal retaining the
encrypted current inputs. A header, newer fence or elapsed TTL alone grants
nothing. Late custody remains receivable after ownership and caller expiry.

Use fixed Main HTTPS machine callbacks for profile permits. The three SDK input
selectors contain no target, URL, credential, profile decision or purported
proof. Read flags are always false. Only a separately redeemed opaque permit
enables one write. Commit the single dispatch slot before the synchronous RPC.
Retain the exact bounded Lease response bytes before interpretation, including
partial or missing ACK custody. Reconciliation performs GETs and never retries
an ambiguous write. Explicit never-exposed cancellation requires fresh actual
facts; expiry cannot cancel a redeemed or UNKNOWN right.

Protect private originals with a separately owned 32-byte AEAD key and exact
Source/policy/context/purpose bindings. Shutdown seals new effects, joins
workflows and ALL physical custody families, then releases keys and clients.
Value copies share lifetime fences and redact private carriers. SQL JSONB object
member order is semantic; canonical typed emission/hashing remains stable, while
closed keys, duplicate/null refusal and literal UTC values stay mandatory.

## Consequences

Mixed inventory is usable only inside the closed transition path. Ordinary
allocation continues to HOLD. Every source, price, quota, workload, PDB, pending
demand or custody uncertainty can retain the incumbent and the full charge.
No credential refresh, profile CAS or controller takeover discards old records.

The additional owner, child, permit and event tables and dedicated protected
runtime reference are operational dependencies. Tests run only in CI and must
exercise real PostgreSQL 16/17, full policy validation, empty and overlap chains,
one-send custody, UNKNOWN/restart, claim takeover, JSONB and final-clock waits.
Controlled SDK ports qualify control/storage integration only; they do not
qualify a provider, installer, workload throughput or deployed infrastructure.

Adoption requires the complete reviewed Core/System/SDK cohort and normal
current-source CI/publication. A Source-only implementation or a passing phase
does not activate migration or qualify automatic provider switching.

## Related

- ADR-0151: one-effect Member permits and custody.
- ADR-0153: independently verified workload revision history.
- ADR-0154: admitted worker retirement authority.
- ADR-0155: workerless workload cleanup.
