# ADR-0152: Consume independently verified current Native authority

- **Status:** Proposed
- **Date:** 2026-11-28
- **Deciders:** Giovanni Martins
- **Scope:** Core / Native member current authority and transaction seals
- **Supersedes:** —
- **Superseded by:** —

## Context

Native placement and member retirement need current enforcement and producer
fencing. The protected startup Authority preserves expected guest configuration
and workload lineage, but its copied object arrays and timestamps cannot prove
that the installer still covers every backend or that each policy denial was
observed. An SDK Complete flag and a newer outer observation cannot independently
qualify those facts. Checking only Issue also leaves direct redemption, recovery
and settlement callers outside the same boundary.

The original creator command can expire before an admitted member's later
placement or retirement. Its context remains immutable identity and must not
be renewed into a continuous creation permission. Each new decision instead
needs independently verified current facts with its own original minimum expiry.

## Decision

Require one protected, Go-only CurrentAuthority port for every opted-in Native
authorization lane. Keep its installed handle, owner state and verified result
opaque and privately formatted. This change supplies the consumer seam, not a
production minting factory: no array constructor, SDK JSON, workflow input,
boolean, marker or startup-copy fallback can produce a verified result. Missing,
unbound or closed composition holds before new authority is granted. The actual
addon supplies nil until the independent verifier is implemented and installed.

Acquire the SDK projection and its independent verified cut before opening a
transaction or holding the member/worker authorization locks. Bind exactly the
same allocator context, Core/System/SDK Sources, policy, observer scope,
realm/pool/owner/epoch, private custody reference and workload snapshot. Copy only
Objects, Enforcement and LegacyControllers from that verified cut into a private
copy of Authority; preserve startup guest expectations and exact workload
contracts/lineage unchanged.

The projection digest is SHA256 of the existing typed four-field private JSON,
in order: objects, enforcement, legacy_controllers, observed_at. It is not a raw
HTTP digest, envelope digest, sorted replacement or second latest observation.

```mermaid
sequenceDiagram
    participant Caller
    participant Runtime as Borrowed runtime
    participant Verifier as Independent protected owner
    participant Store as Core transaction
    Caller->>Runtime: Original context and SDK projection
    Runtime->>Verifier: Same context and typed projection digest
    Verifier-->>Runtime: Opaque original cut, custody ref and minimum expiry
    Runtime-->>Caller: Owned cut with immutable startup expectations
    Caller->>Store: Same cut and original command/permit
    Store->>Store: Lock and recheck current policy, epoch, context and DB clock
    Store->>Store: Append encrypted seal with the authorized state transition
    Store-->>Caller: Bounded existing right or HOLD
```

| Lane | Required current boundary |
|---|---|
| Paid-create allocator preflight | Independent current fence before creator redemption; original pre-create NotAfter still caps the right |
| Member Issue | Current facts and the same cut through the final locked DB check |
| Member Redeem | Fresh acquisition and full recheck before exposing the original permit |
| Phase admission and release | Current preflight sealed before use; reload that same cut after persisted phase JSON is decoded |
| Reconcile | Qualified current observation before applying an observed effect |
| Recovery/provider dispatch | Current facts before the durable one-send dispatch barrier |
| Provider Abort redemption | Same cut, complete Pod roster and original immutable Abort expiry |
| Network removal redemption | Same cut and original immutable network expiry before its right |
| Absence/retirement settlement | Current independent absence plus retained guest facts; final same-cut transaction checks |

Every decision caps validity by all original facts, including each enforcement
observation, heartbeat, effective configuration, guest/physical facts and the
verified owner's end. After locks, the transaction rechecks current active
policy/checksum, Attempt revision/Source/generation/fence, pool epoch, original
command114 identity and the database clock. No verifier or WAN callback runs in
that transaction. Abort/network grants keep their existing wire expiry: if the
current facts do not cover that entire original expiry, redemption holds rather
than returning an enlarged or silently shortened grant. Recovery sends remain
bounded by the minimum of original authority and current cut expiry.

Append AEAD-protected seals to the existing immutable Members event journal in
the same transaction as the decision. The private payload preserves the complete
original SDK fence envelope, typed projection, original context, Sources/scopes,
custody reference, workload snapshot and original minimum expiry. No new DDL is
needed. Creator decisions retain the independently verified Core custody
reference keyed to command114; they do not fabricate a member plan or event.

Phase preflight retains its four existing JSON fields: seed_id,
evidence_sha256, observed_at and valid_until. The Go-only cut is never serialized
there. After reload, authenticate the exact retained phase_preflight AEAD seal
by SeedID inside the transaction and recheck it against the current installed
owner, context and DB clock. Missing, foreign, duplicated, expired or unavailable
sealed evidence holds. Do not call the verifier again or refresh its clock.

Private current-cut and seal carriers reject ordinary JSON and use constant
Formatter methods for value, pointer and bad-verb formatting. Raw originals,
private digests and custody references do not enter public events. Supported-verb
coverage excludes `%p` on struct values: Go fmt bypasses Formatter
there. Pointer `%p` and `%T` expose an address/type; this is not a universal
formatting or memory-erasure guarantee.
Historical Read/Receive/ReceiveRead and original-custody joining remain available
without current-authority acquisition. Authority seal events are not treated as
a new expected HTTP-original custody family.

The private allocator FenceRead may append authority_protocol with literal
native_worker_verified_current_fence_v1 only when the independently qualified
protected factory is installed. Without it the field remains absent; neither
startup Authority nor SDK Complete enables that marker. Public integration
capabilities and request schemas remain unchanged.

## Consequences

The consumer deliberately holds opted-in new authorizations until the real
independent installer/custody verifier exists. Unit and PostgreSQL fixtures can
supply explicitly synthetic same-package owners to exercise plumbing; this is
not operational installer, provider, placement or complete-constructor evidence.
The borrowed resolver participates in runtime enter/cancel/active/Stop joining
before its owner and lower dependencies can close.

Approved deployment revisions remain a separate requirement. The current exact
image, private SDK whole-scope and ReplicaSet lineage matchers are unchanged.
Each future approved workload revision must have its own protected identity and
be carried in each immutable permit/seal before rollout compatibility can be
claimed. This decision neither drops image scope nor authorizes a new revision.

CI is the only test executor. It must exercise exact SDK bytes, opaque privacy,
missing/foreign/expired cuts, borrowed-resolver ownership, persisted phase
reload, final DB-clock expiry and immutable original-grant coverage in real
PostgreSQL16/17. Source inspection and framing alone are not semantic proof.

## Related

- ADR-0151: Bind Native placement and member retirement to one-effect permits.
- ADR-0148: Install Native runtime under one private main-process owner.
- ADR-0150: Qualify Native readiness with one owned finite probe run.
