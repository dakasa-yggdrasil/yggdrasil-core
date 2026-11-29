# ADR-0153: Seal Native workload revisions to signed monotonic approval history

- **Status:** Proposed; implementation remains default off and operationally gated
- **Date:** 2026-11-28
- **Deciders:** Giomaster
- **Scope:** yggdrasil-core / Native member placement and retirement
- **Supersedes:** —
- **Superseded by:** —

## Context

A changing Deployment cannot keep one static ReplicaSet/image pin for its entire
lifetime. Replacing that pin with a label, an image tag or a mutable latest
snapshot would let a new revision rewrite authority sealed into an older permit.
The independent current-fence consumer already retains one verified cut through
AEAD and rechecks its deadlines at the database clock after all locks.

## Decision

Use signed, bounded approval snapshots per Deployment/contract. Stable protected
configuration pins the catalog identifier, Ed25519 public key, complete stable
contracts and digest, and each contract's initial sequence/snapshot. The SDK
binding-file v2 includes these pins in its whole-file scope. Each snapshot holds
at most sixteen revision entries, independently of the existing complete roster
of up to sixty-four contracts.

Hash only immutable revision identity: contract/Deployment UID, ReplicaSet
name/UID/generation, deployment revision, exact digest-pinned image, Source and
publisher-receipt digest, and the complete PodContract. Approval state and
validity are signed in the snapshot but excluded from revision identity. A
transition from active to drain_only therefore does not remint the revision.

All stable PodContract fields remain exact. Image is supplied by the signed
identity. Only the public NATIVE_TERMINATION_IMAGE_DIGEST literal is normalized
to a closed stable placeholder; the concrete identity must contain the exact
sha256 digest of that same image. No other environment, command, selector,
service account or projection may drift. Public literals and secret references
are curated in the protected stable template; names containing key/token/secret
do not classify their values. An approval cannot replace a pinned public path or
reference with an unforeseen inline value.

Retain canonical signed bytes append-only in migration 123. Serialize accepted
heads under policy/catalog/contract locks and require an exact predecessor CAS.
Duplicate identical snapshots replay without multiplying history; rollback,
conflict, head deletion and Down after history are refused. Factory network
reads happen outside member transactions. The final grant locks the exact heads
of the same verified cut and then reads the database clock; a head advancing to
drain_only cannot race an old Bind.

Append an optional immutable revision seal to the existing member Context;
absence preserves its old bytes and schema. Source-gated private read-v2 carries
the current signed approval roster and the digest of its protected binding.
A sealed Pod Context also requires original_workload_approval: the exact retained
signed snapshot, sequence and revision fixed at issue. A private signature/shape
reader can verify that historical proof after expiry without constructing an
authority handle. Historical writer reads never consult current heads or a
resolver. Reader history may enrich it with a complete current roster through
nonlocking MVCC reads; absence/invalidity/expiry omits only that enrichment,
while DB/context errors remain errors. No old deadline is renewed. Fresh
Issue/Redeem/Bind/drain still require current approval and final head locks/clock.
Only this read response has a three-MiB limit; all old inputs/receive/probe/fence
limits, the sixty-four-KiB Context and one-send protocol remain unchanged.

Install the factory through the real optional protected file/SHA carrier. No
configuration value, HTTP200, framing result or SDK Complete flag constructs a
verified authority. Only the Core client opens its mounts, performs fixed-tuple
mTLS custody GET, checks Source/CA/SAN/leaf/signature and interprets every private
original. The same projection, exact original times, catalogs and actual lineage
are copied into the opaque cut and retained AEAD. Reload never uses WAN or
latest, and never renews a deadline. Every used approval caps minALL.

The current Deployment template must match the active approved revision. An old
ReplicaSet/Pod must match its own exact approved entry. New Bind requires the
original revision still active; receiving retains original identity and late
custody. Fresh drain rights require an explicit retained approval. Static v1
matching remains byte-compatible and fail-closed during migration.

Standalone local installation commands close, read and repin the policy without
initializing Workers or recursively calling the allocator. CLOSE commits its
admission fence before reading bounded history. REPIN computes the normal
checksum of the intended active NEW document, while persisting active=false;
the later operator opening must compare-and-set the same ID, spec and checksum.
A new manifest version would change the scope and is not an opening procedure.
Publication advisory locks precede row locks, with the exact preimage rechecked. The NEW
spec is round-tripped through PostgreSQL jsonb in that same transaction before
computing its intended-active checksum, so the persisted representation and
later same-ID opening agree. The global checksum engine and OLD stored
checksums remain unchanged.
REPIN's protected `member_bindings_file` now contains the closed
`native_worker_member_repin_bindings_v1` envelope: `member_bindings` retains the
unchanged startup `native_worker_member_bindings_v1` shape, and
`readiness_producer` carries complete explicitly approved NEW probe and worker
image declarations. Both producer Source pins must equal the NEW descriptor's
Core Source. Never relabel OLD images automatically. Startup member files and
the 17-field descriptor remain unchanged. The existing policy checksum must
match before the same closed-gate CAS; full normal policy validation checks the
joint producer, member and lifecycle declarations. Configuration is not image
qualification or runtime evidence.


The independently interpreted owner closure includes complete native-member
history counts from four retained tables, in addition to the nine raw Core
snapshots. Managed NEW records do not settle unsafe OLD or malformed history,
and elapsed expiry never clears an exposure. Retained original commands and
their actual transport windows cap the current cut; historical installation
effects are not repeated to renew it.

Guard collection labels encode all 256 scope bits as 52 lowercase unpadded
base32 characters, within Kubernetes' label-value limit. The descriptor,
protected parameters and denial markers retain the full hexadecimal digest.

The closed backend v2 shape selects either the original eight-MiB decoded v1
encoding or opt-in `native_original_packs_zlib_v2`. V2 workload collections use
fixed three-item pages, at most 128 pages per collection, one nonempty MVCC
resource version and canonical continuation queries derived only from the
preceding retained HTTP original. The next request must start after that
predecessor completes. No filtered roster, 410 restart, missing/extra page or
synthetic raw List establishes coverage; the unchanged matcher receives owned
Go objects, including terminal, deleting and unrelated objects.

Authenticate all physical custody before decoding a zlib carrier. The physical
bounds stay at 128 originals, 256 KiB each, eight MiB total and twelve MiB reply.
V2 decoded bounds are one MiB per complete inner binary grammar and sixteen
MiB total including direct raw originals; 512 logical leaves and the existing
item bound remain. Require one RFC1950 stream, exact lengths/checksum/EOF,
no dictionary, nesting, trailing streams, duplicate/reserved IDs or ambiguous
order. Preserve all original bytes, hashes and minALL clocks. Oversize or late
complete cuts remain HOLD; finite page and logical bounds are not unlimited
fleet or production load qualification.

## Consequences

Normal signed catalog head advances do not change SDK scope. Changing the key,
catalog identifier, stable constraints or initial anchor is an explicit protected
scope/policy/Source generation rollout. Retain the original binding generation
and signed records for its receiving/drain paths; this implementation does not
silently rebind old permits or automatically migrate old owner generations.

Operational backend coverage, installed guard/canary evidence and cohort-relevant
legacy exclusion remain independently required. Synthetic signature/PG/TLS
fixtures qualify code only. No new provider rights, price inputs, guest readiness
or useful capacity follow from an approval signature.

Factory shutdown seals and joins runtime/receiving work before clearing clients,
keys or lower dependencies. Supported formatting is redacted; Go fmt's %p on a
struct value remains explicitly unsupported. No local tests/builds are run;
qualification is through mandatory CI and later operator-owned evidence.

## Related

- ADR-0151: member permits and immutable original custody.
- ADR-0152: independently verified current Native authority.
- integration-kubernetes ADR0155: consume the exact same approved revision.
