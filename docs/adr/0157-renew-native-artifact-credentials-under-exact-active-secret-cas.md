# ADR-0157: Renew Native artifact credentials under an exact active-secret CAS

- **Status:** Proposed
- **Date:** 2026-11-29
- **Deciders:** Giomaster
- **Scope:** yggdrasil-core / private Native bootstrap artifact credentials
- **Supersedes:** —
- **Superseded by:** —

## Context

The Native bootstrap signs a capability for one versioned artifact using three
temporary credential fields in an exact Core-managed secret. The consumer
already resolves that secret for each signature, but it cannot obtain its next
STS session. Generic secret rotation reactivates disabled secrets, and its HTTP
route requires a human administrative identity. Neither behavior is an
appropriate automatic renewal boundary.

## Decision

Add an optional, protected `artifact_credentials.renewal` declaration to the
existing private runtime configuration. Omission preserves the existing read
path. A separate Root-owned issuer secret is pinned by ID, namespace, name,
version and a typed issuer-scope hash. Its exact metadata binds Core Source,
policy, pool, account, region, role, external ID and issuer ARN. The account,
role and region come from that declaration; no caller endpoint or ambient
credential chain is accepted.

Use the existing provider for startup and demand-driven renewal. Obtain one
900-second STS session when the active consumer has at most 120 seconds left,
including when it has expired. Use a fixed regional STS endpoint derived from
the validated commercial AWS region, with verified TLS, joined bounded body
read/Close, no proxy, redirects or retries. Bound renewal to ten seconds and
its original caller context. Temporary fields remain in memory and the
intended managed-secret store.

Keep WAN work outside SQL transactions. Then lock the issuer and consumer in
deterministic ID order and recheck the original issuer and consumer snapshots.
Update only the same active consumer and its dynamic snapshot version. Keep
its ID, name, namespace, metadata and rotation policy unchanged. A concurrent
loser may use only a fresh valid winning row after the unchanged issuer is
proved again; it cannot issue another STS call. Revoked or disabled rows never
reactivate. Recheck the actual database clock after SQL and record a
metadata-only audit in the same transaction, rolling both back on failure.

## Consequences

- Initial issuer/consumer creation remains an explicit owner operation. Missing
  records do not trigger automatic creation, import or a human-auth fallback.
- The issuer contains exactly the two pre-existing issuer key fields; the
  consumer still requires access key, secret key, session token, actual future
  expiration and its two exact scope metadata fields.
- Issuer rotation or provenance changes require an owner-reviewed protected
  declaration. The P0 checksum does not follow consumer secret versions.
- A failed renewal holds future bootstrap work. It never extends an old expiry,
  grants Native authority, activates a disabled runtime or alters IAM policy.
- No endpoint, actor, public capability, global default or database schema is
  introduced. No actor receives a borrowed human JWT or raw SQL surface.
- CI must exercise real TLS and PostgreSQL 16/17, including issuer/status/scope
  races, competing CAS, cancellation, late database clock and active expiry.
  Authored tests and this Proposed record do not claim runtime adoption.

## Related

- [ADR-0148](0148-install-native-runtime-under-one-private-main-process-owner.md)
- [ADR-0133](0133-materialize-private-native-bootstrap-before-the-original-create-grant.md)
- [ADR-0002](0002-yggdrasil-core-materializes-managed-secrets-as-native-kubern.md)
- [ADR-0017](0017-scope-machine-principals-by-route-workflow-and-run-ownership.md)
