# ADR-0158: Initialize Native artifact secret pairs through an owner-only CLI

- **Status:** Proposed
- **Date:** 2026-11-29
- **Deciders:** Giomaster
- **Scope:** Core / explicit local initialization of Native artifact credentials
- **Supersedes:** —
- **Superseded by:** —

## Context

The automatic artifact credential provider renews an existing exact pair. It
cannot enroll its issuer or consumer. The manifest bootstrap does not accept
managed secrets, and generic secret Upsert/Rotate can replace existing rows or
reactivate them. Borrowing an administrative HTTP session or inserting rows
through an improvised operational SQL script would leave this lifecycle outside
the protected Source boundary.

## Decision

Expose only the explicit local command
`yggdrasil native-placement artifact-credentials initialize --config <path>`.
Require Linux Root, actual clean executable Source, the protected configuration
SHA through `YGGDRASIL_NATIVE_ARTIFACT_INITIALIZE_CONFIG_SHA256`, and three
regular private files with pinned raw bytes and successful read/Close. The
configuration, database URL and issuer two-field input remain private. A Root
operator supplies these inputs from protected RAM-backed storage; the command
does not write them to disk, accept inline keys or use an ambient AWS chain.

Use the existing typed public artifact and issuer scopes, exact consumer and
issuer IDs/namespaces/names, and issuer version one. Validate the same existing
artifact provider configuration. Perform one explicit fixed-regional STS
GetCallerIdentity and require the protected account and issuer ARN, then reuse
the reviewed single AssumeRole for 900 seconds. Use the same bounded transport,
verified TLS, read/Close, no proxies, redirects or retries. Bound the complete
command to fifteen seconds. Re-read all pinned inputs after WAN and before the
creation transaction. Periodic renewal is unchanged and does not repeat the
initial identity query.

Reject a preexisting row by either ID or namespace/name in every status. After
WAN, create both exact version-one active rows through plain INSERTs in one
transaction. Existing primary and unique keys decide absence races; conflicts
roll back both inserts. Never call Upsert/Rotate or adopt a concurrent winner.
Retain the exact two issuer fields, three temporary consumer fields and two
public-scope metadata fields per role. Record a public-metadata-only success
audit in the same transaction. Check actual database time after the audit,
including finite issuer expiration and the temporary credentials' 120-to-900
second bounds, immediately before commit.

## Consequences

- Initialization can precede Native activation. It creates no Worker, SDK,
  HTTP server, runtime owner, execution authority factory or automatic actor.
  Default-off behavior and all later policy/runtime binding gates remain.
- The public receipt contains only schema, Core Source, IDs, version-one values,
  public scope hashes and expirations. Configuration or issuer-file digests may
  derive from credentials and are excluded from both this receipt and its audit.
- Only the intended managed-secret store persists credential material. A
  command/output failure is not permission to repeat creation or overwrite rows;
  the operator must retain the failure and review the exact identities.
- Tests belong in CI: actual TLS identity/AssumeRole plus ordinary provider
  retrieval on PostgreSQL 16/17, all-status ID/name conflicts, competing creation,
  post-WAN input changes, cancellation and final-clock rollback. A modeled STS
  service is not IAM qualification or Native runtime adoption.
- No endpoint, database migration, human JWT fallback, generic SQL command,
  secret reconciler or unattended enrollment path is introduced.

## Related

- [ADR-0157](0157-renew-native-artifact-credentials-under-exact-active-secret-cas.md)
- [ADR-0148](0148-install-native-runtime-under-one-private-main-process-owner.md)
- [ADR-0002](0002-yggdrasil-core-materializes-managed-secrets-as-native-kubern.md)
- [ADR-0017](0017-scope-machine-principals-by-route-workflow-and-run-ownership.md)
