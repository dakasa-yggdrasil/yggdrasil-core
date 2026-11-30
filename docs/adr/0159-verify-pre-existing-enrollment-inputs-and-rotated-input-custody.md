# ADR-0159: Verify pre-existing enrollment inputs and rotated input custody

- **Status:** Proposed
- **Date:** 2026-11-30
- **Deciders:** Giomaster
- **Scope:** Core / private Native installation authority
- **Supersedes:** —
- **Superseded by:** —

## Context

A K3s server may already use a separate agent input and a configured server input distinct from its generated server-token output. Treating those inputs as absent prevents a truthful migration. Accepting their paths alone does not establish their provenance or prove that the configured server input follows a later rotation.

## Decision

Accept an explicit, protected `existing_inputs` extension to the private enrollment inventory. Keep the omitted extension on its existing wire and verification branch. Bind the original configuration and both old input files by private pins, and independently verify the signed producer originals against those pins.

Require step A to retain the old agent input and configured server input exactly while creating a fresh node-only input. Require the generated server output to retain its bytes, inode, ownership and role. K3s startup rewrites that output in place, so retain its observed metadata and permit only its four modification/change timestamp values to differ across A.

Require step C to retain one real rotation followed by a separately identified, post-command CAS that copies the actual generated server output into the configured input. Preserve the existing pre-command CAS timing rules. Join A's after identities to C's before identities; require C's output inode to remain the same and its atomically replaced input inode to change. Current reads must independently join the configured input, generated output and current server credential.

```mermaid
sequenceDiagram
    participant A as Prepare A
    participant B as Migrate agents B
    participant C as Rotate C
    participant V as Core verifier
    A->>V: Retained preimages and fresh node input
    B->>V: Exact per-agent migration receipts
    C->>V: Rotation then configured-input CAS
    V->>V: Join historical and current originals
```

## Consequences

The extension grants no new provider, Node or workflow authority. Missing or inconsistent originals remain HOLD. A failure between rotation and input synchronization retains uncertainty and requires reconciliation; it never authorizes replaying the rotation. All hashes and file identities remain private custody.

The producer and consumer must agree on their closed private wire. File identity checks establish a bounded userspace bracket, not a kernel transaction against a hostile root process.

## Related

- [ADR-0152](0152-consume-independently-verified-current-native-authority.md): derives installation authority from independently interpreted originals.
- System counterpart: ADR-0394.

