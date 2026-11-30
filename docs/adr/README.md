# Architecture Decision Records — yggdrasil-yggdrasil-core

Curated, immutable record of durable architectural decisions — one decision per file.
Working scratch (brainstorming, plans, handoffs) lives in `docs/superpowers/` and is **not
tracked** (see `AGENTS.md` § Spec-driven docs). The domain-wide model is defined in the
monorepo root `docs/adr/0001-adopt-adr-plus-scratch-model.md`. To change a decision, write a
NEW ADR that supersedes the old one; never edit an Accepted ADR's Decision.

**142 decisions.**

| ADR | Title | Status | Date | Scope |
|-----|-------|--------|------|-------|
| [0001](0001-foundational-event-stream-transactional-emission-postgresql.md) | Foundational event stream — transactional emission, PostgreSQL-backed cursor pull, JSON Schema contracts | Accepted | 2026-04-10 | yggdrasil-core |
| [0002](0002-yggdrasil-core-materializes-managed-secrets-as-native-kubern.md) | yggdrasil-core materializes managed secrets as native Kubernetes Secrets via a built-in reconciler (no External Secrets Operator) | Accepted | 2026-04-12 | yggdrasil-core (reconciler engine, cluster-facing) |
| [0003](0003-yggdrasil-core-becomes-dakasa-s-own-oidc-provider-mediating.md) | Yggdrasil-core becomes DaKasa's own OIDC Provider, mediating Google Workspace SSO | Accepted | 2026-05-05 | yggdrasil-core, dakasa-commons (oidcclient), Tartaro (dakasa-tartaro-api/dakasa-tartaro-fe, first consumer), Yggdrasil console (Phase 1: internal SSO) |
| [0004](0004-declarative-lifecycle-reactor-framework-replaces-temporal-ba.md) | Declarative lifecycle reactor framework replaces Temporal-based onboarding/offboarding workflows | Accepted | 2026-05-15 | yggdrasil-core (event/reactor pipeline, core lifecycle propagation architecture), dakasa-system (workflow removal), integration adapters |
| [0005](0005-unify-password-credential-lifecycle-into-auth-identities-arg.md) | Unify password credential lifecycle into `auth_identities`; argon2id as the hashing scheme; deprecate `yggdrasil-identities` | Accepted | 2026-05-15 | yggdrasil-core (auth/identity) |
| [0006](0006-auto-heal-integration-type-manifest-drift-from-the-adapter-s.md) | Auto-heal `integration_type` manifest drift from the adapter's live `describe` response, preserving only the operator-owned `reactors` field | Accepted | 2026-05-16 | yggdrasil-core (`integration_type` manifest lifecycle) |
| [0007](0007-provider-neutral-collaborator-external-identity-mapping-popu.md) | Provider-neutral collaborator↔external-identity mapping, populated via reactor envelope + webhook receiver | Accepted | 2026-05-16 | yggdrasil-core (`internal/externalidentity/`), integration-slack, integration-google-workspace, integration-github (opt-in adapters) |
| [0008](0008-integration-surfaces-federated-per-adapter-admin-spas-discov.md) | Integration Surfaces — federated per-adapter admin SPAs discovered by manifest and slot | Accepted | 2026-05-17 | yggdrasil-core, surface-console, surface-template, per-`integration-<name>` adapter repos |
| [0009](0009-replace-per-user-tartaro-rbac-roles-with-team-scoped-action.md) | Replace per-user Tartaro RBAC roles with team-scoped action grants materialized via the reactor framework | Superseded by 0085 | 2026-05-18 | yggdrasil-core (canon events + team_grant endpoints), integration-tartaro-dakasa, dakasa-tartaro-fe (tartaro-operations, tartaro-api and sibling services), dakasa-commons |
| [0010](0010-team-mirroring-reactors-ack-via-a-reserved-envelope-into-a-p.md) | Team-mirroring reactors ack via a reserved envelope into a provisioning log, self-healed by an anti-join reconcile sweep | Accepted | 2026-05-18 | yggdrasil-core (reactor dispatcher extension), integration-slack, integration-github, integration-google-workspace |
| [0011](0011-bootstrap-internal-public-oidc-clients-declaratively.md) | Bootstrap internal public OIDC clients declaratively | Accepted | 2026-08-25 | yggdrasil-core / internal OIDC client lifecycle |
| [0012](0012-keep-sensitive-integration-outputs-transient-between-workflow-steps.md) | Keep sensitive integration outputs transient between workflow steps | Superseded by 0016 | 2026-09-01 | yggdrasil-core / workflow execution and integration adapter contract |
| [0013](0013-scope-adapter-mutation-event-credentials-to-event-publishing.md) | Scope adapter mutation-event credentials to event publishing | Superseded by 0017 | 2026-09-01 | yggdrasil-core / adapter authentication |
| [0014](0014-bootstrap-confidential-oidc-clients-from-read-only-secret-files.md) | Bootstrap confidential OIDC clients from read-only Secret files | Accepted | 2026-09-02 | yggdrasil-core / confidential OIDC client lifecycle |
| [0015](0015-validate-and-redact-workflow-inputs-before-async-persistence.md) | Validate and redact workflow inputs before async persistence | Accepted | 2026-09-04 | yggdrasil-core / workflow dispatch and durable run evidence |
| [0016](0016-constrain-provider-generated-secrets-to-one-step-private-leases.md) | Constrain provider-generated secrets to one-step private leases | Accepted | 2026-09-05 | yggdrasil-core / workflow execution and integration adapter transport |
| [0017](0017-scope-machine-principals-by-route-workflow-and-run-ownership.md) | Scope machine principals by route, workflow, and run ownership | Accepted | 2026-09-05 | yggdrasil-core / non-human HTTP authentication and workflow dispatch |
| [0018](0018-enforce-workflow-string-pattern-and-maximum-length-at-ingress.md) | Enforce workflow string pattern and maximum length at ingress | Accepted | 2026-09-05 | yggdrasil-core / workflow input validation |
| [0019](0019-scope-directory-machine-principals-to-exact-collaborator-read-routes.md) | Scope directory machine principals to exact collaborator read routes | Superseded by 0031 | 2026-09-20 | yggdrasil-core / non-human directory read authentication |
| [0020](0020-accept-audit-trace-references-only-from-a-well-formed-traceparent.md) | Accept audit trace references only from a well-formed traceparent | Accepted | 2026-09-21 | yggdrasil-core / audit_events writers |
| [0021](0021-key-event-publisher-grants-by-the-logical-integration-instance.md) | Key event publisher grants by the logical integration instance | Accepted | 2026-09-24 | yggdrasil-core / event publisher authorization (`POST /api/v1/events`) |
| [0022](0022-load-the-machine-credential-surfaces-once-and-require-an-explicit-development-environment.md) | Load the machine credential surfaces once and require an explicit development environment | Accepted | 2026-09-24 | yggdrasil-core / workflow-run, event and directory machine authentication; deploy-family anonymous posture |
| [0023](0023-gate-emergency-workflow-dispatch-with-an-exact-process-wide-allowlist.md) | Gate emergency workflow dispatch with an exact process-wide allowlist | Superseded by 0025 | 2026-09-26 | yggdrasil-core / workflow dispatch, manifest mutation, integration execution, reactors, and AMQP queues |
| [0024](0024-fail-workflows-loudly-on-final-state-assertion-drift.md) | Fail workflows loudly on final-state assertion drift | Accepted | 2026-09-27 | yggdrasil-core / workflow manifest validation and in-process workflow execution |
| [0025](0025-block-repository-binding-webhook-dispatch-during-emergency-lock.md) | Block repository-binding webhook dispatch during the emergency lock | Accepted | 2026-09-27 | yggdrasil-core / GitHub webhook repository bindings and emergency workflow dispatch |
| [0026](0026-expose-a-non-persisting-event-grant-readback.md) | Expose a non-persisting event grant readback | Accepted | 2026-09-27 | yggdrasil-core / event publisher authorization |
| [0027](0027-require-authenticated-actor-channels-for-authorized-workflows.md) | Require authenticated actor channels for authorized workflows | Accepted | 2026-09-27 | yggdrasil-core / workflow dispatch channel authorization |
| [0030](0030-own-declared-phone-contacts-and-new-human-profile-completion.md) | Own declared phone contacts and new human profile completion | Accepted | 2026-10-06 | yggdrasil-core / collaborator contact and enrollment |
| [0031](0031-export-restricted-consistent-directory-snapshots.md) | Export restricted consistent directory snapshots | Superseded by 0032 | 2026-10-06 | yggdrasil-core / directory machine reads |
| [0032](0032-materialize-explicit-typed-team-leadership.md) | Materialize explicit typed team leadership | Accepted | 2026-10-07 | yggdrasil-core / team writers and directory leadership |
| [0033](0033-preserve-current-declarations-during-conditional-contact-writes.md) | Preserve current declarations during conditional contact writes | Accepted | 2026-10-07 | yggdrasil-core / operator contact declaration |
| [0034](0034-bind-delivered-mfa-codes-to-canonical-contact-possession.md) | Use saved profile contacts automatically for OTP MFA | Proposed | 2026-10-08 | yggdrasil-core / collaborator authentication |
| [0035](0035-prune-expired-capacity-history-without-changing-intent-authority.md) | Prune expired capacity history without changing intent authority | Proposed | 2026-10-08 | yggdrasil-core / capacity event maintenance |
| [0036](0036-redeem-provider-mutations-once-under-durable-capacity-authority.md) | Redeem provider mutations once under durable capacity authority | Proposed | 2026-10-08 | yggdrasil-core / provider-neutral capacity mutations |
| [0037](0037-produce-native-vm-proofs-through-fixed-protected-observers.md) | Produce native VM proofs through fixed protected observers | Proposed | 2026-10-08 | yggdrasil-core / native VM observation and mutation readback |
| [0038](0038-bind-shadow-pod-assessments-to-fixed-native-and-metric-sources.md) | Bind shadow pod assessments to fixed native and metric sources | Proposed | 2026-10-08 | yggdrasil-core / fixed reserved pod source assessment |
| [0039](0039-bind-native-hpa-commands-to-retained-local-lifetime-witnesses.md) | Bind native HPA commands to retained local lifetime witnesses | Superseded by 0040 | 2026-10-08 | Fixed native HPA executor and protected current Pod termination receipts |
| [0040](0040-separate-native-process-lifetimes-from-reservation-decisions.md) | Separate native process lifetimes from reservation decisions | Proposed | 2026-10-08 | Process nonce admission, independent lifetime ledger and authoritative terminal archive |
| [0041](0041-reobserve-installed-birth-guards-before-native-hpa-authority.md) | Reobserve installed birth guards before native HPA authority | Proposed | 2026-10-09 | yggdrasil-core / native HPA lifetime executor |
| [0042](0042-join-native-vm-lifetimes-to-fixed-kubernetes-membership.md) | Join native VM lifetimes to fixed Kubernetes membership | Proposed | 2026-10-10 | yggdrasil-core / protected native VM-to-Node observation |
| [0043](0043-observe-original-business-creation-canaries.md) | Observe original business creation canaries through fixed readers | Proposed | 2026-10-10 | yggdrasil-core / original business canary observations |
| [0044](0044-durable-pre-start-capacity-dispatch.md) | Admit capacity schedules through durable pre-start ownership | Proposed | 2026-10-10 | yggdrasil-core / protected reserved Pod capacity dispatch |
| [0045](0045-join-original-guest-bootstrap-under-fixed-vm-membership.md) | Join original Guest bootstrap under fixed VM membership | Proposed | 2026-10-11 | yggdrasil-core / protected original Guest observations |
| [0046](0046-persist-bounded-capacity-intents-under-protected-workflows.md) | Persist bounded capacity intents under protected workflows | Proposed | 2026-10-08 | yggdrasil-core / capacity protocol |
| [0047](0047-observe-original-live-lease-before-private-notify-canary.md) | Observe the original live lease before a private Notify canary | Proposed | 2026-10-11 | Original finite private machine useful prerequisite |
| [0048](0048-join-retained-resource-prerequisites-to-original-notify-returns.md) | Join retained resource prerequisites to original Notify returns | Proposed | 2026-10-11 | Sealed private resource prerequisites |
| [0049](0049-create-release-recovery-authority-after-original-dual-returns.md) | Create release recovery authority after both original returns | Proposed | 2026-10-11 | Fixed native finalizer result and release-only subdecision |
| [0050](0050-bind-guest-admission-and-retirement-to-original-native-returns.md) | Bind Guest admission and retirement to original native returns | Proposed | 2026-10-13 | Core original provisioning, Guest admission and protected retirement |
| [0051](0051-keep-original-creator-admission-source-owned-and-durably-sealed.md) | Keep original creator admission source-owned and durably sealed | Proposed | 2026-10-13 | Core original creator lifecycle and persistent exclusions |
| [0052](0052-gate-executor-stop-on-task-leases-and-closed-admission.md) | Gate executor stop on task leases and closed admission | Proposed | 2026-10-16 | Opt-in laboratory activity and power lifecycle |
| [0053](0053-isolate-original-source-recovery-probes-from-production-phase-authority.md) | Isolate original Source recovery probes from production phase authority | Proposed | 2026-10-18 | Original Guest native qualification recovery |

| [0054](0054-bind-failed-owner-compensation-to-redeemed-child.md) | Bind failed-owner compensation to its original redeemed cleanup child | Proposed | 2026-10-18 | nativequalification Source fixture |

| [0055](0055-observe-uncertain-original-create-and-reissue-unused-cleanup-child.md) | Observe uncertain original create and reissue unused cleanup child | Proposed | 2026-10-18 | Qualification-only actual lost reply and fresh reissue |

| [0056](0056-bind-recovery-owned-cleanup-to-current-lease-and-one-use-effects.md) | Bind recovery-owned cleanup to current lease and one-use effects | Proposed | 2026-10-19 | Qualification-only original failed-owner cleanup |

| [0057](0057-require-original-local-installation-before-qualification.md) | Require original local installation before qualification | Proposed | 2026-10-21 | Core/Guest original provisioning |

| [0058](0058-anchor-qualification-freshness-in-original-monotonic-owners.md) | Anchor qualification freshness in original monotonic owners | Proposed | 2026-10-21 | Original qualification nonce protocol |

| [0059](0059-pin-production-guest-admission-to-compiled-contracts.md) | Pin production Guest admission to compiled contracts | Proposed | 2026-10-21 | Core original Guest production profile admission |

| [0060](0060-own-original-guest-provider-per-workflow-invocation.md) | Own the original Guest provider per workflow invocation | Proposed | 2026-10-21 | Original source provider lifetime and single-call ownership |

| [0061](0061-verify-public-core-service-contract-explicitly.md) | Verify public Core service contract explicitly | Accepted | 2026-10-21 | Exact source-owned public Core doctor profile |

| [0062](0062-preserve-primary-http-with-same-owner-secondary-tls.md) | Preserve primary HTTP with same-owner secondary TLS | Accepted | 2026-10-21 | Core transport and mixed-process rollout |

| [0063](0063-own-fresh-notify-canaries-in-original-guest-sessions.md) | Own fresh Notify canaries in original Guest sessions | Proposed | 2026-10-21 | One-use original publication, native transaction read and separate clock owners |

| [0064](0064-separate-production-retirement-clock-owners.md) | Separate production retirement clock owners | Proposed | 2026-10-21 | Original production retirement and causal native destroy readback |

| [0065](0065-transfer-original-provisioning-time-between-clock-domains.md) | Transfer original provisioning time between clock domains | Proposed | 2026-10-21 | Signed current PG authority and original Guest boot-clock provisioning/installation |

| [0066](0066-reconcile-original-notify-guests-through-the-protected-workflow.md) | Reconcile original Notify Guests through the protected workflow | Proposed | 2026-10-21 | Exact scheduled original Guest graph, useful membership and unchanged original deadlines |

| [0067](0067-separate-administrative-capacity-costs-from-native-quotes.md) | Separate administrative capacity costs from native quotes | Proposed | 2026-10-21 | Finite reviewed planning assumptions, unchanged native quote/billing currency and legacy dates |

| [0068](0068-promote-the-original-protected-floor-with-complete-membership.md) | Promote the original protected floor with complete membership | Proposed | 2026-10-21 | Original zero-to-one floor, complete Coverage30 and unchanged raw useful-member gates |

| [0069](0069-record-expired-unadmitted-create-dispositions-separately.md) | Record expired unadmitted create dispositions separately | Proposed | 2026-10-22 | Immutable accepted creates, authenticated terminal absence and fenced floor recovery |

| [0070](0070-validate-explicit-empty-ec2-instance-responses.md) | Validate explicit empty EC2 instance responses | Proposed | 2026-10-23 | Retained native HTTP 200, complete empty XML and unchanged six-read inventory basis |
| [0071](0071-reject-superseded-dispatch-before-start.md) | Reject superseded dispatch before start | Proposed | 2026-10-23 | Explicit administrative capacity dispatch rejection with retained original ownership |
| [0072](0072-recover-amqp-through-serialized-consumer-sessions.md) | Recover AMQP through serialized consumer sessions | Proposed | 2026-10-23 | AMQP session readiness, consumer drain and recovery without ambiguous-operation replay |

| [0073](0073-record-terminal-failed-witnessed-original-lifetimes.md) | Record terminal failed witnessed original lifetimes | Proposed | 2026-10-23 | Preserved accepted create/witness and unknown ACK with separate native-absence terminal ledger |

| [0074](0074-record-native-authorization-denied-originals-separately.md) | Record native authorization-denied originals separately | Proposed | 2026-10-23 | Preserved uncertain originals and unknown ACK with authenticated denial decision and separate fenced terminal ledger |

| [0075](0075-preserve-returned-failed-workflow-acks-in-denied-dispositions.md) | Preserve returned failed-workflow ACKs in denied dispositions | Proposed | 2026-10-23 | Explicit returned/failed/known-ACK lane, immutable original acknowledgment and unchanged native-denial evidence |

| [0076](0076-isolate-native-denial-observation-from-normal-aws-admission.md) | Isolate native-denial observation from normal AWS admission | Proposed | 2026-10-24 | Dedicated HTTP-only observer identity, exact historical protocol projection and unchanged normal supplier admission |

| [0077](0077-close-enrolled-failed-originals-through-native-absence.md) | Close enrolled failed originals through a separate native-absence ledger | Proposed | 2026-10-24 | Preserved accepted enrollment, immutable failed workflow and fenced exact native-absence accounting |

| [0078](0078-version-guest-protocol-authority-and-reconcile-installed-originals.md) | Version Guest protocol authority independently of issuer builds | Accepted | 2026-10-25 | Stable approved Guest-v1 authority, atomic actual-issuer provenance and distinct installed-readiness reconciliation |

| [0079](0079-dispose-failed-installed-guests-without-inventing-capacity.md) | Dispose failed installed Guests through original retirement | Proposed | 2026-10-25 | Explicit administrative admission, zero-useful-capacity floor proof, original V2/native absence and corrected-profile replacement gate |

| [0080](0080-recover-expired-never-sent-retirement-through-a-distinct-original.md) | Recover expired never-sent retirement through a distinct original | Proposed | 2026-10-25 | Canonical UTC deadline, immutable expired parent and one explicit zero-send successor with fresh fenced ownership |

| [0081](0081-recover-authenticated-prejournal-retirement-refusals-separately.md) | Recover authenticated prejournal retirement refusals separately | Proposed | 2026-10-25 | Canonical authority challenge deadline and separate, authenticated first-live refusal recovery without quiescence credit |

| [0082](0082-reconcile-partial-guest-retirement-with-separate-native-off-proof.md) | Reconcile partial Guest retirement with a separate native OFF proof | Proposed | 2026-10-25 | Explicit administrative admission, immutable three-record quiescence history and bounded provider-only OFF observations |

| [0083](0083-close-witnessed-unenrolled-aws-originals-with-native-absence.md) | Close witnessed unenrolled AWS originals with native absence | Proposed | 2026-10-26 | Exact published AWS creator, immutable witness/failed run/unknown ACK, existing read-only observer and independent complete native absence |

- [ADR-0084: Bind an explicit failed-installed replacement to its original Core issuer](0084-bind-failed-installed-replacement-to-original-Core-issuer.md)

| ADR | Title | Status | Date | Scope |
|-----|-------|--------|------|-------|
| [0085](0085-retire-the-materialized-tartaro-actions-trait.md) | Retire the materialized tartaro_actions trait | Accepted | 2026-10-29 | yggdrasil-core / Tartaro effective actions; integration-tartaro-dakasa team reactors |
| [0086](0086-compute-tartaro-effective-actions-with-one-predicate-god-mode-and-wildcard-expansion.md) | Compute Tartaro effective actions with one predicate, a god-mode verdict and wildcard expansion | Accepted | 2026-10-29 | yggdrasil-core / Tartaro effective actions (console and directory machine variants) |
| [0087](0087-terminate-every-session-when-a-collaborator-can-no-longer-sign-in.md) | Terminate every session when a collaborator can no longer sign in | Accepted | 2026-10-29 | yggdrasil-core / collaborator sessions, SSO session reuse, OIDC token issuance and collaborator status writers |
| [0088](0088-remove-the-body-asserted-third-party-identity-exchange.md) | Remove the body-asserted third-party identity exchange | Accepted | 2026-10-29 | yggdrasil-core / third-party authentication (`/api/v1/auth/third-party/*`) |
| [0089](0089-dispose-an-abandoned-started-capacity-dispatch-without-fabricating-its-return.md) | Dispose an abandoned started capacity dispatch without fabricating its return | Accepted | 2026-11-02 | yggdrasil-core / capacity dispatch (`capacity_dispatch_prestart_v1`) operator resolution |
| [0090](0090-keep-an-observed-capacity-dispatch-return-durable-and-dispose-a-lost-finalization.md) | Keep an observed capacity dispatch return durable, and dispose a lost finalization | Proposed | 2026-11-02 | yggdrasil-core / capacity dispatch (`capacity_dispatch_prestart_v1`) finalization and operator resolution |
| [0091](0091-admit-a-same-build-replacement-after-an-external-cause-failed-installed-disposal.md) | Admit a same-build replacement after an external-cause failed-installed disposal, proven by a promoted peer Guest of the same build | Proposed | 2026-11-02 | yggdrasil-core / capacity failed-installed Guest disposal replacement gate and operator resolution |
| [0092](0092-quiesce-a-v2-failed-installed-disposal-whose-guest-refused-the-retirement-from-a-native-off-read.md) | Quiesce a V2 failed-installed disposal whose Guest refused the retirement, from a native OFF read | Proposed | 2026-11-02 | yggdrasil-core / capacity failed-installed Guest disposal (`original_production_v2`) operator resolution |
| [0093](0093-sign-steady-notify-canaries-with-a-guest-admissible-uuid-owner.md) | Sign steady Notify canaries with a Guest-admissible UUID owner, and spend the publication budget only on sendable publications | Proposed | 2026-11-02 | yggdrasil-core / original Guest Notify canary (stable-epoch maintenance owner, challenge validation, publication budget, nonce hold diagnostics) |
| [0094](0094-keep-installed-guest-members-across-capacity-policy-versions-with-an-unchanged-guest-contract.md) | Keep installed Guest members across capacity_policy versions with an unchanged Guest contract | Proposed | 2026-11-02 | yggdrasil-core / original Guest reconcile installed member lookup, canary and retirement admission, stable-epoch carry-over; Core PostgreSQL pool default |
| [0095](0095-dispose-the-single-failed-installed-tail-of-a-guest-expansion.md) | Dispose the single failed installed tail of a Guest expansion | Accepted | 2026-11-02 | yggdrasil-core / original Notify Guest failed-installed disposal |
| [0096](0096-dispose-recorded-unknown-maintenance-refreshes-without-rewriting-their-return.md) | Dispose recorded unknown maintenance refreshes without rewriting their return | Accepted | 2026-11-02 | yggdrasil-core / distinct immutable operator disposition of recorded failed maintenance refreshes |
| [0097](0097-bind-current15-to-an-authenticated-current-lifetime-initializer.md) | Bind current15 to an authenticated current-lifetime initializer | Accepted | 2026-11-02 | Owned operational network Guardian / cross-boot initializer provenance, immutable historical full120 and unchanged current15 native guards |
| [0098](0098-quarantine-a-previously-serving-single-guest-before-native-absence.md) | Quarantine a previously serving single Guest before native absence | Accepted | 2026-11-02 | Original Notify Guest / history-preserving S1 quarantine, native OFF and complete absence with observed floor deficit |
| [0099](0099-retain-canonical-and-boot-v2-guardian-authorities-across-a-new-core-pair.md) | Retain canonical and boot-v2 Guardian authorities across a new Core pair | Accepted | 2026-11-02 | Owned operational network Guardian / G7 image pair, dual historical authority and immutable lifetime/budget inheritance |
| [0100](0100-preserve-g7-network-authority-before-a-scheduler-fix-core-rollout.md) | Preserve G7 network authority before a scheduler-fix Core rollout | Accepted | 2026-11-03 | Owned operational network Guardian / G8 historical authority, exact image pair and separately typed Core CAS |
| [0101](0101-finish-an-authenticated-partial-poweroff-with-a-separate-native-forward-proof.md) | Finish an authenticated partial poweroff with a separate native forward proof | Proposed | 2026-11-03 | Core / ordinary useful tail retirement, live and historical native-OFF forward proofs |
| [0102](0102-preserve-g8-authority-for-a-held-original-core-image-rollout.md) | Preserve G8 authority for a held-original Core image rollout | Proposed | 2026-11-03 | Owned network Guardian / G9 fourth historical authority and separately typed held-original image CAS |
| [0103](0103-dispose-recorded-context-refused-http-maintenance-without-replay.md) | Dispose recorded context-refused HTTP maintenance without replay | Proposed | 2026-11-03 | Core recorded maintenance disposition |
| [0104](0104-separate-retirement-observer-from-historical-mutation-authority.md) | Separate the retirement observer from historical mutation authority | Proposed | 2026-11-04 | Existing dedicated read-only service / partial-retirement absence |
| [0105](0105-continue-settled-retirement-absence-under-a-new-owner.md) | Continue settled retirement absence under a new owner | Proposed | 2026-11-04 | Original Guest retirement / automatic GET-only settled-absence continuation |
| [0106](0106-close-an-accepted-unwitnessed-expansion-with-a-separate-cleanup.md) | Close an accepted unwitnessed expansion with a separate cleanup | Accepted | 2026-11-05 | Core / failed unwitnessed expansion cleanup, normal one-shot destroy and truthful physical closure |
| [0107](0107-count-tartaro-action-holders-with-the-effective-actions-predicate.md) | Count Tartaro action holders with the same predicate as the effective-actions read | Accepted | 2026-11-08 | yggdrasil-core / Tartaro action-holder roster (`GET /api/v1/tartaro/action-holders`) |
| [0108](0108-resume-a-failed-settled-continuation-before-its-first-read.md) | Resume a failed settled continuation before its first read | Proposed | 2026-11-10 | Original Guest retirement / typed automatic pre-read-failure provenance |
| [0109](0109-read-legacy-profile-inventory-through-an-independent-observer.md) | Read legacy profile inventory through an independent observer | Proposed | 2026-11-10 | Core / exact AWS/c34 forward inventory, independent actual observer source and unchanged mutation authority |
| [0110](0110-recover-a-closed-failed-finish-after-normal-guest-poweroff.md) | Recover a closed failed finish after normal Guest poweroff | Accepted | 2026-11-11 | Original Guest retirement / automatic normal-success failed-finish provenance and fresh fenced native owner |
| [0111](0111-resume-installed-readiness-after-a-recorded-provision-timeout.md) | Resume installed readiness after a recorded provision timeout | Proposed | 2026-11-11 | Core / distinct automatic unknown installed-provision timeout disposition and fresh readiness origin |
| [0112](0112-close-a-recorded-failed-plan-without-committed-authority.md) | Close a recorded failed plan without committed authority | Proposed | 2026-11-11 | Core / automatic pre-action dispatch disposition |
| [0113](0113-handoff-exhausted-installed-readiness-to-one-new-generation.md) | Hand off exhausted installed readiness to one new generation | Proposed | 2026-11-12 | Core / one immutable exhausted origin and one readiness-only successor |
| [0114](0114-continue-after-a-closed-deadline-failed-absence-read.md) | Continue after a closed deadline-failed absence read | Proposed | 2026-11-12 | Core / typed read-only continuation after an authentic closed absence deadline failure |
| [0115](0115-recover-a-closed-forward-before-any-delete-authority.md) | Recover a closed forward before any DELETE authority | Proposed | 2026-11-12 | Core / exact closed pre-DELETE failure and new fenced first-delete owner |
| [0116](0116-dispose-a-superseded-equivalent-policy-readonly-maintenance-failure.md) | Dispose a superseded equivalent-policy readonly maintenance failure | Proposed | 2026-11-14 | Core / serialized policy publication and immutable superseded-policy HTTP maintenance disposition |
| [0117](0117-dispose-an-expired-prepared-only-maintenance-nonce-failure.md) | Dispose an expired prepared-only maintenance nonce failure | Proposed | 2026-11-14 | Core / strict SQL-only unknown-maintenance subtype and immutable prepared PUB provenance |
| [0118](0118-close-a-witnessed-unenrolled-expansion-with-a-separate-cleanup.md) | Close a witnessed unenrolled expansion with a separate cleanup | Proposed | 2026-11-14 | Core / typed HZN witnessed-unenrolled cleanup, immutable original failure and one owned destroy child |
| [0119](0119-retain-immutable-guest-contracts-across-member-cohorts.md) | Retain immutable Guest contracts across member cohorts | Proposed | 2026-11-14 | Core / explicit member contract succession and truthful native inventory aggregation |
| [0120](0120-separate-core-control-authority-from-api-worker-lifetimes.md) | Separate Core control authority from API worker lifetimes | Proposed | 2026-11-16 | yggdrasil-core / process roles and native lifetime adoption |
| [0121](0121-dispose-native-failed-births-before-registration-separately.md) | Dispose native failed births before registration separately | Proposed | 2026-11-21 | Core / distinct fenced abort without a fabricated SDK lifetime |
| [0122](0122-recover-one-expired-unredeemed-native-abort-authority.md) | Recover one expired unredeemed native abort authority | Proposed | 2026-11-21 | Core / explicit one-parent administrative authority recovery |
| [0123](0123-quarantine-one-uncertain-never-admitted-native-abort.md) | Quarantine one uncertain never-admitted native abort | Proposed | 2026-11-21 | Core / separate append-only administrative classification, original unknown retained |
| [0124](0124-review-quarantines-explicitly-for-a-different-manual-failed-birth-abort.md) | Review quarantines explicitly for a different manual failed-birth abort | Proposed | 2026-11-21 | Core / additive explicit human disposition with honest retained raw uncertainty |
| [0125](0125-retain-permanent-native-quarantine-across-logical-policy-revisions.md) | Retain permanent native quarantine across logical policy revisions | Proposed | 2026-11-25 | Core / immutable original quarantine custody and exact logical scope compatibility |
| [0126](0126-retire-a-migrated-native-origin-administratively.md) | Retire a migrated native origin administratively | Proposed | 2026-11-25 | Core / immutable obsolete-origin retirement, permanent UID deny and truthful administrative evidence |
| [0127](0127-recover-one-proven-unredeemed-native-protect-separately.md) | Recover one proven unredeemed native protect separately | Proposed | 2026-11-25 | Core / explicit one-child protect recovery with immutable four-refusal history and fresh SDK protocol evidence |
| [0128](0128-bind-adaptive-capacity-to-fresh-provider-observations.md) | Bind adaptive capacity to fresh provider observations | Proposed | 2026-11-27 | Core / runtime market observations and serialized adaptive planning |
| [0129](0129-observe-native-worker-pools-independently-of-hpa.md) | Observe Native worker pools independently of HPA | Proposed | 2026-11-27 | Core / typed Native worker pool observations |
| [0130](0130-plan-owned-native-worker-retirement-without-new-price-authority.md) | Plan owned Native worker retirement without new price authority | Proposed | 2026-11-27 | Core / retirement-only planning and fresh claims without new allocations |
| [0131](0131-record-native-worker-attempts-under-fenced-parent-reservations.md) | Record Native worker attempts under fenced parent reservations | Proposed | 2026-11-27 | Core / separate UUID child authority, private original custody and typed physical births |
| [0132](0132-bind-private-native-creator-commands-to-original-reservations.md) | Bind private Native creator commands to original reservations | Proposed | 2026-11-27 | Core / immutable private creator authority, compiled SDK scope and custody-first callbacks |
| [0133](0133-materialize-private-native-bootstrap-before-the-original-create-grant.md) | Materialize private Native bootstrap before the original create grant | Proposed | 2026-11-27 | Core / machine-only bounded private preflight outside reservation locks |
| [0134](0134-fence-preadmission-worker-cleanup-separately-from-admission.md) | Fence pre-admission worker cleanup separately from admission | Proposed | 2026-11-27 | Core / default-off shared admission arbiter, one-send cleanup permits and complete component closure |
| [0135](0135-shard-the-complete-source-census-through-a-pinned-dual-reader.md) | Shard the complete source census through a pinned dual reader | Proposed | 2026-11-27 | Core / pinned v1 compatibility and bounded complete v2 source evidence |

- [ADR-0137: Qualify Native births with an independent physical reader](0137-qualify-native-births-with-an-independent-physical-reader.md)
- [ADR-0138: Bind Native provider RPC to protected mutual TLS clients](0138-bind-native-provider-rpc-to-protected-mutual-tls-clients.md)
- [ADR-0141: Qualify HCloud births with explicit project and action witnesses](0141-qualify-hcloud-births-with-explicit-project-and-action-witnesses.md)
- [ADR-0139: Compose Native worker runtime from protected original ports](0139-compose-native-worker-runtime-from-protected-original-ports.md)
| [0136](0136-close-expired-unredeemed-native-reservations-with-retained-no-send-proof.md) | Close expired unredeemed Native reservations with retained no-send proof | Proposed | 2026-11-27 | Core / immutable unsent closure and shared redemption arbiter |

- [ADR-0140: Bind Native floor network permissions to sealed births and original custody](0140-bind-native-floor-network-permissions-to-sealed-births-and-original-custody.md)

- [ADR-0142: Pair concrete Native runtime with typed HCloud qualification](0142-pair-concrete-native-runtime-with-typed-hcloud-qualification.md)
- [ADR-0143: Bind floor network RPC to protected mutual TLS clients](0143-bind-floor-network-rpc-to-protected-mutual-tls-clients.md)

- [ADR-0144: Retain transport facts from the same sealed physical read](0144-retain-transport-facts-from-the-same-sealed-physical-read.md)
- [ADR-0145: Compose Native network runtime from sealed worker and floor ports](0145-compose-native-network-runtime-from-sealed-worker-and-floor-ports.md)
- [ADR-0146: Bind private guest witness identities to immutable Attempt Execution](0146-bind-private-guest-witness-identities-to-immutable-attempt-execution.md)

- [ADR-0147: Receive Native abort closure from independent original resource inventory](0147-receive-native-abort-closure-from-independent-original-resource-inventory.md)
- [ADR-0148: Install Native runtime under one private main-process owner](0148-install-native-runtime-under-one-private-main-process-owner.md)

- [ADR-0149: Execute Native expansion through durable child and phase receiving](0149-execute-native-expansion-through-durable-child-and-phase-receiving.md)

- [ADR-0150: Qualify Native readiness with one owned finite probe run](0150-qualify-native-readiness-with-one-owned-finite-probe-run.md)

| [0151](0151-bind-native-placement-and-member-retirement-to-one-effect-permits.md) | Bind Native placement and member retirement to one-effect permits | Proposed | 2026-11-28 | Core Native placement and member retirement |
| [0152](0152-consume-independently-verified-current-native-authority.md) | Consume independently verified current Native authority | Proposed | 2026-11-28 | Core Native current-authority consumption and private transaction seals |
| [0153](0153-seal-native-workload-revisions-to-approved-history.md) | Seal Native workload revisions to signed monotonic approval history | Proposed | 2026-11-28 | Core Native approved workload revisions and private current authority |
| [0154](0154-retire-admitted-native-workers-with-an-owned-shrink-parent.md) | Retire admitted Native workers with an owned shrink parent | Proposed | 2026-11-29 | Core Native admitted retirement, complete custody and zero-idle demand |
| [0155](0155-clean-unbound-zero-idle-pods-without-a-worker-authority.md) | Clean unbound zero-idle Pods without a worker authority | Proposed | 2026-11-29 | Core / Native workload lifecycle |
| [0156](0156-own-native-profile-transitions-with-one-durable-parent.md) | Own Native profile transitions with one durable parent | Proposed | 2026-11-30 | Core Native capacity planner, private runtime and custody |
| [0157](0157-renew-native-artifact-credentials-under-exact-active-secret-cas.md) | Renew Native artifact credentials under exact active-secret CAS | Proposed | 2026-11-29 | Core private Native bootstrap artifact credentials |
| [0158](0158-initialize-native-artifact-secret-pairs-through-owner-only-cli.md) | Initialize Native artifact secret pairs through an owner-only CLI | Proposed | 2026-11-29 | Core private owner initialization of artifact credentials |
| [0159](0159-verify-pre-existing-enrollment-inputs-and-rotated-input-custody.md) | Verify pre-existing enrollment inputs and rotated input custody | Proposed | 2026-11-30 | Core Native enrollment and rotated input custody |
