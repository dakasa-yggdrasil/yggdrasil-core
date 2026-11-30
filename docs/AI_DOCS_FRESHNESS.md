# Documentation freshness

verified_at_commit: 8eec7ef64ce588ee80f9fee34f1603c336b8c795
verified_diff_sha256: 2f26d9097e1a398094e3c1705bb71f1da2756b6da672be186f86d35d3619b77d
reconciler_schema: 1

This candidate composes admitted-worker retirement and workerless eviction with
the optional provider profile transition. That transition retains original
authority and the current owner separately, keeps admitted incumbents eligible
until per-worker retirement, and requires useful replacement capacity and a
fresh final inventory before promotion. ADRs 0154 through 0159 describe the
separate scopes of retirement, eviction, profile transition, artifact credential
renewal, explicit credential initialization and enrollment input custody.

The schema 126 CI checks retain the earlier migration guards on PostgreSQL 16
and 17. Dedicated controls exercise profile custody, the current claim, empty
and overlap transitions, and incumbent placement. The original CI8 failure is
preserved. Its causal fixture now starts the original provider deadline at the
provider boundary after the real prephase effects.

The service-contract census was regenerated from the composed source, covering
1,155 production source files. The contract binds the fixed private profile
callbacks, the protected outbound SDK paths and the separate local credential
initialization command. Documentation, ADR links and evidence hashes were
reviewed against the composed code.

The installed CLI generated the source plan, machine context and repository
summary. Its SHA256 is
`d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7`.
Tests and analysis are required in GitHub Actions. The source review does not
qualify a production rollout, provider capacity or workload throughput.

The first candidate CI exposed nine analysis findings, a TLS request rejected
before reaching the STS test server, and profile PostgreSQL fixtures that
carried incomplete integration type definitions, zero quota use with an
admitted incumbent, and the wrong namespace for the synthetic registry realm.
This candidate accepts the STS SDK's literal root path under the existing
fixed TLS origin, uses admitted fixture usage and valid catalog identities,
and keeps all original timing and authorization assertions. Prior failures are
retained. The corrected head must pass CI.

The second candidate stopped in the dedicated profile lane on PostgreSQL 16
and 17. On each major, eleven controls refused parent creation before the
intended assertions, and one history control showed a fractional claim being
counted as its rounded integer. The corrected fixture samples its clock after
the actual observation and records an invocation return before testing
takeover. The history join compares canonical JSONB text, identically in Core
and the protected-platform mirror.

Schema 126 also disambiguates the admitted network plan alias so the legacy
retirement path can issue its permit. Its Member guard preserves ordinary
stock-scheduler placement for the exact serving incumbent before its
retirement admission. A PostgreSQL case covers issue and redemption within
that original deadline. The complete census still covers 1,155 product source
files, and all 30 service evidence pins match. Earlier CI outputs are retained
with their original cut. Tests and analysis for these changes run in GitHub
Actions.

The next PostgreSQL 16 and 17 runs reached creation redemption and admitted
retirement. The empty-pool fixtures now use the existing synthetic current
allocator-fence producer through the normal redemption path. The admitted
retirement guard joins the original planner preparation and the current
controller claim in their respective domains. The overlap case records a
first controller claim whose counters are below the original planner
generation and fence. Schema 126 retains its original Down section.

Both PostgreSQL versions then passed the pool-empty flow, placement and
the lost-original refusal. The complete overlap success case reached the
last retirement operations, but exhausted its 20-second test context.
That case now uses a one-minute test context under the existing 90-second
dispatch lease. All effect counts and closure assertions remain required.

PostgreSQL 16 completed the overlap case in that bounded context. The
PostgreSQL 17 incumbent reached its final Member operation but stayed in
the draining state. The CI fixture now records only redacted Member and
network state on failure to identify which settlement gate refused progress.

Network removal now retains the earliest qualified permit cutoff rounded
down to PostgreSQL microseconds in both the immutable JSON and the indexed
deadline. The admitted retirement fixture exercises a caller cutoff with a
fractional microsecond and compares the persisted forms after the real chain.

## Prior CI and source reviews

CI7 completed all 56 checks with 54 successes, one aggregate PostgreSQL
package failure and one expected publisher skip. All published originals are
retained: 56 API-digest/size-verified ZIPs, 54 complete job logs, the skipped
publisher response and the external CodeQL summary with zero annotations.
Unit131 and ownership2 passed. Member PostgreSQL matrices recorded 203 root
executions and 202 passes; the final PG16 control was incomplete when its
package alarm fired. No pass is inferred for that unfinished control.

The complete retirement chain passed both terminal-Pod cases on PG16 and PG17.
All three new network issue controls also passed on both majors. The real
KinD controls passed 147 named cases and installed controls passed 44 matrix
executions. Their existing private deadlines and effect/custody criteria are
unchanged; previous failed originals remain failed.

The 35-root PG16 repository package started its final bounded original-right
control after 280.287 seconds, leaving 19.776 seconds before the old five-minute
package alarm. The same control completed in 22.74 seconds on CI6 PG16 and
22.36 seconds on CI7 PG17. Its original 35-second context and intentional
sleep-to-original-deadline/advisory-lock barrier remained active at the alarm.
The newly added three-case network root completed in 40.62 seconds on PG16.
This is measured aggregate work exceeding the package budget, not a new
operation timeout or an extension of an original right.

Only the existing PostgreSQL go-test package watchdog changes from five to
seven minutes. The actual job ceiling remains 15 minutes; unit/ownership
watchdogs, all 20/2/4/35-second private limits, every root, selector, race/count,
positive chain and negative clock assertion remain exact. There is no split,
dropped case, retry, cancellation, product, SQL, ABI or runtime change.

The independent one-path causal Source peer closed before publication. All
1101 production Source facts, interface counts and 29 service evidence pins
remain unchanged. The 138-row ADR index and Proposed ADR-0154/0155 remain fresh.
The exact selection remains 131 unit, 35 PostgreSQL roots per major and 2 ownership roots: 168 distinct
and 203 matrix executions intended for CI8, not passes.

The actual installed d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
development CLI generated the schema-one five-target Source plan and ai all
outputs with ten actual input hashes and dirty=true provenance. Source/head
plans must retain the same source-diff digest. All normal CI8 gates remain
required. No local test/build/compiler/analyzer/SQL or runtime effect occurred.
Synthetic external facts do not qualify live adoption, SDK E2E or capacity.

## CI6 causal review (historical)

CI6 completed all 56 checks with 53 successes, 2 failures and 1 expected
publisher skip. All 131 unit and 2 ownership roots passed. Each PostgreSQL
16/17 matrix ran 34 roots with 33 passes and one admitted retirement failure.
The real KinD controls passed all 147 named cases, installed controls passed
44 matrix executions, and MissingOriginal passed on both PostgreSQL majors.
All published originals and previous failed results remain retained.

The remaining admitted chain reached the one provider send and four observed
Member effects, including registry retirement, before the network removal held.
The issuer retained a network expiry later than its authenticated current facts
and original caller. The unchanged redeem guard correctly rejected that mismatch.

Admitted network removal now obtains its protected current cut outside the policy
transaction. The immutable grant retains the minimum of the original caller,
live shrink parent, configured network cap and the same private current facts.
Under existing locks the selected policy, command and signed revision identities
are checked, then the final database clock and an encrypted network_issue seal
precede grant insertion. The observed registry child's original context remains
unchanged; its old deadline is not a perpetual cleanup cap. Legacy issue and all
redeem, one-send, original custody, absence and settlement predicates remain intact.

The existing positive fixture retains the actual remove load/redeem/receive
boundary and verifies the immutable original grant's caller cap. One new real
PostgreSQL root exercises an expired private cut after an actual manifest lock
wait, a caller without a deadline, and cancellation after the actual lock wait.
Each requires zero remove grants/seals/new network effects. Invalid original
callers cannot obtain a replacement grant. Existing 20-second positive, 2-second
clock adversary and 4-second MissingOriginal budgets are unchanged.

The independent three-path Source peer closed before publication. The textual
census retains 1101 production paths with 1099 unchanged facts and only two
production hashes changed. All interface counts and 29 service evidence pins
align. The 138-row ADR index and Proposed 0154/0155 need no new decision.
The existing selector now includes 131 unit, 35 PostgreSQL roots per 16/17 and
2 ownership roots: 168 distinct and 203 matrix executions intended, not passes.

The actual installed d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
development CLI generated the schema-one five-target Source plan and ai all
outputs, retaining ten actual input hashes and dirty=true provenance.
Source/head plans must retain the same source-diff digest. Every normal CI7
gate remains required. No local tests, build/compiler, analyzer, SQL or runtime
effect occurred. Synthetic external facts do not qualify live adoption/capacity.

## CI5 causal review (historical)

CI5 completed all 56 checks with 52 successes, 3 failures and 1 expected
publisher skip. All 131 unit and 2 ownership roots passed. PostgreSQL 16 ran
34 roots with 32 passes; PostgreSQL 17 ran 34 with 33 passes. Installed controls
completed 44 matrix executions with 44 passes. All published originals are
retained, including the real KinD bind failure and the two downstream reports
that were never created. No failed result is reclassified.

The two admitted Member context constructors normalize the selected original
deadline to UTC without changing its instant or cap. This preserves the strict
UTC proof and SDK wire predicates. The fixture checks the actual serialized
context before each existing Member send. The original missing-provider error,
immediate caller context state and original deadline are retained at the same
existing failure assertion; its cause remains unproved and no timeout or expected
provider count changes.

Both actual SDK child launchers now bind their own ephemeral listeners. Listener
discovery intersects the live child's file-descriptor socket inodes with LISTEN
entries, then requires its real successful Describe before returning the private
endpoint. A single Wait observes exit and joins deferred cleanup. There is no
picked-port close/rebind window, process restart, redirect, proxy, fake endpoint
or enlarged readiness budget. The pinned SDK and later protocol checks remain
unchanged. Normal KinD CI must qualify this lifecycle correction.

Independent peers closed UTC3, the safe diagnostic and both launcher paths.
The textual census retains 1101 production paths with 1099 unchanged facts;
only parent/seeds hashes change. All interface counts and 29 service evidence
pins align. The 138-row ADR index and Proposed 0154/0155 need no new decision.
The unchanged member selection remains 131 unit, 34 PostgreSQL roots per 16/17
and 2 ownership (167 distinct/201 matrix intended).

The actual installed d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
development CLI generated the real schema-one five-target Source plan and
ai all outputs. Ten actual input hashes and dirty=true provenance are retained.
Source/head plans must retain the same source-diff digest. Every normal CI6
gate remains required. No local test/build/compiler/analyzer/SQL or runtime
effect occurred. Synthetic external facts do not qualify live adoption/capacity.

## CI4 causal review (historical)

Current CI4 completed all 56 checks with 53 successes, 2 failures and 1 expected
publisher skip. All 131 unit and 2 ownership roots passed; each PostgreSQL 16/17 run executed
all 34 roots with 30 passes and 4 admitted retirement failures. Installed controls separately
completed 44 matrix executions with 44 passes. All original failures and receipts
remain immutable; no CI5 or live runtime qualification is claimed here.

The admitted provider producer now canonicalizes only an inherited context
deadline to UTC before selecting its minimum. The instant and original cap
remain unchanged, while the existing strict UTC validator remains intact.
The complete positive Store chain uses an explicit FixedZone deadline at the
same 20-second budget. Both retained wrapper and provider JSON deadlines must
equal the original UTC RFC3339Nano string, without timestamp precision loss.
All prior terminal-Pod, same-parent, one-send, original custody, absent-entry,
PDB and rebound assertions remain unchanged.

Schema 122 stores the permit lifetime in immutable context.not_after. The
final-clock fixture reads that actual JSON timestamp instead of a nonexistent
column. Its original two-second evidence cap, actual manifest lock waiter,
post-lock database clock and zero-token/send assertions remain unchanged.
No API, migration, UTC predicate, current-cut lock or expiry rule changed.

The independent two-path causal Source peer closed before publication.
The textual census retains 1101 production paths with 1100 unchanged facts;
only the admitted provider file hash changes. Interface counts and all 29
service evidence pins remain aligned. The 138-row ADR index and Proposed
0154/0155 require no new contract decision. Select-only coverage remains 131
unit, 34 PostgreSQL roots per 16/17 and 2 ownership (167 distinct/201 matrix
intended). No test, compiler/build, analyzer, SQL, product or provider ran locally.

The actual installed d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
development CLI generated the real schema-one five-target Source plan and
ai all outputs, retaining ten actual input hashes and dirty=true provenance.
The service contract was updated with Source; the ADR index is already fresh.
Source/head plans must retain the same source-diff digest. Every normal CI5
gate remains required. This metadata grants no Native capacity or adoption.

## CI3 causal review (historical)

Current CI3 causal review preserves its actual130 unit executions (125pass,
5fail) and each PostgreSQL16/17 selection (34run,26pass,8fail). The network and
actual mTLS callback controls passed and lint succeeded. Remaining failures
separate signed-catalog fixture encoding, BEGIN catalog JSON identity and the
first admitted-cordon fixture observation. Existing failed returns stay failed.

The catalog wrapper now uses native typed JSON, preserving the embedded Secret
reference exactly as signed. Its exact emitted wire has an assembly prerequisite;
the positive still requires full real custody mTLS/signature14/semantics. The
expired adversary is natively encoded after re-signing. The private DTO encoder
and production validation are unchanged. Admitted candidate fixture labels come
from its same retained Attempt; four missing-label adversaries require no member
send. The Store comparator validates original RawMessage values and reuses the
lossless UseNumber archive canonicalizer. JSONB key order/whitespace no longer
become a base64 byte comparison, while precision, array order, type, duplicates,
trailing data and conservative numeric lexemes remain protected.

All three scoped Source peers closed. The actual textual census keeps1101
production paths and1100 unchanged facts; only the existing Store file hash
changes. Interface counts, all29 service evidence pins and the138-row ADR index
remain aligned;0154/0155 stay Proposed. Select-only coverage becomes131 unit,
34 PostgreSQL roots per16/17 and2 ownership (167distinct/201matrix intended).
No test, compiler/build, analyzer, SQL, product or provider ran locally.

The actual installed d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
CLI generated the real schema-one five-target plan and ai all outputs for Source
1b04b6318782f897cb0efcf342716cd79de14e5a, with ten actual input hashes and dirty=true.
The service contract was updated with Source; the ADR index is already fresh.
Source/head source-diff digests must match. Old CI3 work continues on its pinned
1011 checkout, without concurrency cancellation or mutable Core ref resolution;
all its originals remain independently receivable after the normal CI4 push.
CI4 must execute every unchanged gate; neither this review nor fixtures claim
runtime/SDK/provider qualification, adoption or paid Native capacity.

## CI2 causal review (historical)

Current CI2 causal review preserves the actual failed controls and original
returns. The dedicated unit selection executed130 roots with124 pass and6 fail;
PostgreSQL16/17 each executed34 with26 pass and8 fail, with no skipped roots.
The remaining long CI2 jobs are being received independently; no all-CI2 pass
or final operational qualification is claimed by this Source successor.

The Kubernetes Deployment fixture now uses its real API JSON encoding, retaining
top-level TypeMeta. Production still checks every original, signature14, PKI,
clock and complete selected-workload/namespace roster. Product and PG fixture
retirement ordering now read immutable attempt.created_at from JSON, matching
schema113 rather than referencing a nonexistent SQL column. Callback errors
propagate across query parsing and any grant returned with a redemption error
is closed before refusal. Existing mTLS controls cover the retained response
identities and copied grant closure. The network fixture now matches both
retirement modes; two boolean expressions remain equivalent. Three safe fixture
stage labels distinguish Begin, Observe and Issue without changing acceptance.

All nine causal files match their closed independent Source peers. The static
census keeps1101 production paths with1097 unchanged facts; only four production
file hashes change. Interface counts and the existing130 unit/34 PG/2 ownership
selection are unchanged. All29 service-contract evidence hashes match actual
files. The ADR index stays138 rows with0154/0155 Proposed and no changed Decision.
No tests, build/compiler/analyzer, SQL, product or provider ran locally.

The actual installed d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
CLI (dakasa dev (none)) generated the real schema-one plan and ai all outputs
for Source 0e96bf3aeb6093c044adc1fcc728cd7fc928fb50. Its ten actual input hashes and
dirty=true provenance are retained. The guarded service contract was updated
with Source; the ADR index is already fresh. Source/head plans must retain the
same source-diff digest. CI3 must execute the unchanged complete gates; this
review grants no capacity and claims no SDK/runtime adoption or paid effect.

## CI1 successor review (historical)

Current CI1 successor review: original PR212 head bf1b503b completed all56
checks with15 success,40 failure and1 expected publisher skip. All51 published
artifacts were received with API SHA/size verified before opening. The failures
retain two compiler causes (unused time and an invalid fixture Close call) and
an actual unit control exposing reuse of the allocation guard after own cordon.
No failure was reclassified as a timeout, flake or successful missing test.

The claimed retirement now preserves complete current pool facts and uses only
its same immutable parent/dispatch/Attempt and independently observed cordon.
A new optional absent_registrations field retains the complete real Lease
entries after Node deletion. It supplies no useful capacity: ordinary
planning/Claim remains held. Registry cleanup needs the exact same entry and
observed delete child, closed billing and original provider custody. Both
queries compare JSON text to the actual UUID column explicitly as text. The
original raw RPC framing checks the new literal key before map normalization;
legacy keys/values keep their previous behavior and omission preserves bytes.

All changed code matches independently closed causal Source snapshots. New CI
controls preserve the positive chain through Node-absent/registry-present and
refuse premature absence, substituted admission and wrong proof identities.
The actual text generator records1101 production sources,340 HTTP routes,
74 event emissions and61 HTTP-egress records; all29 service evidence pins match.
Select-only census is130 unit,34 PostgreSQL roots per16/17,2 ownership:
166 distinct and200 intended matrix executions. These are authored selections;
no successor test/build/compiler/analyzer/SQL/product ran locally.

The actual installed d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
CLI (dakasa dev (none)) generated the actual five-target schema-one plan and
ai all context/summary. Ten actual input hashes and dirty=true provenance are
preserved for Source 12700f03e2cb4cdae80e7892fed94af3f1ddf99f. The Source and metadata
plans must retain the same source-diff digest. SVC was reviewed with Source;
ADR index remains138 rows with0154/0155 Proposed and no row change in this
successor. Existing reviews and CI1 originals remain immutable. No permission
or clock was renewed, and no runtime adoption or paid Native effect is claimed.

## Initial Core124/125 review (historical)

Previous review: admitted worker retirement has an owned shrink parent, separate
from pre-admission Abort. Workerless zero-idle cleanup has its own durable
request, current signed workload observation and one Eviction permit, without
an Attempt, Creator, Node or provider alias. Both paths keep final database
clock checks, original custody, shared Pod arbitration and UNKNOWN receiving.
Schemas124/125 and the opt-in runtime/callback configuration remain off until
explicit operational configuration and independently qualified facts exist.

The actual textual census generator retained 1100 production sources, 340 HTTP
routes, 74 event emissions, 61 HTTP egress records and all prior source facts.
SEMANTICS documents the new private interfaces and authority boundaries; all
29 service-contract evidence hashes match their actual files. Existing accepted
review artifacts and decisions remain intact. The ADR index contains 138 rows;
the new decisions 0154/0155 are Proposed. No prior ADR Decision was changed.

The select-only generator accounts for 127 unit, 33 PostgreSQL and 2 ownership
roots: 162 distinct and 195 intended PostgreSQL16/17 matrix executions. These
are authored CI selections, not local passes. The dedicated workflow requires
clean compiled VCS Source and keeps census/logs outside the checkout. A bounded
review found no DB-enabled workflow executing these new protected-factory tests
without explicit buildvcs=true. The no-DB catch-all retains its existing PG skip.

The installed CLI is the actual development/modified d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7,
version dakasa dev (none). Its real schema-one plan selects five targets: machine
context, freshness, repository summary, service contract and ADR index. Actual
ai all output retains dirty=true and all ten input hashes, with Source fd848270347d0f6d154c28dc973eb0f78032346f.
The guarded service contract was already reviewed and committed with Source;
metadata does not rewrite it. Only generated context/summary, this stamp and
ADR index are peripheral updates. Signing and normal hooks remain enabled.
No local tests, builds, compilers, analyzers, SQL or provider operations ran.
CI must qualify the complete changed and unchanged paths; no production adoption,
SDK activation, capacity grant or paid VM effect is implied by this review.

## Packaging review (historical)

Previous packaging review: the existing protected local Native installation
CLI is now built with CGO disabled and an explicit VCS stamp, and included as
/app/yggdrasil in the same future image as the unchanged server. The Docker
and release checks include its actual ELF architecture, exact Source revision
and unmodified stamp on both amd64 and arm64. Existing helpers, default server
entrypoint, worker alias and candidate/tag promotion behavior remain intact.
The additional network-isolated CI commands require normal help and a held
installation READ with fixed public synthetic command/digest pins and an
invalid /dev/null protected config before any DSN read, DB or provider client.
They are authored CI vectors, not a local execution or qualified new image.

The actual installed development/modified CLI remains SHA256
d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7.
Its real schema-one plan now selects seven reviews: machine context, service
config, README, freshness, repository summary, service contract and ADR index.
The service config and README retain the existing server/local-development
contract; SVC keeps its exact accepted evidence and independent prior reviews.
The runtime Go sources, census generator, source inventory and public/internal
interface facts are unchanged by these Dockerfile/shell/workflow edits. Do not
invent new census records or refresh unrelated evidence hashes. The ADR index
requires no row change because this packaging repair adds no ADR. Actual ai all
outputs and all ten current input hashes are retained with their real Source
and dirty provenance. Signing and ordinary hooks remain enabled; current default
hooks contain only samples, so no test skip or bypass is needed. All tests,
builds and image execution belong to CI. No runtime adoption is implied.

## CI5 preparation review (historical)

Previous reviewed Source: aca0f1f2c9c852f161dfec13c9329b7d059bfd14.
Previous Source diff: 37ad76597caa9f6597d1c297e7325a9af9fa5c54fc7d3cb6d6725e5d65352a25.

Current successor review: retained CI4 originals show both WholeFive controls
crossed credential inventory and then refused provider isolation. A bounded
Source review found two further parsed-DER buffers cleared before chain
verification, in provider certificates and enrollment authentication. Both
helpers now retain their bounded original DER through verification. Two new
actual-loopback TLS/mTLS regression roots require valid-chain acceptance and
parseable signature-mutation refusal, with the enrollment leaf SHA repinned
and original min clock checked. All prior controls and eleven coherent
semantic adversaries remain unchanged. This is Source repair, not a current
WholeFive pass; normal successor CI must execute the entire path.

The REPIN-specific NEW spec is round-tripped through PostgreSQL jsonb after
publication/row fences and the exact preimage check, in the same transaction.
Its returned representation supplies normal validation, exact declarations,
intended-active checksum and the closed CAS. The global checksum engine and
OLD stored specs/checksums are unchanged. The PG history assertion now accounts
for the actual setup Read/ReceiveRead records moving fully from CURRENT into
HISTORY; every total is retained and unsafe/malformed reads remain forbidden.
No SQL classifier, original expiry, authority criterion or runtime gate changed.

The unchanged textual generator actually produced 1065 source records,
61 HTTP-egress records and 73 public event records. Only the byte/hash records
for two runtime files and five actual service-contract hashes changed. The
select-only inventory contains 102 unit, 16 PostgreSQL and 2 ownership roots:
120 distinct and 136 intended PostgreSQL16/17-matrix executions, with no prior
root removed. No tests/build/compiler/analyzers/lint/vet/SQL ran locally.
Future history-v2/backend-v3 work is design only and excluded from this Source.

The actual installed development/modified CLI remains SHA256
d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7,
version dakasa dev (none). Its actual plan/ai all provenance keeps dirty=true;
all ten input hashes and all five planned targets were reviewed against actual
files. Prior reviews and original CI failures are preserved. Independent CI4
long jobs continue without cancellation or rerun; every required current-head
CI gate still must qualify. No clean/released binary, operational app-size or
freshness capacity, provider switch, paid creation or runtime adoption is claimed.

## CI4 preparation review (historical)

Current successor review: retained CI3 originals report the member-history
query SQLSTATE42725, Issue stage4 with zero authority resolver calls, refused
whole-five positive controls, a deprecated nested EndpointSubset and two
CodeQL quoting annotations. These failures remain preserved. Source fixes
parenthesize JSONB extraction before subtraction, give candidate registrations
an independent non-null list, retain parsed server DER through verification,
and mirror the complete upstream endpoint wire fields. A direct certificate
regression retains a valid chain and rejects a parseable signature mutation
even with its SHA repinned. The original whole-five controls and eleven
semantic adversaries remain unchanged; successor CI must still execute them.

The two affected CEL expressions now use explicit token builders with identical
json.Marshal-escaped literals, fragments and operand order. No suppression,
sanitizer rule, guard predicate or System mirror is changed. CodeQL and the
existing guard semantic gates remain required; Source review is not a pass.
REPIN additionally requires its dedicated envelope with complete explicit NEW
readiness producer declarations. Normal policy validation and exact comparison
precede the same closed-policy CAS. Configuration does not qualify an image,
prove owner facts or open admission; OLD history is retained byte-for-byte.

The unchanged textual generator actually produced 1065 production source
records, 61 HTTP-egress records and 73 public event records. Only four runtime
file byte/hash records and five actual service-contract evidence hashes changed;
old reviews, census rules and CI criteria remain intact. The select-only
inventory has 100 unit, 16 PostgreSQL and 2 ownership roots: 118 distinct and
134 intended PostgreSQL16/17-matrix executions. They are authored selections,
not local passes. No test, build/compiler, analyzer, lint/vet or SQL ran locally.

The installed CLI SHA256 remains
d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7;
version reports dakasa dev (none), with installed development/modified
provenance. Its real schema-one plan and ai all outputs retain dirty=true.
All ten input hashes and all five planned targets were reviewed against actual
files. No clean/released binary, successful successor CI, runtime installation,
provider switch, paid creation or production adoption is claimed.

## CI3 preparation review (historical)

Current successor review: retained CI2 originals report the exact-schema123
mismatch, repository lint/deprecation diagnostics, a null legacy projection,
missing tables in the shared revision fixture, and rejected whole-five/Issue
controls. This successor preserves those failures. It updates schema evidence,
uses the existing isolated PostgreSQL fixture, supplies the required object in
the legacy round trip and keeps only fixed private diagnostic stages/SQLSTATE.
Diagnostics do not repair or bypass an unknown semantic branch. The actual
successor CI must still qualify both positive controls and every adversary.

The Core/System guard expressions now share JSON-double-quoted fixed CEL
literals and json.Marshal-quoted dynamic values without CodeQL suppression.
Only the Scale subresource treats its omitted int32 replicas as default zero;
missing replicas on full Deployment/ReplicaSet objects remain denied. Actual
K3s CEL compilation, denial/zero controls and CodeQL remain required CI gates.

The opt-in paged workload/zlib v2 path retains all original bytes and clocks.
Physical 128/256KiB/8MiB/reply12MiB bounds remain; decoded grammar is limited to
1MiB per pack, 16MiB total and 512 logical originals. Three-item pages and 128
pages per collection are finite limits, not an operational capacity claim.
Incomplete, oversized, stale or otherwise unqualified cuts stay HOLD.

The unchanged textual generator actually produced 1065 production source
records, 61 HTTP-egress records and 73 public event records. Only five actual
service-contract evidence hashes changed; prior reviews and generator/checker
criteria remain intact. The select-only inventory contains 99 unit, 16 PostgreSQL
and 2 ownership roots: 117 distinct and 133 intended PostgreSQL16/17-matrix
executions. No test, compiler, build, linter, analyzer or SQL ran locally.

The actual installed dev/modified CLI SHA256 is
d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7;
version reports dakasa dev (none). It generated this schema-one Source plan and
both outputs. Their original dirty=true provenance is retained and every listed
input digest matches the actual file. All five planned targets were reviewed.
No clean/released binary, successful current CI, production installation,
provider switch, paid creation or runtime adoption is claimed.

## Earlier successor review (historical)

Current successor review: the first Draft CI stopped at three repository
compilation diagnostics (two inaccessible DNS-rule references and one unused
import). Their original failed jobs remain preserved; no member/PG execution
pass is claimed for that head. This successor uses the same package-owned DNS
rule, removes only the unused import, and includes the independently reviewed
complete signed five-fact fixture with actual loopback TLS/mTLS and eleven
coherent re-signed adversaries. SQL, host/process and provider facts in that
fixture remain synthetic; it is not production or complete factory evidence.
The heterogeneous quiescence-policy fields mirror System's dynamic-object
access under unchanged fixed resource/UID/selector/image predicates. Actual
K3s warning-free compilation and denial/control cases remain separate CI gates.

The actual textual source generator refreshed the unchanged 1064-record census
and matching service-contract digest without changing its criteria. The actual
Source selector now lists 92 unit,16 PostgreSQL and2 ownership roots:110 distinct
and126 intended PostgreSQL16/17-matrix executions. These are authored cases,
not local passes. Actual installed dev/modified CLI plan/generation ran in the
isolated publication worktree; all planned targets and input digests match.
Runtime adoption and provider switching remain gated and off.

## Earlier source review (historical)

Reviewed the opt-in independently interpreted Native placement runtime, signed
workload revision catalogs, exact custody and bounded local installation
commands. The intended-active NEW checksum remains behind a closed same-ID
admission gate until actual owner proof. Current catalog-head locks precede the
final database clock; original receiving and retained AEAD do not renew rights.
Independent Source review closed the real owner/enrollment/quiescence parity
findings. Guard selectors preserve all 256 scope bits in legal base32 labels.
No runtime installation, provider switch, production cycle or operational
qualification is established by this Source.

The unchanged textual source-census generator actually refreshed 1064 complete
production source records, 61 HTTP-egress records and the unchanged 73 public
event records. The two new HTTP records are the fixed tuple custody request and
its client send; no public REST route or broker capability was added. The
service contract, actual evidence digests, private read-v2 and local privileged
command documentation were reviewed together. No generator/checker criterion
or acceptance bound was weakened.

The actual Source-only member selector enumerated 90 unit, 16 PostgreSQL and
two ownership roots (108 distinct; 124 intended PostgreSQL16/17-matrix
executions). No test or compiler ran locally. The separately authored complete
five-fact signed/TLS fixture is excluded from this first Draft CI snapshot and
remains a required integration gate before adoption. Current-head CI, then
actual operator evidence, must qualify the proposed runtime.

The installed dev/modified CLI with SHA256
d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7
actually generated this Source plan and both deterministic outputs in an
isolated worktree without the unfinished fixture. Raw generated dirty=true
provenance is retained; no clean released CLI is claimed. All five planned
targets were reviewed and the three stamp fields come from that exact plan.

## Prior reviews

Reviewed the independently verified current Native authority consumer against
actual fetched Main75a71b79a75bf049598e18521bb6cd32c0aa17cf. The thirty-path
Source includes the accepted eighteen-product partition, six unit roots, the
receiving fixture adaptation, nine documentation/evidence paths and three new
PostgreSQL roots. The only formatter successor removes one final blank line
from the new Proposed ADR0152; all product and PG bytes remain reviewed.

All nine member lanes require one privately owned, current cut. Original
context, immutable rights and min-ALL original clocks are never renewed by a
new observation or a database reload. Private AEAD seals append in the same
transaction and reopen the exact retained SeedID/cut without a latest lookup or
WAN call under database locks. Phase Redeem rechecks the same cut after its
final integration manifest locks and then checks the database clock. Runtime
Stop cancels and joins borrowed resolution without closing the borrowed owner.
Historical receiving custody and existing SDK/guest/workload scope and image
expectations retain their contracts.

The real independently qualified semantic authority factory remains absent.
The actual addon passes nil, and all current-authority operations remain HOLD.
The private readiness marker, an SDK projection or copied canaries cannot
install or qualify that missing verifier. No operational installer, paid
creation, provider effect or runtime adoption is claimed. Approved revision
catalogs and remaining operational counterparts are outside this Source slice.

The complete source census has1029 records,1027 retained plus two new product
files, with59 HTTP egress records,73 public event records and29 actual evidence
references. The existing settlement event only moves its Source line; its event,
type and argument hash remain unchanged. No inventory generator or checker was
changed. Source and documentation peers closed one phase-lock clock finding and
one bounded test-cleanup finding without weakening their acceptance criteria.

CI-only fixtures use real PostgreSQL parent/command/Attempt records and actual
Phase Redeem, but semantic facts, provider/SDK and factory vectors remain
explicitly synthetic. The three new PG roots qualify same-cut helper reload,
original lifetime caps and a real manifest-lock waiter with a fresh positive
control. Nine lane seals are not nine orchestration effects. Authored inventory
is57 distinct roots:46 unit,2 ownership and9 PG roots, with the PostgreSQL16/17
matrix yielding66 intended executions. These are intended checks, not CI passes.
No local test, compiler, build, lint, vet, SQL, cloud or provider execution ran.

The installed CLI actually generated the schema-one content-addressed Source
plan and completed ai all with exit0. Its exact SHA256 is
d8ed72559b32e72f7d48071046adbe48ef935d0996b8ff4364a111f70413fab7;
version reports dakasa dev (none). These are the same retained installed
development/modified bytes, not a clean released CLI. Generated context reports
this actual Source with dirty=true; that original generated output is retained.
Only the two normal generated outputs and this stamp form the metadata commit.
Current-head mandatory CI remains required; Root alone merges or adopts.

The first PR210 headdfc1e17e and its actual CI failures are retained. Repository
compilation stopped on one unused encoding/json import in member_plans.go;
PostgreSQL16/17 roots did not execute and ownership was skipped after the unit
build failure. The accepted four-path successor removes only that import,
regenerates the existing source census and updates its actual evidence hash.
The key set remains1029 with no additions or drops; only the plans file fact
changes, while59 egress and73 events remain byte-exact. No test, authorization,
expiry, schema, checker or generator criterion changed. Current successor CI
must execute the intended roots; the missing first-head runs are not passes.

The second headbc0105e4 compiled and its46 member unit plus2 real ownership
roots passed in retained original CI. Each PostgreSQL version executed all9
roots:6 old roots passed and3 new roots failed when the SQL-only fixture's zero
Phase arrays serialized as null through the existing nonnull decoder. The
accepted test-only successor initializes only those two arrays and verifies the
actual Facts JSON round trip before persistence, retaining Complete=false and
all expiry, lock-wait, positive-control and AEAD assertions. This adds no API,
canary, installed verifier or completeness fact.

The real linter separately found two incoming clock arguments overwritten
before use. The accepted equivalent Source successor retains the same function
types, callers, check order and currentCutTx arguments after final locks; the
only local clock used comes from that same final database-clock result. The
two real source facts and index hash are regenerated with the unchanged
non-test generator. All1029 keys,59 egress records,73 public events and29
contract references remain intact. Both original failed CI sets are preserved.
Current-head CI must qualify all intended executions; no missing or failed
check is relabeled as success. The real authority factory remains nil/HOLD.
