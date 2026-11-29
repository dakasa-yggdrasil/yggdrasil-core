package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	manifestengine "github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Actual PostgreSQL counts all 122 history, including a retained multi-MiB
// event. It deliberately provides no production installer or external fact.
func TestNativeMemberInstallationPostgresCountsCompleteMemberHistoryWithoutRawCuts(t *testing.T) {
	// A DB jsonb object is closed data, but its keys are not in Go's typed
	// marshal order. These vectors do not execute SQL or qualify live facts.
	zero := map[string]int64{"total_rows": 0, "current_rows": 0, "historical_rows": 0, "unsafe_current_rows": 0, "unsafe_historical_rows": 0, "malformed_rows": 0}
	body, e := json.Marshal(map[string]any{"schema": "native_placement_core_member_history_v1", "plans": zero, "permits": zero, "reads": zero, "events": zero})
	if e != nil {
		t.Fatal(e)
	}
	if _, e := nativeMemberInstallationHistoryDecode(body); e != nil {
		t.Fatal("closed DB object order refused", e)
	}
	for _, fault := range []string{"duplicate", "alias", "unknown", "null-lane", "missing-lane", "fraction", "negative", "inconsistent-count", "invalid-utf8", "oversize"} {
		t.Run("db-json-"+fault, func(t *testing.T) {
			raw := bytes.Clone(body)
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"schema":"native_placement_core_member_history_v1",`), raw[1:]...)
			case "alias":
				raw = bytes.Replace(raw, []byte(`"plans"`), []byte(`"Plans"`), 1)
			case "unknown":
				raw = append([]byte(`{"extra":0,`), raw[1:]...)
			case "null-lane":
				var fields map[string]json.RawMessage
				if json.Unmarshal(raw, &fields) != nil {
					t.Fatal("fixture")
				}
				fields["plans"] = json.RawMessage(`null`)
				raw, _ = json.Marshal(fields)
			case "missing-lane":
				var fields map[string]json.RawMessage
				if json.Unmarshal(raw, &fields) != nil {
					t.Fatal("fixture")
				}
				delete(fields, "plans")
				raw, _ = json.Marshal(fields)
			case "fraction":
				raw = bytes.Replace(raw, []byte(`"total_rows":0`), []byte(`"total_rows":0.5`), 1)
			case "negative":
				raw = bytes.Replace(raw, []byte(`"total_rows":0`), []byte(`"total_rows":-1`), 1)
			case "inconsistent-count":
				raw = bytes.Replace(raw, []byte(`"current_rows":0`), []byte(`"current_rows":1`), 1)
			case "invalid-utf8":
				raw = bytes.Replace(raw, []byte("native_placement_core_member_history_v1"), []byte{0xff}, 1)
			case "oversize":
				raw = append(raw, bytes.Repeat([]byte{' '}, 4097)...)
			}
			if _, e := nativeMemberInstallationHistoryDecode(raw); e == nil {
				t.Fatal("invalid DB count framing accepted")
			}
		})
	}

	privateCause := "PRIVATE-DB-DETAIL-NEVER-LOGGED"
	failure := nativeMemberInstallationFailure("ci-constant-stage", errors.New(privateCause))
	if !errors.Is(failure, errNativeMember) || failure.Error() != errNativeMember.Error() {
		t.Fatal("private diagnostic changed caller sentinel/text")
	}
	for _, verb := range []string{"%d", "%+d", "%f", "%v", "%#v", "%s", "%q", "%x"} {
		if strings.Contains(fmt.Sprintf(verb, failure), privateCause) {
			t.Fatal("wrapped private DB detail leaked")
		}
	}
	if encoded, _ := json.Marshal(failure); bytes.Contains(encoded, []byte(privateCause)) {
		t.Fatal("private DB detail escaped ordinary JSON")
	}
	f := nativeMemberInstallerPGFlowFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	db, policyID := f.base.f.db, f.base.f.policy.ID.String()
	if _, e := db.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_member_events(plan_id,policy_id,namespace,kind,record,created_at) VALUES($1,$2,$3,'ci_opaque_large_history_fixture',jsonb_build_object('private_fixture',repeat('x',6*1024*1024)),clock_timestamp())`, f.seed.PlanID, policyID, f.base.a.Namespace); e != nil {
		t.Fatal("real large retained event", e)
	}
	read := func() nativeMemberInstallationMemberHistory {
		t.Helper()
		tx, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		var locked []byte
		if tx.QueryRowContext(ctx, nativeMemberInstallationSnapshotSQL[0].SQL, policyID).Scan(&locked) != nil {
			t.Fatal("policy fence")
		}
		h, e := nativeMemberInstallationHistory(ctx, tx, policyID)
		if e != nil {
			var stage *nativeMemberInstallationStageError
			if errors.As(e, &stage) {
				t.Fatalf("native aggregate stage=%s sqlstate=%s", stage.stage, stage.sqlState)
			}
			t.Fatal("native aggregate", e)
		}
		raw, e := json.Marshal(h)
		if e != nil || len(raw) > 4096 || bytes.Contains(raw, []byte("private_fixture")) {
			t.Fatal("aggregate leaked or copied opaque records")
		}
		return h
	}
	fresh := read()
	if fresh.Plans.CurrentRows < 1 || fresh.Plans.UnsafeCurrentRows < 1 || fresh.Permits.CurrentRows < 1 || fresh.Permits.UnsafeCurrentRows != 0 || fresh.Events.CurrentRows < 1 || fresh.Events.UnsafeCurrentRows < 1 || fresh.Plans.MalformedRows+fresh.Permits.MalformedRows+fresh.Reads.MalformedRows+fresh.Events.MalformedRows != 0 {
		t.Fatalf("NEW preparatory/current history misclassified: %+v", fresh)
	}
	var retained int
	if db.QueryRowContext(ctx, `SELECT max(octet_length(record::text)) FROM public.capacity_native_worker_member_events WHERE policy_id=$1`, policyID).Scan(&retained) != nil || retained < 6<<20 {
		t.Fatal("large original history was omitted or changed")
	}
	// Exact checksum replacement moves every old immutable identity out of
	// CURRENT. No expiry/clock or missing resolver frees an old active plan.
	if _, e := db.ExecContext(ctx, `UPDATE public.manifests SET checksum=$2 WHERE id=$1`, policyID, strings.Repeat("e", 64)); e != nil {
		t.Fatal(e)
	}
	old := read()
	if old.Plans.CurrentRows != 0 || old.Permits.CurrentRows != 0 || old.Plans.UnsafeHistoricalRows < 1 || old.Events.UnsafeHistoricalRows < 1 || old.Plans.TotalRows != fresh.Plans.TotalRows || old.Events.TotalRows != fresh.Events.TotalRows {
		t.Fatalf("repin discarded old unsettled history: %+v", old)
	}
	// The shared fixture deliberately exercises actual Read/ReceiveRead before
	// Issue. Those captured reads follow their parent into HISTORY on repin;
	// they remain retained and settled, rather than becoming empty or unsafe.
	if fresh.Reads.TotalRows < 1 || fresh.Reads.CurrentRows != fresh.Reads.TotalRows || fresh.Reads.HistoricalRows != 0 || fresh.Reads.UnsafeCurrentRows != 0 || fresh.Reads.UnsafeHistoricalRows != 0 || fresh.Reads.MalformedRows != 0 || old.Reads.TotalRows != fresh.Reads.TotalRows || old.Reads.CurrentRows != 0 || old.Reads.HistoricalRows != fresh.Reads.TotalRows || old.Reads.UnsafeCurrentRows != 0 || old.Reads.UnsafeHistoricalRows != 0 || old.Reads.MalformedRows != 0 {
		t.Fatalf("captured read history was omitted or misclassified: before=%+v after=%+v", fresh.Reads, old.Reads)
	}
}

// Administrative same-ID checksum/CAS behavior only. The active transition
// below is a CI fixture and does not pretend to qualify the five live facts.
func TestNativeMemberInstallationPostgresRepinIntendedActiveChecksumKeepsClosedGateAndHistory(t *testing.T) {
	f := nativeMemberReceivingPGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pool, policy := f.f.p.NativeWorkerPoolBinding, f.f.policy
	oldSource, newSource := f.a.SourceCommit, strings.Repeat("7", 40)
	if oldSource == newSource {
		newSource = strings.Repeat("8", 40)
	}
	authority := capacity.NativeWorkerMemberAuthority{SystemSourceCommit: strings.Repeat("c", 40), KubeletVersion: "v1.34.6+k3s1", AgentConfigPath: "/etc/rancher/k3s/config.yaml", ConfiguredKubeletArgs: []string{"pod-manifest-path=", "manifest-url=", "cloud-provider="}, FenceObjects: []model.CapacityNativeWorkerFenceObject{{APIVersion: "scheduling.k8s.io/v1", Kind: "PriorityClass", Name: "dakasa-native-placement-workloads", UID: f.a.ID.String(), ResourceVersion: "ci-priority-rv", PublicContentSHA256: nativeMemberDigest(map[string]any{"value": 0, "globalDefault": false, "preemptionPolicy": "Never"})}}, Enforcement: []model.CapacityNativeWorkerFenceEnforcement{{}}, LegacyControllers: []model.CapacityNativeWorkerLegacyController{}, WorkloadContracts: []string{}, WorkloadLineage: map[string][]model.CapacityNativeWorkerMemberController{}}
	// This is validated protected CONFIGURATION, explicitly not an observed
	// canary/authority. No runtime/factory is constructed by this test helper.
	member := map[string]any{"schema": "native_worker_member_bindings_v1", "core_source_commit": newSource, "policy_id": policy.ID.String(), "policy_checksum": policy.Checksum, "binding": *f.f.p.NativeWorkerLifecycleBinding.Members, "authority": authority}
	// These are distinct, explicitly synthetic NEW image declarations. The
	// installer must receive them; it may not rewrite Source on OLD images.
	readiness := *f.f.p.NativeWorkerLifecycleBinding.ReadinessProducer
	readiness.ProbeImage = "ci.invalid/new-probe@sha256:" + strings.Repeat("9", 64)
	readiness.CoreWorkerImage = "ci.invalid/new-worker@sha256:" + strings.Repeat("8", 64)
	readiness.ProbeSourceCommit, readiness.CoreWorkerSourceCommit = newSource, newSource
	readiness.StartupTemplateSHA256 = strings.Repeat("7", 64)
	envelope := map[string]any{"schema": "native_worker_member_repin_bindings_v1", "member_bindings": member, "readiness_producer": readiness}
	raw, e := json.Marshal(envelope)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "protected-members.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	cfg := nativeMemberInstallationConfig{PolicyID: policy.ID.String(), CohortID: "ci-cohort", MemberBindingsFile: path}
	d := nativeMemberInstallerDescriptor{sha256: strings.Repeat("a", 64), RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Owner: pool.Owner, Epoch: pool.ExpectedPoolEpoch, CoreSourceCommit: newSource, SystemSourceCommit: authority.SystemSourceCommit}
	if _, e := nativeMemberInstallationDecodeRepinBindings(raw, cfg, d); e != nil {
		t.Fatal("explicit NEW protected declarations", e)
	}
	for _, fault := range []string{"legacy-startup", "missing-readiness", "null-readiness", "old-probe-source", "old-worker-source", "unknown-field", "case-alias", "duplicate-schema"} {
		t.Run(fault, func(t *testing.T) {
			candidate := map[string]any{"schema": envelope["schema"], "member_bindings": member, "readiness_producer": readiness}
			r := readiness
			switch fault {
			case "legacy-startup":
				candidate = member
			case "missing-readiness":
				delete(candidate, "readiness_producer")
			case "null-readiness":
				candidate["readiness_producer"] = nil
			case "old-probe-source":
				r.ProbeSourceCommit = oldSource
				candidate["readiness_producer"] = r
			case "old-worker-source":
				r.CoreWorkerSourceCommit = oldSource
				candidate["readiness_producer"] = r
			case "unknown-field":
				candidate["untrusted"] = true
			case "case-alias":
				candidate["Schema"] = candidate["schema"]
				delete(candidate, "schema")
			}
			bad, e := json.Marshal(candidate)
			if e != nil {
				t.Fatal(e)
			}
			if fault == "duplicate-schema" {
				bad = append([]byte(`{"schema":"native_worker_member_repin_bindings_v1",`), bad[1:]...)
			}
			if _, e := nativeMemberInstallationDecodeRepinBindings(bad, cfg, d); e == nil {
				t.Fatal("ambiguous or stale REPIN declarations accepted")
			}
		})
	}
	if _, e = f.f.db.ExecContext(ctx, `UPDATE public.manifests SET active=false WHERE id=$1`, policy.ID); e != nil {
		t.Fatal(e)
	}
	history := func() []byte {
		t.Helper()
		var b []byte
		if f.f.db.QueryRowContext(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(e) ORDER BY revision),'[]'::jsonb) FROM public.capacity_native_worker_events e WHERE attempt_id=$1`, f.a.ID).Scan(&b) != nil {
			t.Fatal("retained OLD history")
		}
		return b
	}
	oldHistory := history()
	var versions int
	if f.f.db.QueryRowContext(ctx, `SELECT count(*) FROM public.manifests WHERE kind=$1 AND namespace=$2 AND name=$3`, policy.Kind, policy.Metadata.Namespace, policy.Metadata.Name).Scan(&versions) != nil {
		t.Fatal("policy identity census")
	}
	// Real publication advisory -> row lock order. A REPIN waiting behind
	// the publisher must not already own its manifest row (the old order
	// deadlocked these two transactions before PostgreSQL chose a victim).
	f.f.db.SetMaxOpenConns(4)
	publisher, e := f.f.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer publisher.Rollback()
	key, e := json.Marshal([]string{"capacity-policy-publication", policy.Metadata.Namespace, policy.Metadata.Name})
	if e != nil {
		t.Fatal(e)
	}
	var publisherPID int
	if publisher.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&publisherPID) != nil {
		t.Fatal("publisher backend")
	}
	if _, e = publisher.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, string(key)); e != nil {
		t.Fatal(e)
	}
	returned := make(chan error, 1)
	finished := make(chan struct{})
	defer func() {
		cancel()
		_ = publisher.Rollback()
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Error("REPIN did not join after cancellation/releasing publisher")
		}
	}()
	go func() {
		_, e := nativeMemberInstallationChange(ctx, f.f.db, cfg, d, NativeWorkerMemberInstallationRepin)
		returned <- e
		close(finished)
	}()
	waitUntil := time.Now().Add(2 * time.Second)
	blocked := false
	for time.Now().Before(waitUntil) {
		if e := f.f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE $1=ANY(pg_blocking_pids(a.pid)) AND a.query LIKE '%pg_advisory_xact_lock%')`, publisherPID).Scan(&blocked); e != nil {
			t.Fatal(e)
		}
		if blocked {
			break
		}
		select {
		case e := <-returned:
			t.Fatal("REPIN returned before publisher fence", e)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("REPIN did not wait for actual publisher advisory fence")
	}
	lockContext, unlockContext := context.WithTimeout(ctx, 500*time.Millisecond)
	var locked string
	lockErr := publisher.QueryRowContext(lockContext, `SELECT id::text FROM public.manifests WHERE id=$1 FOR UPDATE`, policy.ID).Scan(&locked)
	unlockContext()
	if lockErr != nil || locked != policy.ID.String() {
		t.Fatal("REPIN acquired row before waiting on publication advisory", lockErr)
	}
	if e = publisher.Rollback(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-returned:
		if e != nil {
			var stage *nativeMemberInstallationStageError
			if errors.As(e, &stage) {
				t.Fatalf("normal guarded REPIN stage=%s sqlstate=%s", stage.stage, stage.sqlState)
			}
			t.Fatal("normal guarded REPIN", e)
		}
	case <-ctx.Done():
		t.Fatal("REPIN did not finish after publisher release", ctx.Err())
	}
	var row []byte
	if f.f.db.QueryRowContext(ctx, `SELECT to_jsonb(m) FROM public.manifests m WHERE id=$1`, policy.ID).Scan(&row) != nil {
		t.Fatal("same repinned policy")
	}
	closed, p, e := nativeMemberInstallationPolicy(row)
	if e != nil || closed.ID != policy.ID || closed.Metadata.Active || closed.Checksum == policy.Checksum || p.NativeWorkerLifecycleBinding.SourceCommit != newSource || !reflect.DeepEqual(p.NativeWorkerLifecycleBinding.ReadinessProducer, &readiness) {
		t.Fatal("REPIN changed identity or opened admission", e)
	}
	active := true
	want, e := manifestengine.Checksum(model.ManifestDocument{APIVersion: closed.APIVersion, Kind: closed.Kind, Metadata: model.ManifestMetadataInput{Name: closed.Metadata.Name, Namespace: closed.Metadata.Namespace, Description: closed.Metadata.Description, Labels: closed.Metadata.Labels, Active: &active}, Spec: closed.Spec})
	if e != nil || want != closed.Checksum {
		t.Fatal("REPIN did not pin the intended normal ACTIVE document", e)
	}
	if _, e := ResolveManifest(ctx, f.f.db, policy.Kind, policy.Metadata.Namespace, policy.Metadata.Name, nil, true); e == nil {
		t.Fatal("closed admission was visible to normal active-policy resolution")
	}
	result, e := f.f.db.ExecContext(ctx, `UPDATE public.manifests SET active=true WHERE id=$1 AND kind='capacity_policy' AND checksum=$2 AND spec=$3::jsonb AND active=false`, closed.ID, closed.Checksum, []byte(closed.Spec))
	if e != nil {
		t.Fatal(e)
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		t.Fatal("same-ID/spec/checksum reopen CAS", e)
	}
	opened, e := ResolveManifest(ctx, f.f.db, policy.Kind, policy.Metadata.Namespace, policy.Metadata.Name, nil, true)
	if e != nil || opened.ID != closed.ID || opened.Checksum != closed.Checksum || !bytes.Equal(opened.Spec, closed.Spec) {
		t.Fatal("opening reminted ID/spec/checksum or installation Scope", e)
	}
	var afterVersions int
	var retainedSource string
	if f.f.db.QueryRowContext(ctx, `SELECT count(*) FROM public.manifests WHERE kind=$1 AND namespace=$2 AND name=$3`, policy.Kind, policy.Metadata.Namespace, policy.Metadata.Name).Scan(&afterVersions) != nil || afterVersions != versions || !bytes.Equal(oldHistory, history()) || f.f.db.QueryRowContext(ctx, `SELECT attempt->>'source_commit' FROM public.capacity_native_worker_attempts WHERE id=$1`, f.a.ID).Scan(&retainedSource) != nil || retainedSource != oldSource {
		t.Fatal("reopen published a new version or rewrote OLD immutable history")
	}
}

func TestNativeMemberInstallationPostgresCloseCommitsBeforeOversizeSnapshot(t *testing.T) {
	f := nativeMemberReceivingPGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pool, policy := f.f.p.NativeWorkerPoolBinding, f.f.policy
	cfg := nativeMemberInstallationConfig{PolicyID: policy.ID.String(), CohortID: "ci-cohort"}
	d := nativeMemberInstallerDescriptor{sha256: strings.Repeat("a", 64), RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Owner: pool.Owner, Epoch: pool.ExpectedPoolEpoch, CoreSourceCommit: f.a.SourceCommit}
	if _, e := f.f.db.ExecContext(ctx, `UPDATE public.manifests SET active=true WHERE id=$1`, policy.ID); e != nil {
		t.Fatal(e)
	}
	var oldSpec []byte
	var oldChecksum string
	if f.f.db.QueryRowContext(ctx, `SELECT spec,checksum FROM public.manifests WHERE id=$1`, policy.ID).Scan(&oldSpec, &oldChecksum) != nil {
		t.Fatal("original policy")
	}
	// An integral DB record too large for the administrative stdout remains
	// retained. It is not omitted, re-encoded as a count, or declared absent.
	if _, e := f.f.db.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_events(attempt_id,revision,record) SELECT id,revision+1000,jsonb_build_object('private_fixture',repeat('x',160*1024)) FROM public.capacity_native_worker_attempts WHERE id=$1`, f.a.ID); e != nil {
		t.Fatal(e)
	}
	before, e := nativeMemberInstallationChange(ctx, f.f.db, cfg, d, NativeWorkerMemberInstallationClose)
	if e != nil || len(before) == 0 {
		t.Fatal("durable CLOSE did not commit", e)
	}
	if _, e := nativeMemberInstallationSnapshot(ctx, f.f.db, cfg, d, NativeWorkerMemberInstallationClose, "owner-command-"+strings.Repeat("b", 64), time.Now().UTC(), before); e == nil {
		t.Fatal("oversize history was omitted or truncated")
	}
	var active bool
	var afterSpec []byte
	var afterChecksum string
	if f.f.db.QueryRowContext(ctx, `SELECT active,spec,checksum FROM public.manifests WHERE id=$1`, policy.ID).Scan(&active, &afterSpec, &afterChecksum) != nil || active || oldChecksum != afterChecksum || !bytes.Equal(oldSpec, afterSpec) {
		t.Fatal("snapshot HOLD rolled back closure or silently changed the pinned policy")
	}
	var retained int
	if f.f.db.QueryRowContext(ctx, `SELECT max(octet_length(record::text)) FROM public.capacity_native_worker_events WHERE attempt_id=$1`, f.a.ID).Scan(&retained) != nil || retained < 160<<10 {
		t.Fatal("oversize original history was erased")
	}
	var policyRow []byte
	if f.f.db.QueryRowContext(ctx, `SELECT to_jsonb(m) FROM public.manifests m WHERE id=$1`, policy.ID).Scan(&policyRow) != nil {
		t.Fatal("closed policy current row")
	}
	actual, p, e := nativeMemberInstallationPolicy(policyRow)
	if e != nil || actual.Metadata.Active || p.NativeWorkerLifecycleBinding.SourceCommit != d.CoreSourceCommit || reflect.DeepEqual(p, model.CapacityPolicySpec{}) {
		t.Fatal("closed policy became an invented authority document")
	}
}
