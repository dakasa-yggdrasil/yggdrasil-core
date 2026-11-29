package repository

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Native SQL/command data vectors only. These use the real closed policy
// parser and owner boundary, but are not a DB snapshot, provider response,
// whole-five-fact authority, or an operational installation qualification.
type nativeMemberOwnerCoreVector struct {
	verifier *nativeMemberOwnerVerifier
	barrier  nativeMemberInstallationBarrierOriginal
	command  nativeMemberOwnerCommandOriginal
	attempt  model.CapacityNativeWorkerAttempt
	context  nativeWorkerCommandContext
	policy   map[string]any
}

func nativeMemberOwnerCoreFixture(t *testing.T) nativeMemberOwnerCoreVector {
	t.Helper()
	base := nativeMemberCurrentFixture(t)
	policy := base.st.policy
	p, e := parseCapacityPolicy(policy)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	pool := p.NativeWorkerPoolBinding
	scope := nativeMemberInstallerOwnerScope{DescriptorSHA256: strings.Repeat("a", 64), RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Owner: pool.Owner, Epoch: pool.ExpectedPoolEpoch, CohortID: "ci-owner", PolicyID: policy.ID.String(), PolicyChecksum: policy.Checksum, CoreSourceCommit: p.NativeWorkerLifecycleBinding.SourceCommit}
	a := base.attempt
	a.Registry = pool.RegistryRef
	a.Environment, a.Domain, a.Dimension = p.Environment, p.Domain, p.Dimension
	a.Profile = p.NativeWorkerLifecycleBinding.Profiles[0].Profile
	a.Execution = p.NativeWorkerLifecycleBinding.Profiles[0]
	a.State, a.Revision = "unknown", 1
	commandID := "owner-command-" + strings.Repeat("b", 64)
	o := nativeMemberInstallationBarrierOriginal{Schema: "native_placement_core_barrier_original_v1", Scope: scope, CommandID: commandID, CommandTransportOriginalID: commandID, Operation: "core_policy_read", StartedAt: now.Add(-2 * time.Second), SnapshotAt: now.Add(-1500 * time.Millisecond), CompletedAt: now.Add(-time.Second), DatabaseSystemIdentifier: "ci-system", DatabaseName: "ci", TransactionIsolation: "read committed", Statements: []nativeMemberInstallationStatementOriginal{}, IntentRows: []json.RawMessage{}, AttemptRows: []json.RawMessage{}, CommandRows: []json.RawMessage{}, DispatchRows: []json.RawMessage{}, EventRows: []json.RawMessage{}, OriginalReturnRows: []json.RawMessage{}, PhasePermitRows: []json.RawMessage{}, PhasePermitEventRows: []json.RawMessage{}, MemberHistory: nativeMemberInstallationMemberHistory{Schema: "native_placement_core_member_history_v1"}}
	parent := &nativeMemberInstallerOriginalSet{values: map[string]*nativeMemberInstallerOriginalValue{}, now: now, until: now.Add(time.Minute), closed: &atomic.Bool{}}
	v := &nativeMemberOwnerVerifier{parent: parent, raw: map[string][]byte{}, manifest: map[string]nativeMemberCustodyManifestItem{}, scope: scope, descriptor: nativeMemberInstallerDescriptor{SystemSourceCommit: strings.Repeat("d", 40)}, age: 30 * time.Second}
	v.expected.CoreExecutor.ExecutablePath = "/ci/yggdrasil"
	v.expected.CoreExecutor.ExecutableSHA256 = strings.Repeat("e", 64)
	v.expected.CoreExecutor.HostMachineIDSHA256 = strings.Repeat("f", 64)
	v.profile.CoreConfiguration = nativeMemberInstallerLocalFilePin{Path: "/ci/core-installation.json", SHA256: strings.Repeat("1", 64)}
	transport := nativeMemberOwnerCommandOriginal{Schema: "native_placement_owner_command_original_v1", Scope: scope, SystemSourceCommit: v.descriptor.SystemSourceCommit, CommandSourceCommit: scope.CoreSourceCommit, CommandID: commandID, Operation: o.Operation, ExecutablePath: v.expected.CoreExecutor.ExecutablePath, ExecutableSHA256: v.expected.CoreExecutor.ExecutableSHA256, PublicArgv: []string{v.expected.CoreExecutor.ExecutablePath, "native-placement", "installation", "read", "--config", v.profile.CoreConfiguration.Path}, HostMachineIDSHA256: v.expected.CoreExecutor.HostMachineIDSHA256, BootID: uuid.NewString(), UID: 0, PID: 22, StartTicks: 100, StartedAt: now.Add(-3 * time.Second), CompletedAt: now.Add(-500 * time.Millisecond), ExitCode: 0, StdoutReadEOF: true, StderrReadEOF: true, PipesCloseOK: true, WaitReturned: true}
	row := map[string]any{"id": policy.ID.String(), "api_version": policy.APIVersion, "kind": policy.Kind, "namespace": policy.Metadata.Namespace, "name": policy.Metadata.Name, "version": policy.Version, "active": true, "description": policy.Metadata.Description, "labels": policy.Metadata.Labels, "checksum": policy.Checksum, "spec": policy.Spec}
	ctx := nativeWorkerCommandContext{AttemptID: a.ID, PolicyID: a.PolicyID, PolicyChecksum: a.PolicyChecksum, Namespace: a.Namespace, ExecutorID: "ci-owner-executor", WorkflowID: uuid.New(), Generation: a.Generation, FencingToken: a.FencingToken, Execution: a.Execution, ExpiresAt: now.Add(-time.Hour)}
	f := nativeMemberOwnerCoreVector{v, o, transport, a, ctx, row}
	f.refresh(t)
	return f
}

func (f *nativeMemberOwnerCoreVector) refresh(t *testing.T) {
	t.Helper()
	marshal := func(value any) []byte {
		b, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	f.barrier.PolicyAfter = marshal(f.policy)
	f.barrier.PolicyBefore = bytes.Clone(f.barrier.PolicyAfter)
	if f.attempt.ID != uuid.Nil {
		a := f.attempt
		f.barrier.AttemptRows = []json.RawMessage{marshal(map[string]any{"id": a.ID.String(), "policy_id": a.PolicyID.String(), "namespace": a.Namespace, "environment": a.Environment, "domain": a.Domain, "dimension": a.Dimension, "generation": a.Generation, "fencing_token": a.FencingToken, "state": a.State, "revision": a.Revision, "attempt": a})}
		f.barrier.CommandRows = []json.RawMessage{marshal(map[string]any{"attempt_id": a.ID.String(), "record": f.context})}
	} else {
		f.barrier.AttemptRows = []json.RawMessage{}
		f.barrier.CommandRows = []json.RawMessage{}
	}
	counts := map[string]int64{"policy-lock": 1, "attempts": int64(len(f.barrier.AttemptRows)), "commands": int64(len(f.barrier.CommandRows)), "member-history": 1}
	f.barrier.Statements = []nativeMemberInstallationStatementOriginal{}
	for _, s := range nativeMemberInstallationSnapshotSQL {
		f.barrier.Statements = append(f.barrier.Statements, nativeMemberInstallationStatementOriginal{ID: s.ID, SQLSHA256: nativeMemberRawSHA([]byte(s.SQL)), Arguments: []string{f.verifier.scope.PolicyID}, RowsAffected: counts[s.ID]})
	}
	f.barrier.Statements = append(f.barrier.Statements, nativeMemberInstallationStatementOriginal{ID: "member-history", SQLSHA256: nativeMemberRawSHA([]byte(nativeMemberInstallationMemberHistorySQL)), Arguments: []string{f.verifier.scope.PolicyID}, RowsAffected: 1})
	type barrierWire nativeMemberInstallationBarrierOriginal
	body := marshal(barrierWire(f.barrier))
	f.command.StdoutB64URL = base64.RawURLEncoding.EncodeToString(append(bytes.Clone(body), '\n'))
	type commandWire nativeMemberOwnerCommandOriginal
	command := marshal(commandWire(f.command))
	f.verifier.raw["core-barrier"], f.verifier.raw[f.command.CommandID] = body, command
	f.verifier.manifest["core-barrier"] = nativeMemberCustodyManifestItem{Kind: f.barrier.Schema}
	f.verifier.manifest[f.command.CommandID] = nativeMemberCustodyManifestItem{Kind: f.command.Schema}
}

func TestNativeMemberInstallerOwnerCoreBoundaryKeepsNewManagedAndOldUncertainty(t *testing.T) {
	f := nativeMemberOwnerCoreFixture(t)
	if e := f.verifier.core("core-barrier", false, false); e != nil {
		t.Fatal("real owner boundary rejected managed NEW after original creator expiry", e)
	}
	if !f.verifier.observedAt.Equal(f.command.CompletedAt) || !f.verifier.until.Equal(f.command.StartedAt.Add(30*time.Second)) {
		t.Fatal("outer command clock was omitted or reminted")
	}
	for _, fault := range []string{"old-unknown", "old-member-unknown", "malformed-member", "closed-live", "statement10", "missing-native-count", "command-expired", "command-not-joined", "command-id", "command-ref", "missing-lf"} {
		t.Run(fault, func(t *testing.T) {
			f := nativeMemberOwnerCoreFixture(t)
			switch fault {
			case "command-id":
				f.barrier.CommandID = "noncanonical"
				f.command.CommandID = f.barrier.CommandID
			case "command-ref":
				f.barrier.CommandTransportOriginalID = "owner-command-" + strings.Repeat("8", 64)
			case "old-unknown":
				f.attempt.SourceCommit = strings.Repeat("c", 40)
			case "old-member-unknown":
				f.barrier.MemberHistory.Permits = nativeMemberInstallationHistoryCounts{TotalRows: 1, HistoricalRows: 1, UnsafeHistoricalRows: 1}
			case "malformed-member":
				f.barrier.MemberHistory.Events = nativeMemberInstallationHistoryCounts{TotalRows: 1, MalformedRows: 1}
			case "closed-live":
				f.policy["active"] = false
			case "missing-native-count":
				f.barrier.MemberHistory.Schema = ""
			case "command-expired":
				f.command.StartedAt = f.verifier.parent.now.Add(-31 * time.Second)
			case "command-not-joined":
				f.command.WaitReturned = false
			}
			f.refresh(t)
			if fault == "missing-lf" {
				type bw nativeMemberInstallationBarrierOriginal
				body, e := json.Marshal(bw(f.barrier))
				if e != nil {
					t.Fatal(e)
				}
				f.command.StdoutB64URL = base64.RawURLEncoding.EncodeToString(body)
				type cw nativeMemberOwnerCommandOriginal
				b, e := json.Marshal(cw(f.command))
				if e != nil {
					t.Fatal(e)
				}
				f.verifier.raw[f.command.CommandID] = b
			}
			if fault == "command-ref" {
				f.verifier.raw[f.barrier.CommandTransportOriginalID] = bytes.Clone(f.verifier.raw[f.command.CommandID])
				f.verifier.manifest[f.barrier.CommandTransportOriginalID] = f.verifier.manifest[f.command.CommandID]
			}
			if fault == "statement10" {
				f.barrier.Statements[len(f.barrier.Statements)-1].SQLSHA256 = strings.Repeat("9", 64)
				type wire nativeMemberInstallationBarrierOriginal
				body, e := json.Marshal(wire(f.barrier))
				if e != nil {
					t.Fatal(e)
				}
				f.verifier.raw["core-barrier"] = body
				f.command.StdoutB64URL = base64.RawURLEncoding.EncodeToString(body)
				type cw nativeMemberOwnerCommandOriginal
				b, e := json.Marshal(cw(f.command))
				if e != nil {
					t.Fatal(e)
				}
				f.verifier.raw[f.command.CommandID] = b
			}
			if e := f.verifier.core("core-barrier", false, false); e == nil {
				t.Fatal("unresolved/foreign/native count/transport fault became current authority")
			}
		})
	}
	closed := nativeMemberOwnerCoreFixture(t)
	closed.policy["active"] = false
	closed.attempt = model.CapacityNativeWorkerAttempt{}
	closed.refresh(t)
	if e := closed.verifier.core("core-barrier", false, false); e != nil {
		t.Fatal("closed zero-exposure prebirth READ refused", e)
	}
}

func TestNativeMemberInstallerOwnerPrivateDecoderAndFormattingNeverExposeRaw(t *testing.T) {
	var shape struct {
		Schema   string          `json:"schema"`
		Original json.RawMessage `json:"original"`
	}
	if nativeMemberOwnerDecode([]byte(`{"schema":"ci","original":{"actual":[]}}`), &shape) != nil {
		t.Fatal("raw native object treated as byte-array JSON")
	}
	for _, raw := range []string{`{"Schema":"ci","original":{}}`, `{"schema":"ci","schema":"other","original":{}}`, `{"schema":null,"original":{}}`, `{"schema":"ci","original":{},"extra":1}`} {
		if nativeMemberOwnerDecode([]byte(raw), &shape) == nil {
			t.Fatal("private envelope alias/null/extra accepted")
		}
	}
	secret := "PRIVATE-OWNER-ORIGINAL-NOT-LOGGABLE"
	values := []any{nativeMemberOwnerVerifier{raw: map[string][]byte{"id": []byte(secret)}}, &nativeMemberOwnerVerifier{raw: map[string][]byte{"id": []byte(secret)}}, nativeMemberOwnerProviderHTTPOriginal{ResponseB64URL: secret}, nativeMemberOwnerEnrollmentStepOriginal{CommandOriginalID: secret}, nativeMemberOwnerStep{raw: map[string][]byte{"id": []byte(secret)}}, nativeMemberOwnerRBACSubject{User: secret}}
	for _, v := range values {
		for _, verb := range []string{"%d", "%+d", "%f", "%v", "%#v", "%s", "%q", "%x"} {
			if strings.Contains(fmt.Sprintf(verb, v), secret) {
				t.Fatal("private original escaped formatting")
			}
		}
		b, _ := json.Marshal(v)
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("private original escaped ordinary JSON")
		}
	}
}

func TestNativeMemberInstallerOwnerRequiresSemanticUseAndCompleteTemplate(t *testing.T) {
	// Mechanism vectors only; signed whole-five-fact/TLS acceptance is a
	// separate integration fixture, never inferred from these data objects.
	v := &nativeMemberOwnerVerifier{raw: map[string][]byte{"used": []byte(`{}`), "orphan": []byte(`{}`)}, manifest: map[string]nativeMemberCustodyManifestItem{"used": {Kind: "kind"}, "orphan": {Kind: "kind"}}}
	if _, e := v.get("used", "kind"); e != nil || v.exhausted() {
		t.Fatal("uninterpreted leaf hidden by outer custody use")
	}
	if _, e := v.get("orphan", "foreign"); e == nil || v.exhausted() {
		t.Fatal("wrong-kind lookup consumed semantic leaf")
	}
	if _, e := v.get("orphan", "kind"); e != nil || !v.exhausted() {
		t.Fatal("shared valid semantic reference refused")
	}
	// Source-shaped Deployment objects; no API or scale effect is asserted.
	parse := func(replicas int, sa, inject, rv string) *unstructured.Unstructured {
		t.Helper()
		raw, e := json.Marshal(map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"uid": "11111111-1111-4111-8111-111111111111", "name": "ca", "namespace": "infra", "resourceVersion": rv}, "spec": map[string]any{"replicas": replicas, "template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{"inject": inject}}, "spec": map[string]any{"serviceAccountName": sa}}}, "status": map[string]any{"readyReplicas": replicas}})
		if e != nil {
			t.Fatal(e)
		}
		o, e := nativeMemberInstallerAPIObject(raw)
		if e != nil {
			t.Fatal(e)
		}
		return o
	}
	before := parse(1, "ca", "exact", "before")
	if !nativeMemberOwnerRBACSameController(before, parse(0, "ca", "exact", "after")) {
		t.Fatal("same complete template rejected after retained scale ACK")
	}
	if nativeMemberOwnerRBACSameController(before, parse(0, "foreign", "exact", "after")) || nativeMemberOwnerRBACSameController(before, parse(0, "ca", "foreign", "after")) {
		t.Fatal("changed SA/template metadata disappeared during dedup")
	}
	if _, e := nativeMemberOwnerRBACPages([][]byte{[]byte(`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleList","metadata":{"resourceVersion":"rv"},"items":[null]}`)}, "ClusterRole"); e == nil {
		t.Fatal("null RBAC item accepted")
	}
	t.Run("current-ca-reserved-name", func(t *testing.T) {
		pod := func(name, phase string, deleting bool) *unstructured.Unstructured {
			meta := map[string]any{"name": name, "namespace": "infra", "uid": "22222222-2222-4222-8222-222222222222", "resourceVersion": "rv", "labels": map[string]any{"foreign": "true"}}
			if deleting {
				meta["deletionTimestamp"] = "2026-11-28T00:00:00Z"
			}
			return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": map[string]any{"containers": []any{map[string]any{"image": "foreign-image"}}}, "status": map[string]any{"phase": phase}}}
		}
		if nativeMemberOwnerCurrentCAPod(pod("unrelated", "Pending", false), "ca", map[string]bool{}, map[string]string{"app": "ca"}, "ca-image") {
			t.Fatal("unrelated Pod became a CA producer")
		}
		for _, state := range []struct {
			phase    string
			deleting bool
		}{{"Pending", false}, {"Succeeded", false}, {"Failed", true}} {
			if !nativeMemberOwnerCurrentCAPod(pod("ca-orphan", state.phase, state.deleting), "ca", map[string]bool{}, map[string]string{"app": "ca"}, "ca-image") {
				t.Fatal("reserved CA Pod name disappeared with foreign image/labels or terminal/deleting state")
			}
		}
	})
	t.Run("agent-migrate-keeps-before-and-after-configuration", func(t *testing.T) {
		configuration, digest := "/etc/rancher/k3s/config.yaml", strings.Repeat("a", 64)
		before := nativeMemberOwnerEnrollmentProcessOriginal{PID: 20, StartTicks: 100, ConfigurationFile: configuration, ConfigurationSHA256: digest}
		after := before
		after.PID, after.StartTicks = 21, 200
		if !nativeMemberOwnerAgentConfigurationUnchanged(before, after, configuration, digest) {
			t.Fatal("token-only migration/restart refused unchanged pinned configuration")
		}
		for _, fault := range []string{"before-path", "after-path", "before-hash", "after-hash", "coherent-foreign-before-after"} {
			t.Run(fault, func(t *testing.T) {
				b, a := before, after
				switch fault {
				case "before-path":
					b.ConfigurationFile = "/foreign/config.yaml"
				case "after-path":
					a.ConfigurationFile = "/foreign/config.yaml"
				case "before-hash":
					b.ConfigurationSHA256 = strings.Repeat("b", 64)
				case "after-hash":
					a.ConfigurationSHA256 = strings.Repeat("b", 64)
				case "coherent-foreign-before-after":
					b.ConfigurationFile, a.ConfigurationFile = "/foreign/config.yaml", "/foreign/config.yaml"
					b.ConfigurationSHA256, a.ConfigurationSHA256 = strings.Repeat("b", 64), strings.Repeat("b", 64)
				}
				if nativeMemberOwnerAgentConfigurationUnchanged(b, a, configuration, digest) {
					t.Fatal("Step B accepted a changed or unpinned before/after configuration")
				}
			})
		}
	})

}
