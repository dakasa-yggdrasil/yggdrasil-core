//go:build linux

package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Dedicated PostgreSQL16/17 CI compiles with -buildvcs=true on a clean checkout.
// Actual policy/catalog persistence plus the protected factory and signed14
// mTLS custody are required. External host/API data remain synthetic originals;
// this is not an installed K3s, provider or end-to-end qualification.
func TestNativeWorkloadAuthorityPostgresFactoryBindsOpaqueCutAndRetainsOwnedSnapshot(t *testing.T) {
	p := nativeWorkloadPGPolicyFixture(t)
	f := newNativeWorkloadAuthorityFixture(t, p.db, p.policy, p.reader, p.scope)
	cut := f.cut(t)
	q, err := f.authority.cutSnapshot(cut)
	if err != nil || len(q.Candidates) != 1 || len(q.AllPodUIDs) != 2 || !f.authority.bound(p.db, p.policy, p.reader, p.scope) || !f.authority.snapshotValid(q, f.context) {
		t.Fatal("real factory/cut prerequisite", err)
	}
	var seq int64
	var sha, scope string
	if err := p.db.QueryRowContext(t.Context(), `SELECT h.sequence,h.snapshot_sha256,s.owner_scope_sha256 FROM public.capacity_native_worker_revision_heads h JOIN public.capacity_native_worker_revision_snapshots s USING(policy_id,catalog_id,contract_id,sequence) WHERE h.policy_id=$1 AND h.catalog_id=$2 AND h.contract_id=$3`, p.policy.ID, f.binding.CatalogID, f.contract.ID).Scan(&seq, &sha, &scope); err != nil || seq != q.Revision.Sequence || sha != q.Revision.SnapshotSHA256 || scope != p.scope {
		t.Fatal("selected catalog was not durably accepted under Member owner scope", err)
	}
	other, err := NewNativeWorkerWorkloadAuthorityFromProtectedFile(t.Context(), p.db, p.policy, p.reader, p.scope, f.files)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.cutSnapshot(cut); err == nil {
		t.Fatal("foreign authority accepted another owner's cut")
	}
	copyCut := *cut
	q.Candidates[0].ResourceVersion = "caller-mutated"
	q.AllPodUIDs[0] = "caller-mutated"
	q.OriginalApproval.Catalog.Revisions[0].Identity.PodContract.Selector["caller"] = "mutated"
	delete(q.CandidateRevisions, q.Candidates[0].UID)
	again, err := f.authority.cutSnapshot(&copyCut)
	if err != nil || !f.authority.snapshotValid(again, f.context) || reflect.DeepEqual(q, again) {
		t.Fatal("returned snapshot aliases opaque state", err)
	}
	for _, value := range []any{cut, copyCut, cut.state, *cut.state, f.authority, *f.authority} {
		if raw, err := json.Marshal(value); err == nil && bytes.Contains(raw, []byte(f.context.PolicyChecksum)) {
			t.Fatal("opaque handle JSON released private snapshot")
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%f", "%x"} {
			if strings.Contains(fmt.Sprintf(verb, value), f.context.PolicyChecksum) {
				t.Fatal("opaque diagnostic released snapshot")
			}
		}
	}
	if err := copyCut.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := cut.snapshot(); err == nil {
		t.Fatal("copied Close left original cut usable")
	}
	// Closing the authority independently revokes every still-open child and
	// prevents even a new custody GET, while detached AEAD data keeps its times.
	second := f.cut(t)
	oldEnd := again.ValidUntil
	authorityCopy := *f.authority
	if err := authorityCopy.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.snapshot(); err == nil || f.authority.usable() {
		t.Fatal("closed shared owner retained a usable child")
	}
	before := f.calls.Load()
	if _, err := f.authority.VerifyWorkload(t.Context(), f.context, f.observation); err == nil || f.calls.Load() != before {
		t.Fatal("closed owner sent another custody request")
	}
	if again.ValidUntil != oldEnd || again.DownProof.DesiredReplicas != 0 || again.Revision == (model.CapacityNativeWorkerRevisionSeal{}) {
		t.Fatal("Close rewrote an owned historical snapshot")
	}
}
