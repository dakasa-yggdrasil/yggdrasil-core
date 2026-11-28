package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// This optional reference is inside the protected runtime carrier. Its absence
// preserves the existing nil authority port; no workflow can provide this pin.
type NativeWorkerMemberInstallerFiles struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

func (NativeWorkerMemberInstallerFiles) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (NativeWorkerMemberInstallerFiles) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (v NativeWorkerMemberInstallerFiles) MarshalPrivateJSON() ([]byte, error) {
	type wire NativeWorkerMemberInstallerFiles
	return json.Marshal(wire(v))
}

// This opt-in composition installs a verifier, never startup booleans or an
// authority from JSON. No verified cut exists until actual same-tuple custody
// and all closed semantic originals have been independently checked below.
func NewNativeWorkerMemberCurrentAuthorityFromProtectedFile(ctx context.Context, db *sql.DB, policy model.Manifest, memberFile, memberScope string, files NativeWorkerMemberInstallerFiles) (*NativeWorkerMemberCurrentAuthority, error) {
	if ctx == nil || ctx.Err() != nil || db == nil || !nativeMemberCustodySHA(memberScope) {
		return nil, errNativeMember
	}
	member, key, e := nativeMemberLoadConfig(memberFile, memberScope, policy, capacity.CurrentGuestCoreSource())
	clear(key)
	if e != nil {
		return nil, errNativeMember
	}
	p, e := parseCapacityPolicy(policy)
	if e != nil {
		return nil, errNativeMember
	}
	d, e := nativeMemberInstallerLoad(files, member, p)
	if e != nil {
		return nil, errNativeMember
	}
	contracts, e := nativeMemberInstallerContractsLoad(d)
	if e != nil {
		return nil, errNativeMember
	}
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		return nil, errNativeMember
	}
	if ctx.Err() != nil {
		h.close()
		return nil, errNativeMember
	}
	owner := &nativeMemberCurrentAuthorityState{closed: &atomic.Bool{}, coreSource: d.CoreSourceCommit, systemSource: d.SystemSourceCommit, policyID: policy.ID.String(), policyChecksum: policy.Checksum, observer: capacity.NativeWorkerMemberEndpoint(member.Binding.AllocatorFenceReader, "observe_native_worker_allocator_fence"), ownerScopeSHA256: memberScope, revisionBinding: &contracts.workload.ApprovalBinding, close: h.close}
	owner.resolve = func(parent context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, projectionSHA string) (NativeWorkerMemberVerifiedFence, error) {
		var zero NativeWorkerMemberVerifiedFence
		if parent == nil || parent.Err() != nil || !owner.usable() {
			return zero, errNativeMember
		}
		bounded, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		response, e := h.custody(bounded, c, projectionSHA)
		if e != nil {
			return zero, errNativeMember
		}
		defer response.custody.Close()
		semantic, e := nativeMemberInstallerVerifySemanticCut(bounded, response, d, contracts, c)
		if e != nil || bounded.Err() != nil || semantic.revisions == nil || nativeMemberProjectionSHA(semantic.projection) != projectionSHA {
			return zero, errNativeMember
		}
		// Monotonic approval acceptance is local DB work, outside every effect
		// transaction. Final effect consumers lock these SAME accepted heads
		// before their final DB clock; no HTTP or new cut occurs under that lock.
		for _, catalog := range semantic.revisions.Catalogs {
			if e = NativeWorkerMemberAcceptRevisionCatalog(bounded, db, policy, memberScope, contracts.workload.ApprovalBinding, catalog); e != nil {
				return zero, errNativeMember
			}
		}
		if bounded.Err() != nil || !owner.usable() || !semantic.validUntil.After(time.Now().UTC()) {
			return zero, errNativeMember
		}
		return NativeWorkerMemberVerifiedFence{state: &nativeMemberVerifiedFenceState{owner: owner, Context: c, ContextSHA256: nativeMemberDigest(c), ProjectionSHA256: projectionSHA, OwnerScopeSHA256: memberScope, SystemSourceCommit: d.SystemSourceCommit, CustodyReference: semantic.reference, WorkloadSnapshotSHA256: nativeMemberCurrentRevisionSnapshotSHA(semantic.revisions), ValidUntil: semantic.validUntil, Projection: semantic.projection, revisions: semantic.revisions}}, nil
	}
	return &NativeWorkerMemberCurrentAuthority{state: owner}, nil
}
