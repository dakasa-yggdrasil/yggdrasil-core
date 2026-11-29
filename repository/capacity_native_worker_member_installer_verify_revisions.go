package repository

import (
	"reflect"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// The private AEAD payload is not an authority constructor. Only the existing
// authenticated retained-cut path may restore it for its original owner.
func nativeMemberCurrentRevisionBytes(cut *nativeMemberRevisionCut) ([]byte, error) {
	if cut == nil {
		return nil, nil
	}
	own, e := nativeMemberRevisionCutClone(cut)
	if e != nil {
		return nil, e
	}
	catalogs := make([]model.CapacityNativeWorkerSignedRevisionCatalog, 0, len(own.Catalogs))
	for _, v := range own.Catalogs {
		signed, e := v.Signed()
		if e != nil {
			return nil, e
		}
		catalogs = append(catalogs, signed)
	}
	return nativeMemberRecordBytes(struct {
		Binding   model.CapacityNativeWorkerRevisionBinding               `json:"binding"`
		Catalogs  []model.CapacityNativeWorkerSignedRevisionCatalog       `json:"catalogs"`
		Lineage   map[string][]model.CapacityNativeWorkerMemberController `json:"lineage"`
		Workloads map[string]nativeMemberWorkloadCurrentWire              `json:"workloads,omitempty"`
	}{own.Binding, catalogs, own.Lineage, nativeMemberWorkloadWires(own.Workloads)})
}

func nativeMemberCurrentRevisionSnapshotSHA(cut *nativeMemberRevisionCut) string {
	if cut == nil {
		return ""
	}
	raw, e := nativeMemberCurrentRevisionBytes(cut)
	defer clear(raw)
	if e != nil {
		return ""
	}
	return nativeMemberRawSHA(raw)
}

func nativeMemberCurrentRevisionFrame(owner *nativeMemberCurrentAuthorityState, s *nativeMemberVerifiedFenceState, now time.Time) bool {
	if owner.revisionBinding == nil {
		return s.revisions == nil
	}
	return s.revisions != nil && reflect.DeepEqual(*owner.revisionBinding, s.revisions.Binding) && nativeMemberRevisionCutValidAt(s.revisions, now) && s.WorkloadSnapshotSHA256 == nativeMemberCurrentRevisionSnapshotSHA(s.revisions)
}

func nativeMemberCurrentRevisionAuthority(a *capacity.NativeWorkerMemberAuthority, cut *nativeMemberRevisionCut) error {
	if cut == nil {
		return nil
	}
	own, e := nativeMemberRevisionCutClone(cut)
	if e != nil {
		return e
	}
	a.WorkloadContracts = make([]string, 0, len(own.Binding.StableContracts))
	for _, c := range own.Binding.StableContracts {
		a.WorkloadContracts = append(a.WorkloadContracts, c.ID)
	}
	a.RevisionLineage = own.Lineage
	return nil
}

func nativeMemberCurrentRevisionLoad(raw []byte, owner *nativeMemberCurrentAuthorityState, c model.CapacityNativeWorkerAllocatorFenceContext, now time.Time) (*nativeMemberRevisionCut, error) {
	if owner.revisionBinding == nil {
		if len(raw) != 0 {
			return nil, errNativeMember
		}
		return nil, nil
	}
	var payload struct {
		Binding   model.CapacityNativeWorkerRevisionBinding               `json:"binding"`
		Catalogs  []model.CapacityNativeWorkerSignedRevisionCatalog       `json:"catalogs"`
		Lineage   map[string][]model.CapacityNativeWorkerMemberController `json:"lineage"`
		Workloads map[string]nativeMemberWorkloadCurrentWire              `json:"workloads,omitempty"`
	}
	if len(raw) == 0 || nativeMemberDecode(raw, &payload) != nil || !reflect.DeepEqual(payload.Binding, *owner.revisionBinding) || len(payload.Catalogs) != len(payload.Binding.StableContracts) || payload.Lineage == nil {
		return nil, errNativeMember
	}
	cut := &nativeMemberRevisionCut{Binding: payload.Binding, Catalogs: make([]*NativeWorkerMemberVerifiedRevisionCatalog, 0, len(payload.Catalogs)), Lineage: payload.Lineage}
	if payload.Workloads != nil {
		cut.Workloads = make(map[string]nativeMemberWorkloadCurrent, len(payload.Workloads))
		for id, current := range payload.Workloads {
			cut.Workloads[id] = nativeMemberWorkloadCurrent(current)
		}
	}
	for _, signed := range payload.Catalogs {
		original, e := signed.MarshalPrivateJSON()
		if e != nil {
			return nil, e
		}
		v, e := NativeWorkerMemberVerifyRevisionCatalog(original, payload.Binding, c.RealmUID, c.PoolUID, now.UTC())
		clear(original)
		if e != nil {
			return nil, e
		}
		cut.Catalogs = append(cut.Catalogs, v)
	}
	return nativeMemberRevisionCutClone(cut)
}

// The helper receives the ORIGINAL verified cut time. The returned lifetime
// is compared with the final DB clock by every consumer; this never remints it.
func nativeMemberCurrentRevisionFactsEnd(f nativeMemberCurrentFacts) time.Time {
	s := f.cut.verified.state
	if s == nil {
		return time.Time{}
	}
	if s.revisions == nil {
		return s.ValidUntil
	}
	return nativeMemberMin(s.ValidUntil, nativeMemberRevisionFactsUntil(s.revisions, f.facts.Observation, s.Projection.ObservedAt))
}
