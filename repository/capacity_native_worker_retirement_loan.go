package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// A protected workflow invocation lends its existing bound observation path
// until every callback borrower joins. No HTTP/RPC input can install this port
// or choose credentials, a URL, metric, expected sample or destructive target.
type NativeWorkerAdmittedRetirementAssessmentFunc func(context.Context) (model.CapacityAssessment, error)

type nativeMemberRetirementLoan struct {
	state *nativeMemberRetirementLoanState
}

// Headers are immutable after construction. Value copies retain the same
// synchronized lifetime, without copying a mutex or racing mutable headers
// during ordinary diagnostic formatting.
type nativeMemberRetirementLoanState struct {
	mu      *sync.Mutex
	closed  *bool
	active  *int
	idle    *chan struct{}
	parent  *context.Context
	cancel  *context.CancelFunc
	owner   *CapacityStore
	refresh *NativeWorkerAdmittedRetirementAssessmentFunc
}

func (nativeMemberRetirementLoan) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberRetirementLoan) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberRetirementLoanState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberRetirementLoanState) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func (st *nativeMemberStoreState) lendRetirement(ctx context.Context, owner CapacityStore, refresh NativeWorkerAdmittedRetirementAssessmentFunc) (nativeMemberRetirementLoan, error) {
	var empty nativeMemberRetirementLoan
	if ctx == nil || ctx.Err() != nil || refresh == nil || st.sealed.Load() || owner.DB != st.workers.Capacity.DB || owner.OriginalRunID == uuid.Nil || owner.WorkflowID == uuid.Nil || !nativeMemberRevisionUUID(owner.ExecutorID) {
		return empty, ErrCapacityDisabled
	}
	root, cancel := context.WithCancel(ctx)
	idle := make(chan struct{})
	close(idle)
	loan := nativeMemberRetirementLoan{state: &nativeMemberRetirementLoanState{mu: new(sync.Mutex), closed: new(bool), active: new(int), parent: &root, cancel: &cancel, owner: &owner, refresh: &refresh, idle: &idle}}
	st.retirementMu.Lock()
	defer st.retirementMu.Unlock()
	if st.retirementLoans == nil {
		st.retirementLoans = map[string]nativeMemberRetirementLoan{}
	}
	if st.sealed.Load() || st.retirementLoans[owner.OriginalRunID.String()].state != nil {
		cancel()
		return empty, ErrCapacityConflict
	}
	st.retirementLoans[owner.OriginalRunID.String()] = loan
	return loan, nil
}

func (l nativeMemberRetirementLoan) enter(ctx context.Context) (context.Context, CapacityStore, NativeWorkerAdmittedRetirementAssessmentFunc, func(), error) {
	if l.state == nil || ctx == nil || ctx.Err() != nil {
		return nil, CapacityStore{}, nil, nil, ErrCapacityDisabled
	}
	s := l.state
	s.mu.Lock()
	if *s.closed || (*s.parent).Err() != nil {
		s.mu.Unlock()
		return nil, CapacityStore{}, nil, nil, ErrCapacityDisabled
	}
	if *s.active == 0 {
		*s.idle = make(chan struct{})
	}
	*s.active++
	owner, refresh := *s.owner, *s.refresh
	// Preserve ONLY the authenticated original invocation's context values;
	// callback context contributes cancellation/deadline, never caller powers.
	child, cancel := context.WithCancel(*s.parent)
	stop := context.AfterFunc(ctx, cancel)
	if deadline, ok := ctx.Deadline(); ok {
		var cappedCancel context.CancelFunc
		child, cappedCancel = context.WithDeadline(child, deadline)
		baseCancel := cancel
		cancel = func() { cappedCancel(); baseCancel() }
	}
	s.mu.Unlock()
	done := func() {
		stop()
		cancel()
		s.mu.Lock()
		*s.active--
		if *s.active == 0 {
			close(*s.idle)
		}
		s.mu.Unlock()
	}
	return child, owner, refresh, done, nil
}

func (l nativeMemberRetirementLoan) stop() {
	if l.state != nil {
		l.state.mu.Lock()
		*l.state.closed = true
		(*l.state.cancel)()
		l.state.mu.Unlock()
	}
}
func (l nativeMemberRetirementLoan) join(ctx context.Context) error {
	if l.state == nil {
		return nil
	}
	if ctx == nil {
		return ErrCapacityNativeReturnPending
	}
	l.state.mu.Lock()
	idle := *l.state.idle
	l.state.mu.Unlock()
	select {
	case <-idle:
		return nil
	default:
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ErrCapacityNativeReturnPending
	}
}
func (st *nativeMemberStoreState) releaseRetirement(ctx context.Context, l nativeMemberRetirementLoan) error {
	l.stop()
	if e := l.join(ctx); e != nil {
		return e
	} // retain map/borrowed dependencies on failed join
	st.retirementMu.Lock()
	defer st.retirementMu.Unlock()
	for id, loan := range st.retirementLoans {
		if loan.state == l.state {
			delete(st.retirementLoans, id)
		}
	}
	return nil
}

func (st *nativeMemberStoreState) admittedDemand(ctx context.Context, planID uuid.UUID) (nativeMemberAdmittedRetirementEvidence, time.Time, error) {
	var empty nativeMemberAdmittedRetirementEvidence
	plan, e := st.plan(ctx, planID)
	if e != nil || plan.Identity.Kind != "retirement" || plan.Identity.Mode != "admitted" || plan.Identity.ParentKind != model.CapacityNativeWorkerAdmittedRetirementOrigin || plan.Identity.AdmittedParent == nil {
		return empty, time.Time{}, errNativeMember
	}
	parent := *plan.Identity.AdmittedParent
	st.retirementMu.Lock()
	loan := st.retirementLoans[parent.DispatchRunID]
	st.retirementMu.Unlock()
	child, owner, refresh, done, e := loan.enter(ctx)
	if e != nil {
		return empty, time.Time{}, e
	}
	defer done()
	if owner.OriginalRunID.String() != parent.DispatchRunID || owner.ExecutorID != parent.LeaseExecutorID || owner.WorkflowID.String() != parent.WorkflowID {
		return empty, time.Time{}, ErrCapacityLease
	}
	assessment, e := refresh(child)
	if e != nil || child.Err() != nil {
		return empty, time.Time{}, errNativeMember
	}
	raw, e := nativeMemberRecordBytes(assessment)
	var owned model.CapacityAssessment
	if e != nil || json.Unmarshal(raw, &owned) != nil {
		return empty, time.Time{}, errNativeMember
	}
	assessment = owned
	p, e := parseCapacityPolicy(st.policy)
	if e != nil {
		return empty, time.Time{}, e
	}
	intent, e := loadCapacityIntent(child, owner.DB, st.policy.Metadata.Namespace, p, false)
	if e != nil {
		return empty, time.Time{}, e
	}
	continuity, e := st.admittedPoolContinuity(child, nil, p, intent, owner.OriginalRunID, assessment.NativeWorkerPool)
	if e != nil {
		return empty, time.Time{}, e
	}
	if intent.Generation != parent.IntentGeneration || intent.FencingToken != parent.IntentFencingToken || intent.LeaseOwner != parent.LeaseOwner || intent.LeaseExecutorID != parent.LeaseExecutorID || nativeMemberDigest(intent.Decision) != parent.DecisionSHA256 || !continuity.valid(p, intent, assessment, time.Now().UTC()) {
		return empty, time.Time{}, errNativeMember
	}
	return nativeMemberAdmittedRetirementEvidence{Assessment: assessment, OriginalDecisionSHA256: parent.DecisionSHA256}, nativeMemberAdmittedAssessmentEnd(p, assessment), nil
}

func nativeMemberAdmittedAssessmentEnd(p model.CapacityPolicySpec, a model.CapacityAssessment) time.Time {
	if a.NativeWorkerPool == nil || p.NativeWorkerPoolBinding == nil {
		return time.Time{}
	}
	end := a.Snapshot.ObservedAt.Add(time.Duration(p.MaxEvidenceAgeSeconds) * time.Second)
	end = nativeMemberMin(end, a.NativeWorkerPool.ObservedAt.Add(time.Duration(p.NativeWorkerPoolBinding.MaxAgeSeconds)*time.Second))
	for _, e := range a.Evidence {
		end = nativeMemberMin(end, e.SourceSampledAt.Add(time.Duration(p.MaxEvidenceAgeSeconds)*time.Second), e.WindowEnd.Add(time.Duration(p.MaxEvidenceAgeSeconds)*time.Second))
	}
	for _, n := range a.NativeWorkerPool.Nodes {
		if n.Ready && n.SchedulingAdmitted {
			end = nativeMemberMin(end, n.ReadyObservedAt.Add(time.Duration(p.NativeWorkerPoolBinding.MaxAgeSeconds)*time.Second))
		}
	}
	return end
}
