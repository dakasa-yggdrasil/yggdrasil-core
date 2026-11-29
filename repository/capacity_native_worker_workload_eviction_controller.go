package repository

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/google/uuid"
)

// Tick is Go-only composition, not a callback. It can operate before any VM
// reservation. An existing dispatch is never resent, and missing/uncertain
// custody is reconciled by new reads rather than granting another right.
func (s *CapacityNativeWorkerWorkloadEvictionStore) Tick(ctx context.Context, contractID string) (bool, error) {
	st, err := s.usable(true)
	if err != nil {
		return true, err
	}
	contract, err := st.contract(contractID)
	if err != nil {
		return true, err
	}
	rows, err := st.db.QueryContext(ctx, `SELECT id FROM public.capacity_native_worker_workload_permits
		WHERE policy_id=$1 AND contract_id=$2 AND state NOT IN ('observed','no_effect') ORDER BY created_at,id LIMIT 513`, st.policy.ID, contract.ID)
	if err != nil {
		return true, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return true, err
		}
		ids = append(ids, id)
		if len(ids) > 512 {
			rows.Close()
			return true, ErrCapacityConflict
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return true, err
	}
	if err = rows.Close(); err != nil {
		return true, err
	}
	// Only a never-dispatched, still-live right may make its first RPC.
	for _, id := range ids {
		r, e := st.permit(ctx, nil, id, false)
		if e != nil {
			return true, e
		}
		if r.State == "issued" && r.DispatchStartedAt == nil && r.Context.NotAfter.After(time.Now().UTC()) {
			return true, s.Dispatch(ctx, id)
		}
	}
	c, err := s.Begin(ctx, contract.ID)
	if err != nil {
		return true, err
	}
	cut, err := s.Observe(ctx, c)
	if err != nil {
		return true, err
	}
	defer cut.Close()
	q, err := st.authority.cutSnapshot(cut)
	if err != nil {
		return true, err
	}
	if len(ids) > 0 {
		if err = s.RetainCut(ctx, c, cut); err != nil {
			return true, err
		}
		var held []error
		for _, id := range ids {
			if err = s.Reconcile(ctx, id, c, cut); err != nil {
				held = append(held, err)
			}
			if ctx.Err() != nil {
				break
			}
		}
		return true, errors.Join(held...)
	}
	if q.DownProof.DesiredReplicas != 0 || len(q.Candidates) == 0 {
		return false, s.RetainCut(ctx, c, cut)
	}
	issued, err := s.Issue(ctx, c, cut, q.Candidates[0])
	if err != nil {
		return true, err
	}
	return true, s.Dispatch(ctx, uuid.MustParse(issued.PermitID))
}

// Run blocks until its owner cancels and joins it. Idle observation backs off
// to five minutes; open custody continues at five seconds. No metric or fake
// Pending pressure is manufactured by this controller.
func (s *CapacityNativeWorkerWorkloadEvictionStore) Run(ctx context.Context) error {
	st, err := s.usable(false)
	if err != nil {
		return err
	}
	st.mu.RLock()
	enabled := st.enabled && !st.sealed && !st.closed
	st.mu.RUnlock()
	if !enabled {
		return nil
	}
	contracts := st.authority.binding().StableContracts
	var ids []string
	for _, c := range contracts {
		if c.ZeroIdle && c.MinReplicas == 0 {
			ids = append(ids, c.ID)
		}
	}
	next := map[string]time.Time{}
	lastState := map[string]string{}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		for _, id := range ids {
			if next[id].After(time.Now().UTC()) {
				continue
			}
			call, cancel := context.WithTimeout(ctx, 30*time.Second)
			busy, e := s.Tick(call, id)
			cancel()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			pause := 5 * time.Second
			state := "progress"
			if !busy && e == nil {
				pause = 5 * time.Minute
				state = "idle"
			} else if e != nil {
				state = "held"
			}
			if lastState[id] != state {
				// Closed state only: no selectors, error text, tokens or originals.
				log.Print("native_workload_zero_idle_controller state=", state)
				lastState[id] = state
			}
			next[id] = time.Now().UTC().Add(pause)
		}
		timer.Reset(5 * time.Second)
	}
}
