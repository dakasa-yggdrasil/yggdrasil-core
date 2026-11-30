//go:build linux

package repository

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func TestNativeWorkloadEvictionPostgresActualFactoryIssuesOnceAndClosesByUIDAbsence(t *testing.T) {
	b := nativeWorkloadStorePGFixture(t)
	var captured model.CapacityNativeWorkerWorkloadEvictionReceive
	b.mutate = func(ctx context.Context, _ model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerWorkloadEvictionSelectors) error {
		o, err := b.grant(ctx, in)
		if err != nil {
			return err
		}
		captured = o
		return b.store.Receive(ctx, o, b.writer())
	}
	c := b.issue(t)
	var attempts int
	if err := b.p.db.QueryRowContext(t.Context(), `SELECT count(*) FROM public.capacity_native_worker_attempts`).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatal("workerless Issue required a VM", attempts, err)
	}
	id := uuid.MustParse(c.PermitID)
	if err := b.store.Dispatch(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.store.Dispatch(t.Context(), id); err != nil || b.dispatches.Load() != 1 || b.effects.Load() != 1 {
		t.Fatal("duplicate dispatch/redeem repeated effect", err)
	}
	if _, err := b.store.Redeem(t.Context(), b.selectors(c.PermitID), b.writer()); err == nil {
		t.Fatal("second redemption returned a token")
	}
	if err := b.store.Receive(t.Context(), captured, b.writer()); err != nil {
		t.Fatal("exact late original was not idempotent", err)
	}
	changed := captured
	changed.OriginalReturn = append(bytes.Clone(captured.OriginalReturn), ' ')
	if err := b.store.Receive(t.Context(), changed, b.writer()); err == nil {
		t.Fatal("first original was overwritten")
	}
	read, err := b.store.Read(t.Context(), b.selectors(c.PermitID), b.writer())
	if err != nil || read.State != "unknown" || read.Redeemable || read.MutationPermitted {
		t.Fatal("HTTP ACK was treated as UID absence", err)
	}
	b.f.removePod(c.Pod.UID)
	fresh, cut := b.fresh(t)
	if err = b.store.Reconcile(t.Context(), id, fresh, cut); err != nil {
		t.Fatal(err)
	}
	read, err = b.store.Read(t.Context(), b.selectors(c.PermitID), b.writer())
	if err != nil || read.State != "observed" || read.Redeemable || read.MutationPermitted {
		t.Fatal("independent actual UID inventory did not close custody", err)
	}
	var reason string
	if err = b.p.db.QueryRowContext(t.Context(), `SELECT record#>>'{closure,reason}' FROM public.capacity_native_worker_workload_permits WHERE id=$1`, id).Scan(&reason); err != nil || reason != "independent_namespace_uid_absence" {
		t.Fatal("closure lost its retained actual cut", err)
	}
	b.store.Seal()
	if err = b.store.ReceivingOriginalsJoined(t.Context()); err != nil {
		t.Fatal("completed original custody did not join", err)
	}
}

func TestNativeWorkloadEvictionPostgresReboundCancelsOnlyNeverRedeemedRights(t *testing.T) {
	for _, exposed := range []bool{false, true} {
		name := "unexposed"
		if exposed {
			name = "unknown_exposed"
		}
		t.Run(name, func(t *testing.T) {
			b := nativeWorkloadStorePGFixture(t)
			if exposed {
				b.mutate = func(ctx context.Context, _ model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerWorkloadEvictionSelectors) error {
					_, err := b.grant(ctx, in)
					if err != nil {
						return err
					}
					return ErrCapacityNativeReturnPending
				}
			}
			c := b.issue(t)
			id := uuid.MustParse(c.PermitID)
			if err := b.store.Dispatch(t.Context(), id); err != nil && !exposed {
				t.Fatal(err)
			}
			b.f.setDesired(1)
			fresh, cut := b.fresh(t)
			err := b.store.Reconcile(t.Context(), id, fresh, cut)
			read, readErr := b.store.Read(t.Context(), b.selectors(c.PermitID), b.writer())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if exposed {
				if err == nil || read.State == "no_effect" || read.State == "observed" || b.effects.Load() != 1 {
					t.Fatal("rebound silently discarded exposed original custody")
				}
				b.f.removePod(c.Pod.UID)
				fresh, cut = b.fresh(t)
				if err = b.store.Reconcile(t.Context(), id, fresh, cut); err != nil {
					t.Fatal(err)
				}
				b.store.Seal()
				if err = b.store.ReceivingOriginalsJoined(t.Context()); err == nil {
					t.Fatal("missing original erased shutdown dependencies")
				}
			} else if err != nil || read.State != "no_effect" || b.effects.Load() != 0 {
				t.Fatal("explicit issuer cancellation did not fence the never-redeemed child", err)
			}
		})
	}
}

func TestNativeWorkloadEvictionPostgresRedeemWaitRechecksOriginalDeadline(t *testing.T) {
	b := nativeWorkloadStorePGFixture(t)
	c := b.issue(t)
	id := uuid.MustParse(c.PermitID)
	if err := b.store.Dispatch(t.Context(), id); err != nil {
		t.Fatal(err)
	} // data-only RPC fixture; no redemption
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	block, err := b.p.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer block.Rollback()
	if err = nativeWorkloadEvictionPodLockTx(ctx, block, c.RealmUID, c.Pod.UID); err != nil {
		t.Fatal(err)
	}
	var blockerPID int
	if err = block.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		permit, e := b.store.Redeem(ctx, b.selectors(c.PermitID), b.writer())
		if e == nil {
			_ = permit.Close()
		}
		done <- e
	}()
	defer func() {
		cancel()
		_ = block.Rollback()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-joined:
		case <-timer.C:
			t.Error("blocked actual redemption did not join")
		}
	}()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err = b.p.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%pg_advisory_xact_lock%')`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case e := <-done:
			t.Fatal("actual redemption never reached final Pod lock", e)
		case <-ctx.Done():
			t.Fatal("actual redemption did not reach actual lock", ctx.Err())
		case <-ticker.C:
		}
	}
	if _, err = block.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM($1::timestamptz-clock_timestamp())))+0.03)`, c.NotAfter); err != nil {
		t.Fatal(err)
	}
	if err = block.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("expired original right was redeemed after actual lock wait")
		}
	case <-ctx.Done():
		t.Fatal("redemption did not finish", ctx.Err())
	}
	var state, token string
	if err = b.p.db.QueryRowContext(t.Context(), `SELECT state,COALESCE(record->>'settlement_token_sha256','') FROM public.capacity_native_worker_workload_permits WHERE id=$1`, id).Scan(&state, &token); err != nil || state != "issued" || token != "" {
		t.Fatal("late wait exposed or renewed a token", err)
	}
}
