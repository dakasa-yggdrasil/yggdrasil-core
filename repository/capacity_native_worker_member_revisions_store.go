package repository

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Called by the protected factory after all custody/network reads, outside the
// member transaction. No network, signature refresh or approval is performed here.
func NativeWorkerMemberAcceptRevisionCatalog(ctx context.Context, db *sql.DB, policy model.Manifest, ownerScope string, b model.CapacityNativeWorkerRevisionBinding, v *NativeWorkerMemberVerifiedRevisionCatalog) error {
	if ctx == nil || ctx.Err() != nil || db == nil || policy.ID == uuid.Nil || !nativeMemberRevisionHash(policy.Checksum) || !nativeMemberRevisionHash(ownerScope) || v == nil || !NativeWorkerMemberRevisionBindingValid(b) || v.bindingSHA != nativeMemberRevisionSHA(b) {
		return errNativeMember
	}
	own, e := v.Signed()
	if e != nil {
		return e
	}
	c := own.Catalog
	raw, e := own.MarshalPrivateJSON()
	if e != nil {
		return errNativeMember
	}
	var anchor model.CapacityNativeWorkerRevisionHead
	for _, h := range b.InitialHeads {
		if h.ContractID == c.ContractID {
			anchor = h
		}
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var checksum string
	var active bool
	if e = tx.QueryRowContext(ctx, `SELECT checksum,active FROM public.manifests WHERE id=$1 AND kind='capacity_policy' FOR SHARE`, policy.ID).Scan(&checksum, &active); e != nil || !active || checksum != policy.Checksum {
		return errNativeMember
	}
	lock := policy.ID.String() + "/" + c.CatalogID + "/" + c.ContractID
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lock); e != nil {
		return e
	}
	var seq int64
	var head string
	e = tx.QueryRowContext(ctx, `SELECT sequence,snapshot_sha256 FROM public.capacity_native_worker_revision_heads WHERE policy_id=$1 AND catalog_id=$2 AND contract_id=$3 FOR UPDATE`, policy.ID, c.CatalogID, c.ContractID).Scan(&seq, &head)
	initial := errors.Is(e, sql.ErrNoRows)
	if e != nil && !initial {
		return e
	}
	var original []byte
	if !initial {
		var binding, scope, savedChecksum string
		if e = tx.QueryRowContext(ctx, `SELECT record,binding_sha256,owner_scope_sha256,policy_checksum FROM public.capacity_native_worker_revision_snapshots WHERE policy_id=$1 AND catalog_id=$2 AND contract_id=$3 AND sequence=$4`, policy.ID, c.CatalogID, c.ContractID, seq).Scan(&original, &binding, &scope, &savedChecksum); e != nil || binding != v.bindingSHA || scope != ownerScope || savedChecksum != policy.Checksum {
			return errNativeMember
		}
	}
	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return errNativeMember
	}
	if initial {
		if c.Sequence != anchor.Sequence || v.sha != anchor.SnapshotSHA256 {
			return errNativeMember
		}
	} else if c.Sequence == seq && v.sha == head {
		if !bytes.Equal(raw, original) {
			return errNativeMember
		}
		return tx.Commit()
	} else if c.Sequence != seq+1 || c.PreviousSnapshotSHA256 != head {
		return errNativeMember
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_revision_snapshots(policy_id,catalog_id,contract_id,sequence,snapshot_sha256,previous_snapshot_sha256,binding_sha256,owner_scope_sha256,policy_checksum,record,accepted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, policy.ID, c.CatalogID, c.ContractID, c.Sequence, v.sha, c.PreviousSnapshotSHA256, v.bindingSHA, ownerScope, policy.Checksum, raw, now); e != nil {
		return e
	}
	if initial {
		_, e = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_revision_heads(policy_id,catalog_id,contract_id,sequence,snapshot_sha256) VALUES($1,$2,$3,$4,$5)`, policy.ID, c.CatalogID, c.ContractID, c.Sequence, v.sha)
	} else {
		var result sql.Result
		result, e = tx.ExecContext(ctx, `UPDATE public.capacity_native_worker_revision_heads SET sequence=$4,snapshot_sha256=$5 WHERE policy_id=$1 AND catalog_id=$2 AND contract_id=$3 AND sequence=$6 AND snapshot_sha256=$7`, policy.ID, c.CatalogID, c.ContractID, c.Sequence, v.sha, seq, head)
		if e == nil {
			n, err := result.RowsAffected()
			if err != nil || n != 1 {
				return errNativeMember
			}
		}
	}
	if e != nil {
		return e
	}
	return tx.Commit()
}
