package repository

import (
	"bytes"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

const nativeMemberInstallerCatalogReadKind = "native_placement_workload_catalog_read_v1"

func nativeMemberInstallerCatalogOriginalID(id string) string {
	return "workload-catalog/" + nativeMemberRawSHA([]byte(id))
}

// The wrapper's times are actual Read+Close observations. The original signed
// operator catalog and each used approval retain their own independent expiry.
// It is not valid to copy ObservedAt from the outer signed Index here.
func nativeMemberInstallerVerifyCatalog(raw []byte, backend, contextSHA, contract, realm, pool string, binding model.CapacityNativeWorkerRevisionBinding, now time.Time, age time.Duration) (*NativeWorkerMemberVerifiedRevisionCatalog, time.Time, time.Time, time.Time, error) {
	fail := func() (*NativeWorkerMemberVerifiedRevisionCatalog, time.Time, time.Time, time.Time, error) {
		return nil, time.Time{}, time.Time{}, time.Time{}, errNativeMember
	}
	if len(raw) == 0 || len(raw) > nativeMemberCustodyMaxOriginalBytes || !utf8.Valid(raw) || !json.Valid(raw) || !nativeMemberCustodyASCII(backend) || !nativeMemberCustodySHA(contextSHA) || !nativeMemberRevisionUTC(now) || age <= 0 || age > nativeMemberCustodyMaxAge {
		return fail()
	}
	fields, e := nativeMemberCustodyFields(raw, 7)
	if e != nil || len(fields) != 7 {
		return fail()
	}
	var wrapper struct {
		Schema        string          `json:"schema"`
		BackendID     string          `json:"backend_id"`
		ContextSHA256 string          `json:"context_sha256"`
		StartedAt     time.Time       `json:"started_at"`
		CompletedAt   time.Time       `json:"completed_at"`
		ContractID    string          `json:"contract_id"`
		SignedCatalog json.RawMessage `json:"signed_catalog"`
	}
	for _, f := range []struct {
		name string
		out  any
	}{{"schema", &wrapper.Schema}, {"backend_id", &wrapper.BackendID}, {"context_sha256", &wrapper.ContextSHA256}, {"started_at", &wrapper.StartedAt}, {"completed_at", &wrapper.CompletedAt}, {"contract_id", &wrapper.ContractID}} {
		if nativeMemberCustodyDecode(fields[f.name], f.out) != nil {
			return fail()
		}
	}
	wrapper.SignedCatalog = fields["signed_catalog"]
	if wrapper.Schema != nativeMemberInstallerCatalogReadKind || wrapper.BackendID != backend || wrapper.ContextSHA256 != contextSHA || wrapper.ContractID != contract || wrapper.CompletedAt.Before(wrapper.StartedAt) || wrapper.CompletedAt.After(now) || !wrapper.StartedAt.Add(age).After(now) {
		return fail()
	}
	encoded, e := json.Marshal(wrapper)
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(encoded, compact.Bytes()) {
		return fail()
	}
	verified, e := NativeWorkerMemberVerifyRevisionCatalog(wrapper.SignedCatalog, binding, realm, pool, now)
	if e != nil || verified.signed.Catalog.ContractID != contract {
		return fail()
	}
	end := nativeMemberMin(wrapper.StartedAt.Add(age), verified.signed.Catalog.NotAfter)
	for _, r := range verified.signed.Catalog.Revisions {
		if r.State == "active" {
			end = nativeMemberMin(end, r.NotAfter)
		}
	}
	if !end.After(now) {
		return fail()
	}
	return verified, wrapper.StartedAt, wrapper.CompletedAt, end, nil
}
