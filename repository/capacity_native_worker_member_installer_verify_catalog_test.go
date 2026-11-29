package repository

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNativeMemberInstallerCatalogReadPreservesSignedSnapshotAndReadClock(t *testing.T) {
	f := nativeRevisionFixture(t)
	f.signed.Catalog.Revisions[0].NotAfter = f.now.Add(2 * time.Second)
	nativeRevisionSign(t, &f)
	f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
	v := nativeRevisionVerify(t, f)
	var wrapper struct {
		Schema        string          `json:"schema"`
		BackendID     string          `json:"backend_id"`
		ContextSHA256 string          `json:"context_sha256"`
		StartedAt     time.Time       `json:"started_at"`
		CompletedAt   time.Time       `json:"completed_at"`
		ContractID    string          `json:"contract_id"`
		SignedCatalog json.RawMessage `json:"signed_catalog"`
	}
	wrapper.Schema = nativeMemberInstallerCatalogReadKind
	wrapper.BackendID = "ci-backend"
	wrapper.ContextSHA256 = strings.Repeat("c", 64)
	wrapper.StartedAt = f.now.Add(-time.Second)
	wrapper.CompletedAt = f.now
	wrapper.ContractID = f.signed.Catalog.ContractID
	wrapper.SignedCatalog = f.raw
	encode := func() []byte {
		t.Helper()
		raw, e := json.Marshal(wrapper)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	verified, start, completed, end, e := nativeMemberInstallerVerifyCatalog(encode(), wrapper.BackendID, wrapper.ContextSHA256, wrapper.ContractID, f.signed.Catalog.RealmUID, f.signed.Catalog.PoolUID, f.binding, f.now, 30*time.Second)
	if e != nil || verified.SnapshotSHA256() != v.SnapshotSHA256() || !start.Equal(wrapper.StartedAt) || !completed.Equal(wrapper.CompletedAt) || !end.Equal(f.now.Add(2*time.Second)) {
		t.Fatal("catalog or original Read+Close clock changed", e)
	}
	before, _ := verified.Signed()
	beforeRaw, _ := before.MarshalPrivateJSON()
	if !bytes.Equal(beforeRaw, f.raw) {
		t.Fatal("catalog envelope normalized or replaced")
	}
	if id := nativeMemberInstallerCatalogOriginalID(strings.Repeat("deployment/", 24) + "☃"); len(id) != len("workload-catalog/")+64 || strings.Contains(id, "deployment") {
		t.Fatal("contract ID escaped into manifest/path instead of fixed SHA")
	}
	original := encode()
	for _, fault := range []string{"schema", "backend", "context", "contract", "future", "stale", "offset", "signed-substitution", "signature", "missing", "null", "alias", "duplicate", "unknown", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			bad := append([]byte{}, original...)
			switch fault {
			case "schema":
				bad = bytes.Replace(bad, []byte(nativeMemberInstallerCatalogReadKind), []byte("other"), 1)
			case "backend":
				bad = bytes.Replace(bad, []byte(`"backend_id":"ci-backend"`), []byte(`"backend_id":"foreign"`), 1)
			case "context":
				bad = bytes.Replace(bad, []byte(wrapper.ContextSHA256), []byte(strings.Repeat("d", 64)), 1)
			case "contract":
				bad = bytes.Replace(bad, []byte(`"contract_id":"`+wrapper.ContractID+`"`), []byte(`"contract_id":"foreign"`), 1)
			case "future":
				bad = bytes.Replace(bad, []byte(`"completed_at":"`+wrapper.CompletedAt.Format(time.RFC3339Nano)+`"`), []byte(`"completed_at":"`+f.now.Add(time.Nanosecond).Format(time.RFC3339Nano)+`"`), 1)
			case "stale":
				bad = bytes.Replace(bad, []byte(`"started_at":"`+wrapper.StartedAt.Format(time.RFC3339Nano)+`"`), []byte(`"started_at":"`+f.now.Add(-31*time.Second).Format(time.RFC3339Nano)+`"`), 1)
			case "offset":
				bad = bytes.Replace(bad, []byte(wrapper.StartedAt.Format(time.RFC3339Nano)), []byte(wrapper.StartedAt.Format("2006-01-02T15:04:05")+"+00:00"), 1)
			case "signed-substitution":
				bad = bytes.Replace(bad, []byte(`registry.invalid/fixture@sha256:`), []byte(`registry.invalid/foreign@sha256:`), 1)
			case "signature":
				bad = bytes.Replace(bad, []byte(f.signed.Signature), []byte(strings.Repeat("A", len(f.signed.Signature))), 1)
			case "missing":
				bad = bytes.Replace(bad, []byte(`"schema":"`+wrapper.Schema+`",`), nil, 1)
			case "null":
				bad = bytes.Replace(bad, []byte(`"completed_at":"`+wrapper.CompletedAt.Format(time.RFC3339Nano)+`"`), []byte(`"completed_at":null`), 1)
			case "alias":
				bad = bytes.Replace(bad, []byte(`"signed_catalog":`), []byte(`"Signed_catalog":`), 1)
			case "duplicate":
				bad = bytes.Replace(bad, []byte(`"backend_id":`), []byte(`"backend_id":"ci-backend","backend_id":`), 1)
			case "unknown":
				bad = bytes.Replace(bad, []byte(`"backend_id":`), []byte(`"extra":true,"backend_id":`), 1)
			case "trailing":
				bad = append(bad, []byte(`{}`)...)
			}
			if bytes.Equal(bad, original) {
				t.Fatal("negative did not alter actual signed fixture")
			}
			if _, _, _, _, e := nativeMemberInstallerVerifyCatalog(bad, wrapper.BackendID, wrapper.ContextSHA256, wrapper.ContractID, f.signed.Catalog.RealmUID, f.signed.Catalog.PoolUID, f.binding, f.now, 30*time.Second); e == nil {
				t.Fatal("invalid catalog read became verified")
			}
		})
	}
}
