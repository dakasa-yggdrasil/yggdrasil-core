package repository

import (
	"encoding/json"
	"testing"
	"time"
)

func TestNativeMemberInstallerCanaryStartsAfterItsActualFreshRead(t *testing.T) {
	read := time.Date(2026, 11, 28, 20, 0, 0, 0, time.UTC)
	value := nativeMemberInstallerHTTPOriginal{StartedAt: read.Add(time.Nanosecond), CompletedAt: read.Add(time.Second)}
	encode := func(v nativeMemberInstallerHTTPOriginal) []byte {
		t.Helper()
		type wire nativeMemberInstallerHTTPOriginal
		raw, e := json.Marshal(wire(v))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	if !nativeMemberInstallerCanaryAfterRead(encode(value), read) {
		t.Fatal("request constructed after completed GET was rejected")
	}
	value.StartedAt = read.Add(-time.Nanosecond)
	if nativeMemberInstallerCanaryAfterRead(encode(value), read) {
		t.Fatal("completed-after result hid a request started before its supposed preimage")
	}
	value.StartedAt = read
	if !nativeMemberInstallerCanaryAfterRead(encode(value), read) {
		t.Fatal("same representable instant is a valid nonnegative ordering")
	}
	if nativeMemberInstallerCanaryAfterRead([]byte(`null`), read) || nativeMemberInstallerCanaryAfterRead(encode(value), time.Time{}) {
		t.Fatal("missing original/read time became causal ordering")
	}
}
