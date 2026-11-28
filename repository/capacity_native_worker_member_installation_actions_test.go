package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestNativeMemberInstallationHistoryFramingAndPrivateOutput(t *testing.T) {
	h := nativeMemberInstallationMemberHistory{Schema: "native_placement_core_member_history_v1", Plans: nativeMemberInstallationHistoryCounts{TotalRows: 3, CurrentRows: 1, HistoricalRows: 1, MalformedRows: 1, UnsafeCurrentRows: 1, UnsafeHistoricalRows: 1}}
	if !nativeMemberInstallationHistoryValid(h) {
		t.Fatal("complete native count partition rejected")
	}
	for _, fault := range []string{"schema", "negative", "missing-row", "unsafe-current", "unsafe-history", "overflow"} {
		t.Run(fault, func(t *testing.T) {
			v := h
			switch fault {
			case "schema":
				v.Schema = "other"
			case "negative":
				v.Reads.TotalRows = -1
			case "missing-row":
				v.Plans.TotalRows++
			case "unsafe-current":
				v.Plans.UnsafeCurrentRows = 2
			case "unsafe-history":
				v.Plans.UnsafeHistoricalRows = 2
			case "overflow":
				v.Plans.CurrentRows = 1<<63 - 1
				v.Plans.HistoricalRows = 1<<63 - 1
			}
			if nativeMemberInstallationHistoryValid(v) {
				t.Fatal("malformed partition accepted")
			}
		})
	}
	secret := []byte(`{"private_database_original":"fixture-never-public"}`)
	v := NativeWorkerMemberInstallationOriginal{state: &nativeMemberInstallationOriginalState{mu: &sync.RWMutex{}, closed: &atomic.Bool{}, raw: bytes.Clone(secret)}}
	copy := v
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%+d", "%f"} {
		for _, carrier := range []any{v, &v, v.state, struct {
			Value NativeWorkerMemberInstallationOriginal
		}{v}} {
			if strings.Contains(fmt.Sprintf(verb, carrier), "fixture-never-public") {
				t.Fatal("supported formatter exposed private output")
			}
		}
	}
	if raw, e := json.Marshal(v); e == nil && bytes.Contains(raw, secret) {
		t.Fatal("ordinary JSON exposed original")
	}
	var out bytes.Buffer
	if e := copy.WritePrivateJSON(&out); e != nil || !bytes.Equal(out.Bytes(), append(bytes.Clone(secret), '\n')) {
		t.Fatal("explicit private output changed bytes", e)
	}
	copy.Close()
	out.Reset()
	if v.WritePrivateJSON(&out) == nil || out.Len() != 0 || !bytes.Equal(v.state.raw, nil) {
		t.Fatal("copied close did not revoke common carrier")
	}
	for _, size := range []int{nativeMemberInstallationMaxOutput - 1, nativeMemberInstallationMaxOutput} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			raw := bytes.Repeat([]byte{'x'}, size)
			value := NativeWorkerMemberInstallationOriginal{state: &nativeMemberInstallationOriginalState{mu: &sync.RWMutex{}, closed: &atomic.Bool{}, raw: raw}}
			defer value.Close()
			var output bytes.Buffer
			e := value.WritePrivateJSON(&output)
			if size+1 <= nativeMemberInstallationMaxOutput {
				if e != nil || output.Len() != size+1 {
					t.Fatal("exact stdout bound rejected")
				}
			} else if e == nil || output.Len() != 0 {
				t.Fatal("overbound stdout was truncated or emitted")
			}
		})
	}
}
