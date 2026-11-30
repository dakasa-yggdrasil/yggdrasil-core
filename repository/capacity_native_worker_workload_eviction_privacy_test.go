package repository

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNativeWorkloadStorePrivateStateValueAndPointerNeverFormatKey(t *testing.T) {
	marker := "ci-private-workload-journal-key"
	state := nativeWorkloadStoreState{nativeWorkloadStoreLife: &nativeWorkloadStoreLife{key: []byte(marker), source: marker, scope: marker}}
	for _, v := range []any{state, &state, CapacityNativeWorkerWorkloadEvictionStore{state: &state}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%d"} {
			if text := fmt.Sprintf(format, v); strings.Contains(text, marker) || strings.Contains(text, "99 105 45 112") || !strings.Contains(text, "private") {
				t.Fatal("private state escaped through diagnostic formatting")
			}
		}
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("private state accepted ordinary JSON")
		}
	}
}
