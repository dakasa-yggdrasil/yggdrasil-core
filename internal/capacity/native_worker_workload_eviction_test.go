package capacity

import (
	"strings"
	"testing"
)

func TestNativeWorkloadSelectorsKeepRequestAndPermitDomainsSeparate(t *testing.T) {
	id := "12345678-1234-4234-8234-123456789abc"
	observe := `{"binding_name":"ci-workload-reader","request_id":"` + id + `"}`
	effect := `{"binding_name":"ci-workload-writer","permit_id":"` + id + `"}`
	if _, err := DecodeNativeWorkerWorkloadObserveSelectors([]byte(observe)); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeNativeWorkerWorkloadEvictionSelectors([]byte(effect)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"permit_in_observe": effect,
		"extra_vm":          strings.TrimSuffix(observe, "}") + `,"attempt_id":"` + id + `"}`,
		"case_alias":        strings.Replace(observe, "request_id", "Request_ID", 1),
		"escaped_alias":     strings.Replace(observe, "request_id", `request_\u0069d`, 1),
		"duplicate":         strings.TrimSuffix(observe, "}") + `,"request_id":"` + id + `"}`,
		"null_binding":      strings.Replace(observe, `"ci-workload-reader"`, "null", 1),
		"zero_request":      strings.Replace(observe, id, "00000000-0000-0000-0000-000000000000", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeNativeWorkerWorkloadObserveSelectors([]byte(raw)); err == nil {
				t.Fatal("non-closed request accepted")
			}
		})
	}
	if _, err := DecodeNativeWorkerWorkloadEvictionSelectors([]byte(observe)); err == nil {
		t.Fatal("read UUID selected a mutation permit")
	}
}
