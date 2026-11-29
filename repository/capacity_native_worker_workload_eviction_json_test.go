package repository

import "testing"

func TestNativeWorkloadStoreJSONComparisonPreservesCatalogValues(t *testing.T) {
	for _, tc := range []struct {
		name, original, retained string
		equal                    bool
	}{
		{"jsonb_object_order_and_whitespace", `{"active":true,"epoch":20261128,"scope":"exact"}`, `{ "scope": "exact", "epoch": 20261128, "active": true }`, true},
		{"nested_jsonb_reordering", `{"observations":[{"uid":"owned","generation":7}],"empty":null}`, `{"empty":null,"observations":[{"generation":7,"uid":"owned"}]}`, true},
		{"same_large_integer", `{"generation":9007199254740993}`, `{ "generation": 9007199254740993 }`, true},
		{"changed_uid", `{"uid":"owned"}`, `{"uid":"foreign"}`, false},
		{"changed_large_integer", `{"generation":9007199254740992}`, `{"generation":9007199254740993}`, false},
		{"number_is_not_string", `{"generation":7}`, `{"generation":"7"}`, false},
		{"array_order_is_identity", `{"uids":["first","second"]}`, `{"uids":["second","first"]}`, false},
		{"null_is_not_false", `{"active":null}`, `{"active":false}`, false},
		{"duplicate_original", `{"uid":"foreign","uid":"owned"}`, `{"uid":"owned"}`, false},
		{"duplicate_retained", `{"uid":"owned"}`, `{"uid":"foreign","uid":"owned"}`, false},
		{"nested_duplicate", `{"pod":{"uid":"foreign","uid":"owned"}}`, `{"pod":{"uid":"owned"}}`, false},
		{"trailing_document", `{"uid":"owned"} {}`, `{"uid":"owned"}`, false},
		{"empty_original", "", `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeWorkloadJSONEqual([]byte(tc.original), []byte(tc.retained)); got != tc.equal {
				t.Fatalf("catalog JSON identity comparison: got %t, want %t", got, tc.equal)
			}
		})
	}
}
