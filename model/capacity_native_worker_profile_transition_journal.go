package model

import (
	"encoding/json"
	"fmt"
	"reflect"
	"unicode/utf8"
)

// Go-only private parent/claim framing. It shares the approved new-origin
// literal/required/non-null/order-independent/UTC rules, without changing any
// frozen public SDK DTO or widening a public transport body.
func DecodeNativeWorkerProfileTransitionPrivateJSON(raw []byte, out any) error {
	return decodeNativeProfilePrivateJSON(raw, out, 64<<10)
}

// The encrypted Go-only history carrier has the same existing eight-MiB
// Member archive bound. This does not widen Context/RPC/SDK callback limits.
func DecodeNativeWorkerProfileTransitionJournalJSON(raw []byte, out any) error {
	return decodeNativeProfilePrivateJSON(raw, out, 8<<20)
}

func decodeNativeProfilePrivateJSON(raw []byte, out any, bound int) error {
	t := reflect.TypeOf(out)
	if len(raw) == 0 || len(raw) > bound || !utf8.Valid(raw) || t == nil || t.Kind() != reflect.Pointer || reflect.ValueOf(out).IsNil() {
		return fmt.Errorf("bounded Native profile private object required")
	}
	if nativeProfileTransitionJSONFraming(raw, t.Elem()) != nil || json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("closed Native profile private object required")
	}
	return nil
}
