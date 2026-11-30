package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
)

// Objects are order-independent because JSONB and map-backed envelopes reorder
// members. Literal field names, required presence, enums and UTC time values
// remain closed; canonical emission/hashing still uses typed Go field order.
func nativeProfileTransitionJSONFraming(raw []byte, shape reflect.Type) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(reflect.Type, string, int) error
	walk = func(t reflect.Type, field string, depth int) error {
		if depth > 24 {
			return fmt.Errorf("profile transition JSON nesting exceeded")
		}
		if t == reflect.TypeOf(time.Time{}) {
			start := d.InputOffset()
			tok, err := d.Token()
			s, ok := tok.(string)
			if err != nil || !ok {
				return fmt.Errorf("profile transition UTC string required")
			}
			v, err := time.Parse(time.RFC3339Nano, s)
			if err != nil || v.Location() != time.UTC || v.Format(time.RFC3339Nano) != s {
				return fmt.Errorf("canonical UTC profile transition time required")
			}
			canonical, err := json.Marshal(v)
			lexeme := bytes.TrimSpace(bytes.TrimLeft(raw[start:d.InputOffset()], ":, \t\r\n"))
			if err != nil || !bytes.Equal(lexeme, canonical) {
				return fmt.Errorf("literal UTC profile transition time required")
			}
			return nil
		}
		if t.Kind() != reflect.Struct {
			start := d.InputOffset()
			tok, err := d.Token()
			if err != nil || tok == nil {
				return fmt.Errorf("nonnull profile transition value required")
			}
			if delim, ok := tok.(json.Delim); ok && (delim == '{' || delim == '[') {
				return fmt.Errorf("typed profile transition scalar required")
			}
			// Fixed enums are Source literals. Free identity strings keep
			// semantic JSON escaping, which PostgreSQL may normalize.
			if field == "mode" || field == "schema" || field == "permit_origin" || field == "phase" || field == "capability" {
				s, ok := tok.(string)
				if !ok {
					return fmt.Errorf("literal profile transition enum required")
				}
				canonical, err := json.Marshal(s)
				lexeme := bytes.TrimSpace(bytes.TrimLeft(raw[start:d.InputOffset()], ":, \t\r\n"))
				if err != nil || !bytes.Equal(lexeme, canonical) {
					return fmt.Errorf("literal profile transition enum required")
				}
			}
			return nil
		}
		tok, err := d.Token()
		if err != nil || tok != json.Delim('{') {
			return fmt.Errorf("profile transition object required")
		}
		fields := map[string]reflect.Type{}
		required := map[string]bool{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := f.Tag.Get("json")
			if f.PkgPath != "" || tag == "-" {
				continue
			}
			name := strings.Split(tag, ",")[0]
			if name == "" {
				name = f.Name
			}
			fields[name] = f.Type
			if !strings.Contains(tag, ",omitempty") {
				required[name] = true
			}
		}
		seen := map[string]bool{}
		for d.More() {
			start := d.InputOffset()
			tok, err := d.Token()
			key, ok := tok.(string)
			ft, known := fields[key]
			canonical, quoteErr := json.Marshal(key)
			lexeme := bytes.TrimSpace(bytes.TrimLeft(raw[start:d.InputOffset()], ", \t\r\n"))
			if err != nil || !ok || !known || seen[key] || quoteErr != nil || !bytes.Equal(lexeme, canonical) {
				return fmt.Errorf("literal unique profile transition member required")
			}
			seen[key] = true
			if err = walk(ft, key, depth+1); err != nil {
				return err
			}
		}
		if tok, err = d.Token(); err != nil || tok != json.Delim('}') {
			return fmt.Errorf("complete profile transition object required")
		}
		for key := range required {
			if !seen[key] {
				return fmt.Errorf("required profile transition member missing")
			}
		}
		return nil
	}
	if err := walk(shape, "", 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("profile transition JSON EOF required")
	}
	return nil
}

func (v *CapacityNativeWorkerProfileTransitionBinding) UnmarshalJSON(raw []byte) error {
	type wire CapacityNativeWorkerProfileTransitionBinding
	var out wire
	if decodeCapacityMarketJSON(raw, &out) != nil || out.Mode != CapacityNativeWorkerProfileTransitionMode ||
		nativeProfileTransitionJSONFraming(raw, reflect.TypeOf(out)) != nil {
		return fmt.Errorf("closed Native profile transition binding required")
	}
	*v = CapacityNativeWorkerProfileTransitionBinding(out)
	return nil
}

func (v *CapacityNativeWorkerProfileTransitionContext) UnmarshalJSON(raw []byte) error {
	type wire CapacityNativeWorkerProfileTransitionContext
	var out wire
	if len(raw) == 0 || len(raw) > CapacityNativeWorkerMemberMaxContextBytes || decodeCapacityMarketJSON(raw, &out) != nil ||
		nativeProfileTransitionJSONFraming(raw, reflect.TypeOf(out)) != nil {
		return fmt.Errorf("bounded closed Native profile transition context required")
	}
	*v = CapacityNativeWorkerProfileTransitionContext(out)
	return nil
}

// Receive has the existing two-MiB transport bound, not the Context's 64 KiB.
// Every member (including false flags and an empty byte string) is required.
func (v *CapacityNativeWorkerProfileTransitionReceive) UnmarshalJSON(raw []byte) error {
	type wire CapacityNativeWorkerProfileTransitionReceive
	var out wire
	if len(raw) == 0 || len(raw) > CapacityNativeWorkerMemberMaxReceiveBytes || decodeCapacityMarketJSON(raw, &out) != nil ||
		nativeProfileTransitionJSONFraming(raw, reflect.TypeOf(out)) != nil || out.OriginalReturn == nil || len(out.OriginalReturn) > CapacityNativeWorkerMemberMaxOriginalBytes {
		return fmt.Errorf("bounded closed Native profile original required")
	}
	*v = CapacityNativeWorkerProfileTransitionReceive(out)
	return nil
}
