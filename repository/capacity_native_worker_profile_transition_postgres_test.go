package repository

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Actual PostgreSQL storage and the Store journal encoder are exercised here.
// Synthetic values are codec evidence, never a protected authority or grant.
func TestNativeProfileTransitionPostgresJSONBRetainsBindingAndContextSemantics(t *testing.T) {
	db := nativeAttemptDatabase(t)
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(t.Context(), "CREATE TEMP TABLE profile_transition_codec (binding jsonb NOT NULL, context jsonb NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	binding := model.CapacityNativeWorkerProfileTransitionBinding{
		Mode:   model.CapacityNativeWorkerProfileTransitionMode,
		Reader: model.CapacityNativeWorkerProfileTransitionReader{BindingName: "profile-read", SourceCommit: strings.Repeat("a", 40), ScopeSHA256: strings.Repeat("b", 64), MaxAgeSeconds: 30},
		Writer: model.CapacityNativeWorkerProfileTransitionWriter{BindingName: "profile-write", PrincipalID: "separate-writer", SourceCommit: strings.Repeat("a", 40), ScopeSHA256: strings.Repeat("c", 64), MaxPermitSeconds: 30},
	}
	c := model.CapacityNativeWorkerProfileTransitionContext{
		Schema:       model.CapacityNativeWorkerProfileTransitionContextSchema,
		PermitOrigin: model.CapacityNativeWorkerProfileTransitionOrigin,
		TransitionID: "11111111-1111-4111-8111-111111111111",
		PermitID:     "22222222-2222-4222-8222-222222222222",
		Phase:        "empty", FromProfile: "aws", ToProfile: "hcloud", NotAfter: now.Add(time.Second),
	}
	c.Actor.Capability = "ensure_native_worker_pool"
	c.Parent.Schema = model.CapacityNativeWorkerProfileTransitionParentSchema
	c.Parent.TransitionID = c.TransitionID
	c.Parent.OriginalPrepare.LeaseExpiresAt = now.Add(-time.Hour)
	c.Parent.ControllerClaim.LeaseExpiresAt = now.Add(2 * time.Second)
	originalBinding, err := nativeMemberRecordBytes(binding)
	if err != nil {
		t.Fatal(err)
	}
	originalContext, err := nativeMemberRecordBytes(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(t.Context(), "INSERT INTO profile_transition_codec(binding,context) VALUES($1::jsonb,$2::jsonb)", string(originalBinding), string(originalContext)); err != nil {
		t.Fatal(err)
	}
	var storedBinding, storedContext []byte
	if err = conn.QueryRowContext(t.Context(), "SELECT binding::text,context::text FROM profile_transition_codec").Scan(&storedBinding, &storedContext); err != nil {
		t.Fatal(err)
	}
	var gotBinding model.CapacityNativeWorkerProfileTransitionBinding
	var gotContext model.CapacityNativeWorkerProfileTransitionContext
	if err = json.Unmarshal(storedBinding, &gotBinding); err != nil || !reflect.DeepEqual(binding, gotBinding) {
		t.Fatal("JSONB binding order changed semantics", err)
	}
	if err = json.Unmarshal(storedContext, &gotContext); err != nil || !reflect.DeepEqual(c, gotContext) {
		t.Fatal("JSONB context order changed semantics", err)
	}
	var mapBinding, mapContext map[string]any
	if json.Unmarshal(originalBinding, &mapBinding) != nil || json.Unmarshal(originalContext, &mapContext) != nil {
		t.Fatal("map-backed journal prerequisite")
	}
	mapBindingBytes, err := nativeMemberRecordBytes(mapBinding)
	if err != nil {
		t.Fatal(err)
	}
	mapContextBytes, err := nativeMemberRecordBytes(mapContext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(mapBindingBytes, originalBinding) || bytes.Equal(mapContextBytes, originalContext) {
		t.Fatal("fixture failed to exercise actual reordered map members")
	}
	if json.Unmarshal(mapBindingBytes, &gotBinding) != nil || !reflect.DeepEqual(binding, gotBinding) ||
		json.Unmarshal(mapContextBytes, &gotContext) != nil || !reflect.DeepEqual(c, gotContext) {
		t.Fatal("map-backed encoder changed typed journal semantics")
	}
	// The raw annotation stays a STRING, never an object to normalize in JSONB.
	annotation := "{ \"schema\":\"native_worker_pool_registry_v1\", \"registrations\":[], \"current_profile\":\"aws\" }"
	var retained string
	if err = conn.QueryRowContext(t.Context(), "SELECT ($1::jsonb)->>'raw'", string(mustNativeProfileRecordJSON(t, map[string]string{"raw": annotation}))).Scan(&retained); err != nil || retained != annotation {
		t.Fatal("JSONB changed raw annotation string", err)
	}
	if _, err = conn.ExecContext(t.Context(), "UPDATE profile_transition_codec SET context=jsonb_set(context,'{not_after}',to_jsonb($1::text))", now.Add(time.Second).Format("2006-01-02T15:04:05-07:00")); err != nil {
		t.Fatal(err)
	}
	if err = conn.QueryRowContext(t.Context(), "SELECT context::text FROM profile_transition_codec").Scan(&storedContext); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(storedContext, &gotContext) == nil {
		t.Fatal("JSONB ordering compatibility relaxed canonical UTC")
	}
}

func mustNativeProfileRecordJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := nativeMemberRecordBytes(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
