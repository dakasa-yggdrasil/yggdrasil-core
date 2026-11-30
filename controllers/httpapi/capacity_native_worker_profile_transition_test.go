package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func TestNativeProfileCallbackNeverFallsThroughOrReadsBeforeAuthentication(t *testing.T) {
	token := "ci-only-profile-callback-bearer"
	s := &Server{capacityMutationPrincipals: capacityMutationTestPrincipal(t, token, uuid.NewString())}
	h := s.requireAuthenticatedConsoleAPIs(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("fixed profile callback escaped into a human or generic route")
	}))
	base := model.CapacityNativeWorkerProfileTransitionCallbackBase
	for _, tc := range []struct{ name, method, suffix, credential string }{
		{"anonymous-read", http.MethodGet, uuid.NewString() + "?binding_name=profile", ""},
		{"human-cookie", http.MethodPost, uuid.NewString() + "/redeem", "human-session"},
		{"ordinary-machine-without-profile-backend", http.MethodPost, uuid.NewString() + "/redeem", token},
		{"late-original-without-backend", http.MethodPost, uuid.NewString() + "/receive", token},
		{"missing-id", http.MethodPost, "receive", token},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://core.example"+base+tc.suffix, nil)
			r.Body = nativePhaseUnreadableBody{t}
			r.AddCookie(&http.Cookie{Name: authSessionCookieName(), Value: "human-cookie"})
			if tc.credential != "" {
				r.Header.Set("Authorization", "Bearer "+tc.credential)
			}
			r.Header.Set(nativeWorkerAdapterSourceHeader, strings.Repeat("e", 40))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), token) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("uninstalled callback was not closed before body/console", w.Code)
			}
		})
	}
	s.capacityMutationPrincipals[0].base.expiresAt = time.Now().Add(-time.Second)
	r := httptest.NewRequest(http.MethodPost, "https://core.example"+base+uuid.NewString()+"/receive", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Body = nativePhaseUnreadableBody{t}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("expired callback credential reached body", w.Code)
	}
}

func TestNativeProfileCallbackRedeemOneFieldAndReceiveTenFieldsOverHTTP(t *testing.T) {
	id := uuid.New()
	// Actual in-runner HTTP/EOF/Close and the SAME production framing
	// functions used by the authenticated handler. This tests framing only,
	// never supplies a repository grant or substitutes for authentication.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		raw, err := readNativeWorkerNetworkBody(r.Context(), r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/redeem" {
			selectors, err := decodeNativeProfileRedeem(raw, id)
			if err != nil || selectors.PermitID != id.String() || selectors.BindingName != "profile" {
				w.WriteHeader(400)
				return
			}
		} else {
			var original model.CapacityNativeWorkerProfileTransitionReceive
			if json.Unmarshal(raw, &original) != nil {
				w.WriteHeader(400)
				return
			}
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"/redeem", `{"binding_name":"profile"}`, 204},
		{"/redeem", `{"binding_name":"profile","permit_id":"` + id.String() + `"}`, 400},
		{"/redeem", `{"binding_name":null}`, 400},
		{"/redeem", `{"binding_name":"profile","binding_name":"profile"}`, 400},
		{"/redeem", `{"binding\u005fname":"profile"}`, 400},
		{"/receive", `{"schema":"native_worker_profile_transition_receive_v1","binding_name":"profile","permit_id":"` + id.String() + `","settlement_token":"fixture","http_status":0,"original_return":"","capture_complete":false,"transport_completed":false,"error_class":"request_not_sent","completed_at":"2026-01-01T00:00:00Z"}`, 204},
		{"/receive", `{"schema":"native_worker_profile_transition_receive_v1","binding_name":"profile","permit_id":"` + id.String() + `","settlement_token":"fixture","http_status":0,"original_return":"","capture_complete":null,"transport_completed":false,"error_class":"request_not_sent","completed_at":"2026-01-01T00:00:00Z"}`, 400},
		{"/receive", `{"schema":"native_worker_profile_transition_receive_v1","binding_name":"profile","permit_id":"` + id.String() + `","settlement_token":"fixture","http_status":0,"original_return":"","transport_completed":false,"error_class":"request_not_sent","completed_at":"2026-01-01T00:00:00Z"}`, 400},
	} {
		response, err := client.Post(server.URL+tc.path, "application/json", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if err = response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != tc.status {
			t.Fatal("actual HTTP framing", tc.path, response.StatusCode, tc.status)
		}
	}
}
