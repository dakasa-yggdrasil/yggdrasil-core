package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
)

func nativeWorkerAdmittedRetirementPath(p string) bool {
	base := model.CapacityNativeWorkerAdmittedRetirementCallbackBase
	return p == strings.TrimSuffix(base, "/") || strings.HasPrefix(p, base)
}

// This fixed resource has no seed, target, reconcile, recovery or Abort route.
// The same authenticated machine principal is joined to the Source-written
// provider child; a read is always non-authorizing, including while issued.
func (s *Server) serveNativeWorkerAdmittedRetirementRequest(w http.ResponseWriter, r *http.Request, principal *capacityMutationPrincipal) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Yggdrasil-Source-Commit", capacity.CurrentGuestCoreSource())
	sdk := r.Header.Values(nativeWorkerAdapterSourceHeader)
	if principal == nil || principal.base.status != "active" || !time.Now().Before(principal.base.expiresAt) || len(r.Header.Values("Authorization")) != 1 || !principal.capabilities["destroy_native_worker"] || len(sdk) != 1 || !nativeWorkerAttemptSource.MatchString(sdk[0]) || r.TLS == nil || r.URL == nil || r.URL.RawPath != "" || r.URL.Opaque != "" || r.URL.ForceQuery || path.Clean(r.URL.Path) != r.URL.Path || !nativeWorkerAdmittedRetirementPath(r.URL.Path) {
		mutationHTTPError(w, repository.ErrCapacityMutationAuthorization)
		return
	}
	if s.nativeWorkerMembers == nil {
		mutationHTTPError(w, repository.ErrCapacityDisabled)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, model.CapacityNativeWorkerAdmittedRetirementCallbackBase)
	get := action == "read" && r.Method == http.MethodGet
	post := (action == "redeem" || action == "receive") && r.Method == http.MethodPost && r.URL.RawQuery == ""
	if !get && !post {
		mutationHTTPError(w, repository.ErrCapacityMutationAuthorization)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	limit := int64(model.CapacityNativeWorkerMemberMaxSelectorBytes)
	if get {
		limit = 0
	}
	if action == "receive" {
		limit = 2 << 20
	}
	raw, err := nativeMemberReadBody(r, limit)
	if err != nil {
		mutationHTTPError(w, repository.ErrCapacityConflict)
		return
	}
	defer clear(raw)
	var in model.CapacityNativeWorkerMemberSelectors
	var received model.CapacityNativeWorkerAdmittedRetirementReceive
	if get {
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil || len(q) != 2 || len(q["binding_name"]) != 1 || len(q["permit_id"]) != 1 || q.Encode() != r.URL.RawQuery {
			mutationHTTPError(w, repository.ErrCapacityConflict)
			return
		}
		in = model.CapacityNativeWorkerMemberSelectors{BindingName: q.Get("binding_name"), PermitID: q.Get("permit_id")}
	} else if action == "receive" {
		// Explicit wire alias avoids ordinary redacted JSON serialization.
		fields, e := capacity.NativeCanonicalObject(raw, map[string]bool{"schema": true, "binding_name": true, "permit_id": true, "settlement_token": true, "original_return": true, "capture_complete": true, "error_class": true})
		if e != nil || len(fields) != 7 || capacity.DecodeNativeCapacity(json.RawMessage(raw), &received) != nil || received.Schema != model.CapacityNativeWorkerAdmittedRetirementReceiveSchema || len(received.OriginalReturn) > 1<<20 || !nativeProbeResourceToken(received.SettlementToken) {
			mutationHTTPError(w, repository.ErrCapacityConflict)
			return
		}
		for _, value := range fields {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				mutationHTTPError(w, repository.ErrCapacityConflict)
				return
			}
		}
		canonicalBody, e := json.Marshal(received.OriginalReturn)
		if e != nil || !bytes.Equal(bytes.TrimSpace(fields["original_return"]), canonicalBody) {
			mutationHTTPError(w, repository.ErrCapacityConflict)
			return
		}
		defer clear(received.OriginalReturn)
		in = model.CapacityNativeWorkerMemberSelectors{BindingName: received.BindingName, PermitID: received.PermitID}
	} else if capacity.DecodeNativeCapacity(json.RawMessage(raw), &in) != nil {
		mutationHTTPError(w, repository.ErrCapacityConflict)
		return
	}
	if !nativeMemberCanonicalUUID(in.PermitID) || in.BindingName == "" || len(in.BindingName) > 256 || ctx.Err() != nil {
		mutationHTTPError(w, repository.ErrCapacityConflict)
		return
	}
	caller, err := s.nativeWorkerMembers.ResolveAdmittedRetirementCaller(ctx, in, principal.instanceID, sdk[0], principal.capabilities)
	if err != nil {
		mutationHTTPError(w, err)
		return
	}
	var output []byte
	switch action {
	case "read":
		out, e := s.nativeWorkerMembers.ReadAdmittedRetirement(ctx, in, caller)
		if e != nil || out.Redeemable || out.MutationPermitted || out.Context.CoreSourceCommit != capacity.CurrentGuestCoreSource() {
			mutationHTTPError(w, repository.ErrCapacityMutationAuthorization)
			return
		}
		output, err = json.Marshal(out)
	case "redeem":
		out, e := s.nativeWorkerMembers.RedeemAdmittedRetirement(ctx, in, caller)
		if e != nil {
			mutationHTTPError(w, e)
			return
		}
		defer out.Close()
		var b bytes.Buffer
		err = out.WritePrivateJSON(&b)
		output = b.Bytes()
	case "receive":
		if err = s.nativeWorkerMembers.ReceiveAdmittedRetirement(ctx, received, caller); err != nil {
			mutationHTTPError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	defer clear(output)
	if err != nil || len(output) > model.CapacityNativeWorkerMemberMaxContextBytes+1024 || ctx.Err() != nil {
		mutationHTTPError(w, repository.ErrCapacityConflict)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(output)
}
