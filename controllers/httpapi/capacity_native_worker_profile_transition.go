package httpapi

import (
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
	"github.com/google/uuid"
)

func nativeWorkerProfileTransitionPath(p string) bool {
	base := model.CapacityNativeWorkerProfileTransitionCallbackBase
	return p == strings.TrimSuffix(base, "/") || strings.HasPrefix(p, base)
}

// Protected process composition only. The fixed main-server bearer surface
// remains distinct from the independent Member mTLS listeners and their roles.
func WithNativeWorkerProfileTransitionStore(store *repository.CapacityNativeWorkerProfileTransitionStore) ServerOption {
	return func(s *Server) { s.nativeWorkerProfileTransitions = store }
}

func (s *Server) nativeProfileWorkers(workers repository.CapacityNativeWorkerStore) (repository.CapacityNativeWorkerStore, error) {
	if s.nativeWorkerProfileTransitions == nil {
		return workers, nil
	}
	return workers.WithProfileTransitions(s.nativeWorkerProfileTransitions)
}

func (s *Server) serveNativeWorkerProfileTransition(w http.ResponseWriter, r *http.Request, principal *capacityMutationPrincipal) {
	w.Header().Set("Cache-Control", "no-store")
	source := capacity.CurrentGuestCoreSource()
	w.Header().Set("X-Yggdrasil-Source-Commit", source)
	if principal == nil || len(r.Header.Values("Authorization")) != 1 || principal.base.status != "active" ||
		!time.Now().Before(principal.base.expiresAt) || s.nativeWorkerProfileTransitions == nil {
		writeProblemJSON(w, http.StatusUnauthorized, "capacity.native_profile_unauthorized", "an active exact Native profile credential is required")
		return
	}
	adapterSource, ok := nativeWorkerPhaseAdapterSource(r)
	if !ok || !nativeWorkerAttemptSource.MatchString(source) || r.TLS == nil ||
		path.Clean(r.URL.Path) != r.URL.Path || r.URL.RawPath != "" || !nativeWorkerProfileTransitionPath(r.URL.Path) {
		mutationHTTPError(w, repository.ErrCapacityMutationAuthorization)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, model.CapacityNativeWorkerProfileTransitionCallbackBase), "/")
	if len(parts) < 1 || len(parts) > 2 {
		mutationHTTPError(w, repository.ErrCapacityConflict)
		return
	}
	id, err := uuid.Parse(parts[0])
	if err != nil || id == uuid.Nil || id.String() != parts[0] {
		mutationHTTPError(w, repository.ErrCapacityConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var selectors model.CapacityNativeWorkerMemberSelectors
	var original model.CapacityNativeWorkerProfileTransitionReceive
	operation := "read"
	if len(parts) == 1 && r.Method == http.MethodGet {
		var query url.Values
		query, err = url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 1 || len(query["binding_name"]) != 1 || query.Encode() != r.URL.RawQuery {
			mutationHTTPError(w, repository.ErrCapacityConflict)
			return
		}
		selectors = model.CapacityNativeWorkerMemberSelectors{BindingName: query.Get("binding_name"), PermitID: id.String()}
	} else if len(parts) == 2 && r.Method == http.MethodPost && r.URL.RawQuery == "" && (parts[1] == "redeem" || parts[1] == "receive") {
		operation = parts[1]
		limit := int64(4096)
		if operation == "receive" {
			limit = model.CapacityNativeWorkerMemberMaxReceiveBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		raw, readErr := readNativeWorkerNetworkBody(ctx, r.Body)
		defer clear(raw)
		if readErr != nil {
			mutationHTTPError(w, repository.ErrCapacityConflict)
			return
		}
		if operation == "receive" {
			err = json.Unmarshal(raw, &original)
			selectors = model.CapacityNativeWorkerMemberSelectors{BindingName: original.BindingName, PermitID: original.PermitID}
		} else {
			selectors, err = decodeNativeProfileRedeem(raw, id)
		}
		if err != nil || selectors.PermitID != id.String() {
			mutationHTTPError(w, repository.ErrCapacityConflict)
			return
		}
	} else {
		mutationHTTPError(w, repository.ErrCapacityMutationAuthorization)
		return
	}
	caller, err := s.nativeWorkerProfileTransitions.ResolveMachineCaller(principal.base.principalID, principal.instanceID, adapterSource, selectors.BindingName, principal.capabilities)
	if err != nil {
		mutationHTTPError(w, err)
		return
	}
	switch operation {
	case "read":
		out, err := s.nativeWorkerProfileTransitions.Read(ctx, selectors, caller)
		if err != nil {
			mutationHTTPError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	case "redeem":
		grant, err := s.nativeWorkerProfileTransitions.Redeem(ctx, selectors, caller)
		if err != nil {
			_ = grant.Close()
			mutationHTTPError(w, err)
			return
		}
		defer grant.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = grant.WritePrivateJSON(w)
	case "receive":
		if err := s.nativeWorkerProfileTransitions.Receive(ctx, original, caller); err != nil {
			mutationHTTPError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// SDK V3 sends only binding_name; the immutable permit selector is the fixed
// canonical route UUID. The internal two-field Go selector is never the body.
func decodeNativeProfileRedeem(raw []byte, id uuid.UUID) (model.CapacityNativeWorkerMemberSelectors, error) {
	var body struct {
		BindingName string `json:"binding_name"`
	}
	if id == uuid.Nil || model.DecodeNativeWorkerProfileTransitionPrivateJSON(raw, &body) != nil || body.BindingName == "" {
		return model.CapacityNativeWorkerMemberSelectors{}, repository.ErrCapacityConflict
	}
	return model.CapacityNativeWorkerMemberSelectors{BindingName: body.BindingName, PermitID: id.String()}, nil
}
