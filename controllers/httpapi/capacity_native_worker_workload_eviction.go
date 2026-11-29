package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// This optional protected binding reuses the corresponding Member role's TLS,
// Source, scope and receiving lifetime. It introduces no unauthenticated route
// or controller operation; JSON selectors cannot install it.
type NativeWorkerWorkloadListenerBinding struct {
	BindingName string
	Backend     NativeWorkerWorkloadCallbacks
}

type NativeWorkerWorkloadCallbacks interface {
	ReadRequest(context.Context, model.CapacityNativeWorkerWorkloadObserveSelectors) (model.CapacityNativeWorkerWorkloadObserveRead, error)
	Read(context.Context, model.CapacityNativeWorkerWorkloadEvictionSelectors) (model.CapacityNativeWorkerWorkloadEvictionRead, error)
	Redeem(context.Context, model.CapacityNativeWorkerWorkloadEvictionSelectors) (model.CapacityNativeWorkerWorkloadEvictionPermit, error)
	Receive(context.Context, model.CapacityNativeWorkerWorkloadEvictionReceive) error
}

func (s *nativeMemberListenerState) workloadEndpoint(e model.CapacityNativeWorkerMemberEndpoint) bool {
	return s.config.Workload != nil && e.BindingName == s.config.Workload.BindingName && e.SourceCommit == s.config.Transport.SDKSourceCommit && e.ScopeSHA256 == s.config.Transport.SDKScopeSHA256
}
func (s *nativeMemberListenerState) workloadContext(c model.CapacityNativeWorkerWorkloadEvictionContext, in model.CapacityNativeWorkerWorkloadEvictionSelectors) bool {
	if c.PermitID != in.PermitID || c.CoreSourceCommit != s.config.Transport.CoreSourceCommit || capacity.NativeWorkerWorkloadEvictionContextValid(c, time.Now().UTC(), false) != nil {
		return false
	}
	if s.config.Role == "kube_member_writer" {
		return s.workloadEndpoint(c.Actor)
	}
	return s.config.Role == "kube_member_reader" && s.workloadEndpoint(c.Observer)
}

// Called only after the shared listener has authenticated mTLS, exact SDK
// framing and URI encoding, and entered its joined receiving lifetime.
func (s *nativeMemberListenerState) handleWorkload(w http.ResponseWriter, r *http.Request) {
	cfg := s.config.Workload
	if cfg == nil || s.config.Role != "kube_member_reader" && s.config.Role != "kube_member_writer" {
		s.refuse(w, http.StatusNotFound)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, model.CapacityNativeWorkerWorkloadEvictionCallbackBase)
	get := r.Method == http.MethodGet && action == "read"
	post := r.Method == http.MethodPost && (action == "redeem" || action == "receive") && s.config.Role == "kube_member_writer"
	if !get && !post || post && r.URL.RawQuery != "" {
		s.refuse(w, http.StatusNotFound)
		return
	}
	limit := int64(model.CapacityNativeWorkerMemberMaxReceiveBytes)
	if get {
		limit = 0
	} else if action == "redeem" {
		limit = model.CapacityNativeWorkerMemberMaxSelectorBytes
	}
	raw, err := nativeMemberReadBody(r, limit)
	if err != nil {
		s.refuse(w, http.StatusBadRequest)
		return
	}
	defer clear(raw)
	var in model.CapacityNativeWorkerWorkloadEvictionSelectors
	var original model.CapacityNativeWorkerWorkloadEvictionReceive
	var output []byte
	if get {
		q, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil || len(q) != 2 || len(q["binding_name"]) != 1 || q.Get("binding_name") != cfg.BindingName || q.Encode() != r.URL.RawQuery {
			s.refuse(w, http.StatusBadRequest)
			return
		}
		if len(q["request_id"]) == 1 && s.config.Role == "kube_member_reader" && nativeMemberCanonicalUUID(q.Get("request_id")) {
			request := model.CapacityNativeWorkerWorkloadObserveSelectors{BindingName: cfg.BindingName, RequestID: q.Get("request_id")}
			out, e := cfg.Backend.ReadRequest(r.Context(), request)
			if e != nil || out.Schema != model.CapacityNativeWorkerWorkloadObserveReadSchema || out.BindingName != cfg.BindingName || out.Context.RequestID != request.RequestID || out.Context.CoreSourceCommit != s.config.Transport.CoreSourceCommit || !s.workloadEndpoint(out.Context.Observer) || capacity.NativeWorkerWorkloadObserveContextValid(out.Context, time.Now().UTC(), false) != nil || out.Redeemable || out.MutationPermitted || out.AuthorityProtocol != model.CapacityNativeWorkerVerifiedWorkloadProtocol {
				s.refuse(w, http.StatusServiceUnavailable)
				return
			}
			output, err = json.Marshal(out)
		} else if len(q["permit_id"]) == 1 && nativeMemberCanonicalUUID(q.Get("permit_id")) {
			in = model.CapacityNativeWorkerWorkloadEvictionSelectors{BindingName: cfg.BindingName, PermitID: q.Get("permit_id")}
			out, e := cfg.Backend.Read(r.Context(), in)
			if e != nil || out.Schema != model.CapacityNativeWorkerWorkloadEvictionReadSchema || out.BindingName != cfg.BindingName || out.Redeemable || out.MutationPermitted || out.ApprovalBindingSHA256 != s.config.ApprovedRevisionBindingSHA256 || !s.workloadContext(out.Context, in) {
				s.refuse(w, http.StatusServiceUnavailable)
				return
			}
			output, err = json.Marshal(out)
		} else {
			s.refuse(w, http.StatusBadRequest)
			return
		}
	} else {
		if action == "receive" {
			allowed := map[string]bool{"schema": true, "binding_name": true, "permit_id": true, "settlement_token": true, "http_status": true, "request_id": true, "original_return": true, "capture_complete": true, "transport_completed": true, "completed_at": true, "error_class": true}
			fields, e := capacity.NativeCanonicalObject(raw, allowed)
			nonnull := true
			for key, value := range fields {
				if key != "original_return" && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
					nonnull = false
				}
			}
			if e != nil || len(fields) != len(allowed) || !nonnull || capacity.DecodeNativeProbeResourceJSON(raw, &original) != nil || original.Schema != model.CapacityNativeWorkerWorkloadEvictionReceiveSchema || !nativeProbeResourceToken(original.SettlementToken) || len(original.OriginalReturn) > model.CapacityNativeWorkerMemberMaxOriginalBytes {
				s.refuse(w, http.StatusBadRequest)
				return
			}
			defer clear(original.OriginalReturn)
			in = model.CapacityNativeWorkerWorkloadEvictionSelectors{BindingName: original.BindingName, PermitID: original.PermitID}
		} else {
			in, err = capacity.DecodeNativeWorkerWorkloadEvictionSelectors(raw)
			if err != nil {
				s.refuse(w, http.StatusBadRequest)
				return
			}
		}
		if in.BindingName != cfg.BindingName || !nativeMemberCanonicalUUID(in.PermitID) || r.Context().Err() != nil {
			s.refuse(w, http.StatusBadRequest)
			return
		}
		if action == "receive" {
			if cfg.Backend.Receive(r.Context(), original) != nil {
				s.refuse(w, http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		permit, e := cfg.Backend.Redeem(r.Context(), in)
		if e != nil {
			permit.Close()
			s.refuse(w, http.StatusServiceUnavailable)
			return
		}
		defer permit.Close()
		c, eContext := permit.PublicContext()
		if eContext != nil || !s.workloadContext(c, in) {
			s.refuse(w, http.StatusServiceUnavailable)
			return
		}
		var buf bytes.Buffer
		err = permit.WritePrivateJSON(&buf)
		output = buf.Bytes()
	}
	defer clear(output)
	if err != nil || len(output) > model.CapacityNativeWorkerMemberRevisionReadMaxBytes || r.Context().Err() != nil {
		s.refuse(w, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(output)
}
