package model

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

var errNativeWorkloadEvictionPrivate = errors.New("private workload eviction carrier unavailable")

type capacityNativeWorkerWorkloadEvictionPermitState struct {
	mu      *sync.Mutex
	closed  *bool
	context *CapacityNativeWorkerWorkloadEvictionContext
	token   *[]byte
}

// Copies share one lifetime. This is a private serialization carrier, not an
// authority constructor: the Store must have atomically redeemed the one child
// right before constructing it. A JSON object cannot install a Store/runtime.
type CapacityNativeWorkerWorkloadEvictionPermit struct {
	state *capacityNativeWorkerWorkloadEvictionPermitState
}

func NewCapacityNativeWorkerWorkloadEvictionPermit(c CapacityNativeWorkerWorkloadEvictionContext, token string) (CapacityNativeWorkerWorkloadEvictionPermit, error) {
	var out CapacityNativeWorkerWorkloadEvictionPermit
	decoded, e := base64.RawURLEncoding.DecodeString(token)
	defer clear(decoded)
	if e != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token || c.Schema != CapacityNativeWorkerWorkloadEvictionContextSchema || c.PermitOrigin != CapacityNativeWorkerWorkloadZeroIdleOrigin || c.Actor.Capability != "destroy_native_worker_pod_placement" {
		return out, errNativeWorkloadEvictionPrivate
	}
	raw, e := json.Marshal(c)
	var own CapacityNativeWorkerWorkloadEvictionContext
	if e != nil || len(raw) > CapacityNativeWorkerMemberMaxContextBytes || json.Unmarshal(raw, &own) != nil {
		return out, errNativeWorkloadEvictionPrivate
	}
	ownedToken := []byte(token)
	out.state = &capacityNativeWorkerWorkloadEvictionPermitState{mu: new(sync.Mutex), closed: new(bool), context: &own, token: &ownedToken}
	return out, nil
}

func (v CapacityNativeWorkerWorkloadEvictionPermit) PublicContext() (CapacityNativeWorkerWorkloadEvictionContext, error) {
	var out CapacityNativeWorkerWorkloadEvictionContext
	if v.state == nil {
		return out, errNativeWorkloadEvictionPrivate
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	if *v.state.closed {
		return out, errNativeWorkloadEvictionPrivate
	}
	return *v.state.context, nil // all nested fields are values/strings; no maps or slices
}

func (v CapacityNativeWorkerWorkloadEvictionPermit) WritePrivateJSON(w io.Writer) error {
	if v.state == nil || w == nil {
		return errNativeWorkloadEvictionPrivate
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	if *v.state.closed {
		return errNativeWorkloadEvictionPrivate
	}
	type wire capacityNativeWorkerWorkloadEvictionPermitWire
	return json.NewEncoder(w).Encode(wire{
		Schema: CapacityNativeWorkerWorkloadEvictionPermitSchema, Context: *v.state.context,
		State: "redeemed", MutationPermitted: true, SettlementToken: string(*v.state.token),
	})
}

func (v CapacityNativeWorkerWorkloadEvictionPermit) Close() error {
	if v.state != nil {
		v.state.mu.Lock()
		defer v.state.mu.Unlock()
		*v.state.closed = true
		clear(*v.state.token)
		*v.state.token = nil
		*v.state.context = CapacityNativeWorkerWorkloadEvictionContext{}
	}
	return nil
}

func (CapacityNativeWorkerWorkloadEvictionPermit) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workload eviction permit]")
}
func (CapacityNativeWorkerWorkloadEvictionPermit) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkloadEvictionPrivate
}
func (capacityNativeWorkerWorkloadEvictionPermitState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workload eviction state]")
}
func (capacityNativeWorkerWorkloadEvictionPermitState) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkloadEvictionPrivate
}
func (capacityNativeWorkerWorkloadEvictionPermitWire) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workload eviction wire]")
}
func (capacityNativeWorkerWorkloadEvictionPermitWire) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkloadEvictionPrivate
}

func (CapacityNativeWorkerWorkloadEvictionReceive) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workload eviction original]")
}
func (CapacityNativeWorkerWorkloadEvictionReceive) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkloadEvictionPrivate
}
func (v CapacityNativeWorkerWorkloadEvictionReceive) PrivateJSON() ([]byte, error) {
	type wire CapacityNativeWorkerWorkloadEvictionReceive
	return json.Marshal(wire(v))
}

// Diagnostic formatting never contains private policy/owner contexts. Their
// normal JSON remains the explicit HTTPS wire expected by the typed protocol.
func (CapacityNativeWorkerWorkloadObserveContext) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[private Native workload context]")
}
func (CapacityNativeWorkerWorkloadEvictionContext) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[private Native workload context]")
}
func (CapacityNativeWorkerWorkloadObserveRead) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[private Native workload context]")
}
func (CapacityNativeWorkerWorkloadObservation) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[private Native workload context]")
}
func (CapacityNativeWorkerWorkloadEvictionRead) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[private Native workload context]")
}
