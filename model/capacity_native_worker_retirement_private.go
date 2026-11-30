package model

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

var errNativeAdmittedRetirementPrivate = errors.New("private admitted retirement carrier unavailable")

type capacityNativeWorkerAdmittedRetirementPermitWire struct {
	Schema            string                                        `json:"schema"`
	Context           CapacityNativeWorkerAdmittedRetirementContext `json:"context"`
	State             string                                        `json:"state"`
	MutationPermitted bool                                          `json:"mutation_permitted"`
	SettlementToken   string                                        `json:"settlement_token"`
}

type capacityNativeWorkerAdmittedRetirementPermitState struct {
	mu      *sync.Mutex
	closed  *bool
	context *CapacityNativeWorkerAdmittedRetirementContext
	token   *[]byte
}

// Copies share one lifetime. This is a private serialization carrier, not an
// authority constructor: the Store must have atomically redeemed the one child
// right before constructing it. A JSON object cannot install a Store/runtime.
type CapacityNativeWorkerAdmittedRetirementPermit struct {
	state *capacityNativeWorkerAdmittedRetirementPermitState
}

func NewCapacityNativeWorkerAdmittedRetirementPermit(c CapacityNativeWorkerAdmittedRetirementContext, token string) (CapacityNativeWorkerAdmittedRetirementPermit, error) {
	var out CapacityNativeWorkerAdmittedRetirementPermit
	decoded, e := base64.RawURLEncoding.DecodeString(token)
	defer clear(decoded)
	if e != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token || c.Schema != CapacityNativeWorkerAdmittedRetirementContextSchema || c.PermitOrigin != CapacityNativeWorkerAdmittedRetirementOrigin || c.Actor.Capability != "destroy_native_worker" {
		return out, errNativeAdmittedRetirementPrivate
	}
	raw, e := json.Marshal(c)
	var own CapacityNativeWorkerAdmittedRetirementContext
	if e != nil || len(raw) > CapacityNativeWorkerMemberMaxContextBytes || json.Unmarshal(raw, &own) != nil {
		return out, errNativeAdmittedRetirementPrivate
	}
	ownedToken := []byte(token)
	out.state = &capacityNativeWorkerAdmittedRetirementPermitState{mu: new(sync.Mutex), closed: new(bool), context: &own, token: &ownedToken}
	return out, nil
}

func (v CapacityNativeWorkerAdmittedRetirementPermit) PublicContext() (CapacityNativeWorkerAdmittedRetirementContext, error) {
	var out CapacityNativeWorkerAdmittedRetirementContext
	if v.state == nil {
		return out, errNativeAdmittedRetirementPrivate
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	if *v.state.closed {
		return out, errNativeAdmittedRetirementPrivate
	}
	return *v.state.context, nil // all nested fields are values/strings; no maps or slices
}

func (v CapacityNativeWorkerAdmittedRetirementPermit) WritePrivateJSON(w io.Writer) error {
	if v.state == nil || w == nil {
		return errNativeAdmittedRetirementPrivate
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	if *v.state.closed {
		return errNativeAdmittedRetirementPrivate
	}
	type wire capacityNativeWorkerAdmittedRetirementPermitWire
	return json.NewEncoder(w).Encode(wire{
		Schema: CapacityNativeWorkerAdmittedRetirementPermitSchema, Context: *v.state.context,
		State: "redeemed", MutationPermitted: true, SettlementToken: string(*v.state.token),
	})
}

func (v CapacityNativeWorkerAdmittedRetirementPermit) Close() error {
	if v.state != nil {
		v.state.mu.Lock()
		defer v.state.mu.Unlock()
		*v.state.closed = true
		clear(*v.state.token)
		*v.state.token = nil
		*v.state.context = CapacityNativeWorkerAdmittedRetirementContext{}
	}
	return nil
}

func (CapacityNativeWorkerAdmittedRetirementPermit) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private admitted retirement permit]")
}
func (CapacityNativeWorkerAdmittedRetirementPermit) MarshalJSON() ([]byte, error) {
	return nil, errNativeAdmittedRetirementPrivate
}
func (capacityNativeWorkerAdmittedRetirementPermitState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private admitted retirement state]")
}
func (capacityNativeWorkerAdmittedRetirementPermitState) MarshalJSON() ([]byte, error) {
	return nil, errNativeAdmittedRetirementPrivate
}
func (capacityNativeWorkerAdmittedRetirementPermitWire) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private admitted retirement wire]")
}
func (capacityNativeWorkerAdmittedRetirementPermitWire) MarshalJSON() ([]byte, error) {
	return nil, errNativeAdmittedRetirementPrivate
}

func (CapacityNativeWorkerAdmittedRetirementReceive) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private admitted retirement original]")
}
func (CapacityNativeWorkerAdmittedRetirementReceive) MarshalJSON() ([]byte, error) {
	return nil, errNativeAdmittedRetirementPrivate
}
func (v CapacityNativeWorkerAdmittedRetirementReceive) PrivateJSON() ([]byte, error) {
	type wire CapacityNativeWorkerAdmittedRetirementReceive
	return json.Marshal(wire(v))
}
