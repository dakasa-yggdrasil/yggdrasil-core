package model

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

var errNativeProfileTransitionPrivate = errors.New("private Native profile transition unavailable")

type capacityNativeProfileTransitionPermitWire struct {
	Schema            string                                       `json:"schema"`
	Context           CapacityNativeWorkerProfileTransitionContext `json:"context"`
	State             string                                       `json:"state"`
	MutationPermitted bool                                         `json:"mutation_permitted"`
	SettlementToken   string                                       `json:"settlement_token"`
}

type capacityNativeProfileTransitionPermitState struct {
	mu      *sync.Mutex
	closed  *bool
	context *CapacityNativeWorkerProfileTransitionContext
	token   *[]byte
}

// Copies share the same private lifetime. This serialization carrier cannot
// install a Store, satisfy its current proof, or mint a database send right.
type CapacityNativeWorkerProfileTransitionPermit struct {
	state *capacityNativeProfileTransitionPermitState
}

func NewCapacityNativeWorkerProfileTransitionPermit(c CapacityNativeWorkerProfileTransitionContext, token string) (CapacityNativeWorkerProfileTransitionPermit, error) {
	var out CapacityNativeWorkerProfileTransitionPermit
	raw, err := base64.RawURLEncoding.DecodeString(token)
	defer clear(raw)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != token ||
		c.Schema != CapacityNativeWorkerProfileTransitionContextSchema || c.PermitOrigin != CapacityNativeWorkerProfileTransitionOrigin ||
		c.Actor.Capability != "ensure_native_worker_pool" || c.TransitionID != c.Parent.TransitionID {
		return out, errNativeProfileTransitionPrivate
	}
	owned := []byte(token)
	out.state = &capacityNativeProfileTransitionPermitState{
		mu: new(sync.Mutex), closed: new(bool), context: &c, token: &owned,
	}
	return out, nil
}

func (v CapacityNativeWorkerProfileTransitionPermit) PublicContext() (CapacityNativeWorkerProfileTransitionContext, error) {
	if v.state == nil {
		return CapacityNativeWorkerProfileTransitionContext{}, errNativeProfileTransitionPrivate
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	if *v.state.closed {
		return CapacityNativeWorkerProfileTransitionContext{}, errNativeProfileTransitionPrivate
	}
	return *v.state.context, nil // all nested fields are values and strings
}

func (v CapacityNativeWorkerProfileTransitionPermit) WritePrivateJSON(w io.Writer) error {
	if v.state == nil || w == nil {
		return errNativeProfileTransitionPrivate
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	if *v.state.closed {
		return errNativeProfileTransitionPrivate
	}
	type wire capacityNativeProfileTransitionPermitWire
	return json.NewEncoder(w).Encode(wire{
		Schema:  CapacityNativeWorkerProfileTransitionPermitSchema,
		Context: *v.state.context, State: "redeemed", MutationPermitted: true,
		SettlementToken: string(*v.state.token),
	})
}

func (v CapacityNativeWorkerProfileTransitionPermit) Close() error {
	if v.state != nil {
		v.state.mu.Lock()
		defer v.state.mu.Unlock()
		*v.state.closed = true
		clear(*v.state.token)
		*v.state.token = nil
		*v.state.context = CapacityNativeWorkerProfileTransitionContext{}
	}
	return nil
}

func (CapacityNativeWorkerProfileTransitionPermit) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition permit]")
}
func (CapacityNativeWorkerProfileTransitionPermit) MarshalJSON() ([]byte, error) {
	return nil, errNativeProfileTransitionPrivate
}
func (capacityNativeProfileTransitionPermitState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition state]")
}
func (capacityNativeProfileTransitionPermitState) MarshalJSON() ([]byte, error) {
	return nil, errNativeProfileTransitionPrivate
}
func (capacityNativeProfileTransitionPermitWire) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition wire]")
}
func (capacityNativeProfileTransitionPermitWire) MarshalJSON() ([]byte, error) {
	return nil, errNativeProfileTransitionPrivate
}
func (CapacityNativeWorkerProfileTransitionReceive) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition original]")
}
func (CapacityNativeWorkerProfileTransitionReceive) MarshalJSON() ([]byte, error) {
	return nil, errNativeProfileTransitionPrivate
}
func (v CapacityNativeWorkerProfileTransitionReceive) PrivateJSON() ([]byte, error) {
	type wire CapacityNativeWorkerProfileTransitionReceive
	return json.Marshal(wire(v))
}
