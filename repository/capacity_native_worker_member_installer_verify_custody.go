package repository

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

const (
	nativeMemberCustodyIndexSchema        = "native_placement_custody_index_v1"
	nativeMemberCustodyReplySchema        = "native_placement_custody_reply_v1"
	nativeMemberCustodyDomain             = "native-placement-custody-v1\x00"
	nativeMemberCustodyMaxDescriptorBytes = 64 << 10
	nativeMemberCustodyMaxIndexBytes      = 256 << 10
	nativeMemberCustodyMaxOriginalBytes   = 256 << 10
	nativeMemberCustodyMaxTotalBytes      = 8 << 20
	nativeMemberCustodyMaxReplyBytes      = 12 << 20
	nativeMemberCustodyMaxOriginals       = 128
	nativeMemberCustodyMaxAge             = 30 * time.Second
)

// Field order is the frozen typed-JSON ABI, not the order received over JSON.
// These private carriers never grant authority or claim installation/coverage.
type nativeMemberCustodyProjection struct {
	Objects           []model.CapacityNativeWorkerFenceObject      `json:"objects"`
	Enforcement       []model.CapacityNativeWorkerFenceEnforcement `json:"enforcement"`
	LegacyControllers []model.CapacityNativeWorkerLegacyController `json:"legacy_controllers"`
	ObservedAt        time.Time                                    `json:"observed_at"`
}

type nativeMemberCustodyIndex struct {
	Schema           string                            `json:"schema"`
	DescriptorSHA256 string                            `json:"descriptor_sha256"`
	ContextSHA256    string                            `json:"context_sha256"`
	Epoch            int64                             `json:"epoch"`
	ScopeSHA256      string                            `json:"scope_sha256"`
	ProjectionSHA256 string                            `json:"projection_sha256"`
	ObservedAt       time.Time                         `json:"observed_at"`
	ValidUntil       time.Time                         `json:"valid_until"`
	Originals        []nativeMemberCustodyManifestItem `json:"originals"`
}

type nativeMemberCustodyManifestItem struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	BackendID string `json:"backend_id"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
}

type nativeMemberCustodyOriginal struct {
	ID          string `json:"id"`
	BytesB64URL string `json:"bytes_b64url"`
}

type nativeMemberCustodyReply struct {
	Schema     string                        `json:"schema"`
	Index      nativeMemberCustodyIndex      `json:"index"`
	Signature  string                        `json:"signature"`
	Projection nativeMemberCustodyProjection `json:"projection"`
	Originals  []nativeMemberCustodyOriginal `json:"originals"`
}

// Supplied only by the future protected caller, never inferred from the reply.
// PublicKey is canonical raw-base64url Ed25519 public key material, not []byte's
// automatic standard-base64 JSON encoding. Now must come from a trusted clock.
type nativeMemberCustodyExpected struct {
	DescriptorSHA256, ContextSHA256, ScopeSHA256, ProjectionSHA256 string
	Epoch                                                          int64
	PublicKey                                                      string
	Now                                                            time.Time
	MaxAge                                                         time.Duration
}

func nativeMemberCustodyRedacted() ([]byte, error) {
	return []byte(`{"private_native_placement_custody":"redacted"}`), nil
}

func (nativeMemberCustodyProjection) String() string     { return "[private Native custody projection]" }
func (v nativeMemberCustodyProjection) GoString() string { return v.String() }
func (nativeMemberCustodyProjection) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberCustodyIndex) String() string     { return "[private Native custody index]" }
func (v nativeMemberCustodyIndex) GoString() string { return v.String() }
func (nativeMemberCustodyIndex) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberCustodyManifestItem) String() string {
	return "[private Native custody manifest item]"
}
func (v nativeMemberCustodyManifestItem) GoString() string { return v.String() }
func (nativeMemberCustodyManifestItem) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberCustodyOriginal) String() string     { return "[private Native custody original]" }
func (v nativeMemberCustodyOriginal) GoString() string { return v.String() }
func (nativeMemberCustodyOriginal) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberCustodyReply) String() string     { return "[private Native custody reply]" }
func (v nativeMemberCustodyReply) GoString() string { return v.String() }
func (nativeMemberCustodyReply) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberCustodyExpected) String() string     { return "[private Native custody expectations]" }
func (v nativeMemberCustodyExpected) GoString() string { return v.String() }
func (nativeMemberCustodyExpected) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}

// Only explicitly private marshaling bypasses redaction. Manifest/original
// aliases are local to these methods so their ordinary JSON stays redacted.
func (v nativeMemberCustodyProjection) MarshalPrivateJSON() ([]byte, error) {
	type wire nativeMemberCustodyProjection
	return json.Marshal(wire(v))
}
func (v nativeMemberCustodyIndex) MarshalPrivateJSON() ([]byte, error) {
	type manifest nativeMemberCustodyManifestItem
	w := struct {
		Schema           string     `json:"schema"`
		DescriptorSHA256 string     `json:"descriptor_sha256"`
		ContextSHA256    string     `json:"context_sha256"`
		Epoch            int64      `json:"epoch"`
		ScopeSHA256      string     `json:"scope_sha256"`
		ProjectionSHA256 string     `json:"projection_sha256"`
		ObservedAt       time.Time  `json:"observed_at"`
		ValidUntil       time.Time  `json:"valid_until"`
		Originals        []manifest `json:"originals"`
	}{v.Schema, v.DescriptorSHA256, v.ContextSHA256, v.Epoch, v.ScopeSHA256, v.ProjectionSHA256, v.ObservedAt, v.ValidUntil, nil}
	if v.Originals != nil {
		w.Originals = make([]manifest, len(v.Originals))
		for i, item := range v.Originals {
			w.Originals[i] = manifest(item)
		}
	}
	return json.Marshal(w)
}
func (v nativeMemberCustodyReply) MarshalPrivateJSON() ([]byte, error) {
	index, e := v.Index.MarshalPrivateJSON()
	if e != nil {
		return nil, errNativeMember
	}
	projection, e := v.Projection.MarshalPrivateJSON()
	if e != nil {
		return nil, errNativeMember
	}
	type original nativeMemberCustodyOriginal
	w := struct {
		Schema     string          `json:"schema"`
		Index      json.RawMessage `json:"index"`
		Signature  string          `json:"signature"`
		Projection json.RawMessage `json:"projection"`
		Originals  []original      `json:"originals"`
	}{v.Schema, index, v.Signature, projection, nil}
	if v.Originals != nil {
		w.Originals = make([]original, len(v.Originals))
		for i, item := range v.Originals {
			w.Originals[i] = original(item)
		}
	}
	return json.Marshal(w)
}

type nativeMemberVerifiedCustody struct{ state *nativeMemberCustodyState }
type nativeMemberCustodyState struct {
	mu     *sync.RWMutex
	closed bool
	reply  nativeMemberCustodyReply
}

func (nativeMemberVerifiedCustody) String() string     { return "[private verified Native custody]" }
func (v nativeMemberVerifiedCustody) GoString() string { return v.String() }
func (nativeMemberVerifiedCustody) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberCustodyState) String() string     { return "[private Native custody state]" }
func (v nativeMemberCustodyState) GoString() string { return v.String() }
func (nativeMemberCustodyState) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}

func (v nativeMemberVerifiedCustody) safeProjection() (nativeMemberCustodyProjection, error) {
	if v.state == nil || v.state.mu == nil {
		return nativeMemberCustodyProjection{}, errNativeMember
	}
	v.state.mu.RLock()
	defer v.state.mu.RUnlock()
	if v.state.closed {
		return nativeMemberCustodyProjection{}, errNativeMember
	}
	p := v.state.reply.Projection
	p.Objects = append([]model.CapacityNativeWorkerFenceObject{}, p.Objects...)
	p.Enforcement = append([]model.CapacityNativeWorkerFenceEnforcement{}, p.Enforcement...)
	p.LegacyControllers = append([]model.CapacityNativeWorkerLegacyController{}, p.LegacyControllers...)
	for i := range p.LegacyControllers {
		p.LegacyControllers[i].LivePodUIDs = append([]string{}, p.LegacyControllers[i].LivePodUIDs...)
	}
	return p, nil
}

func (v nativeMemberVerifiedCustody) MarshalPrivateJSON() ([]byte, error) {
	if v.state == nil || v.state.mu == nil {
		return nil, errNativeMember
	}
	v.state.mu.RLock()
	defer v.state.mu.RUnlock()
	if v.state.closed {
		return nil, errNativeMember
	}
	return v.state.reply.MarshalPrivateJSON()
}

// Copies share closure. Owned references are dropped; this does not promise
// erasure of historical Go string allocations or caller-owned explicit copies.
func (v nativeMemberVerifiedCustody) Close() error {
	if v.state != nil && v.state.mu != nil {
		v.state.mu.Lock()
		defer v.state.mu.Unlock()
		v.state.closed = true
		v.state.reply = nativeMemberCustodyReply{}
	}
	return nil
}

// Ordinary supported fmt verbs never inspect private custody carriers. fmt
// bypasses Formatter for unsupported %p on struct values; do not use it.
func (nativeMemberCustodyProjection) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCustodyIndex) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCustodyManifestItem) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCustodyOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCustodyReply) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCustodyExpected) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberVerifiedCustody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCustodyState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
