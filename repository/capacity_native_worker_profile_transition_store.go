package repository

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// These process-composition ports are installed by the protected RPC factory,
// never decoded from policy, workflow input or an SDK observation.
type NativeWorkerProfileTransitionSDKPorts struct {
	Observe         func(context.Context, model.CapacityNativeWorkerMemberEndpoint) (model.CapacityNativeWorkerPoolObservation, error)
	ObserveOrdinary func(context.Context) (model.CapacityNativeWorkerPoolObservation, error)
	Mutate          func(context.Context, model.CapacityNativeWorkerMemberEndpoint, model.CapacityNativeWorkerProfileTransitionSelectors) error
	Assess          func(context.Context, model.Manifest) (model.CapacityAssessment, error)
}

type NativeWorkerProfileTransitionStoreConfig struct {
	DB       *sql.DB
	Policy   model.Manifest
	Workers  CapacityNativeWorkerStore
	Ports    NativeWorkerProfileTransitionSDKPorts
	Key      []byte
	ScopeSHA string
	Enabled  bool
}

type CapacityNativeWorkerProfileTransitionStore struct{ state *nativeProfileStoreState }

type nativeProfileStoreState struct{ life *nativeProfileStoreLife }

type nativeProfileStoreLife struct {
	mu             *sync.RWMutex
	sealed, closed *bool
	active         *int
	db             *sql.DB
	policy         model.Manifest
	spec           model.CapacityPolicySpec
	workers        CapacityNativeWorkerStore
	reader, writer model.CapacityNativeWorkerMemberEndpoint
	ports          NativeWorkerProfileTransitionSDKPorts
	key            []byte
	source, scope  string
	owner          uuid.UUID
	enabled        bool
}

func (CapacityNativeWorkerProfileTransitionStore) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition store]")
}
func (CapacityNativeWorkerProfileTransitionStore) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeProfileStoreState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition state]")
}
func (nativeProfileStoreState) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeProfileStoreLife) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition lifetime]")
}
func (nativeProfileStoreLife) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (NativeWorkerProfileTransitionStoreConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[protected Native profile transition configuration]")
}
func (NativeWorkerProfileTransitionStoreConfig) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func NewCapacityNativeWorkerProfileTransitionStore(c NativeWorkerProfileTransitionStoreConfig) (*CapacityNativeWorkerProfileTransitionStore, error) {
	p, err := parseCapacityPolicy(c.Policy)
	_, phaseRuntime := c.Workers.Runtime.(NativeWorkerPhaseAuthorityRuntime)
	if err != nil || capacity.ValidatePolicy(p) != nil || capacity.ValidateNativeWorkerProfileTransitionBinding(p) != nil ||
		p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.ProfileTransition == nil ||
		c.DB == nil || c.Policy.ID == uuid.Nil || c.Workers.Capacity.DB != c.DB || c.Workers.Runtime == nil ||
		p.NativeWorkerLifecycleBinding.PhaseObserver == nil || !phaseRuntime ||
		c.Workers.Runtime.SourceCommit() != capacity.CurrentGuestCoreSource() ||
		p.NativeWorkerLifecycleBinding.SourceCommit != capacity.CurrentGuestCoreSource() ||
		len(c.Key) != 32 || !nativeMemberRevisionHash(c.ScopeSHA) || c.Ports.Observe == nil || c.Ports.ObserveOrdinary == nil || c.Ports.Mutate == nil || c.Ports.Assess == nil {
		return nil, ErrCapacityDisabled
	}
	// Own all maps/slices before retaining configuration across a caller return.
	raw, err := json.Marshal(c.Policy)
	var own model.Manifest
	if err != nil || json.Unmarshal(raw, &own) != nil {
		return nil, ErrCapacityDisabled
	}
	p, err = parseCapacityPolicy(own)
	if err != nil {
		return nil, ErrCapacityDisabled
	}
	b := p.NativeWorkerLifecycleBinding.ProfileTransition
	reader := model.CapacityNativeWorkerMemberEndpoint{Adapter: b.Reader.Adapter, BindingName: b.Reader.BindingName,
		SourceCommit: b.Reader.SourceCommit, ScopeSHA256: b.Reader.ScopeSHA256, Capability: "observe_native_worker_pool"}
	writer := model.CapacityNativeWorkerMemberEndpoint{Adapter: b.Writer.Adapter, BindingName: b.Writer.BindingName,
		SourceCommit: b.Writer.SourceCommit, ScopeSHA256: b.Writer.ScopeSHA256, Capability: "ensure_native_worker_pool"}
	st := &nativeProfileStoreState{life: &nativeProfileStoreLife{
		mu: new(sync.RWMutex), sealed: new(bool), closed: new(bool), active: new(int),
		db: c.DB, policy: own, spec: p, workers: c.Workers, reader: reader, writer: writer, ports: c.Ports,
		key: append([]byte(nil), c.Key...), source: p.NativeWorkerLifecycleBinding.SourceCommit, scope: c.ScopeSHA,
		owner: uuid.New(), enabled: c.Enabled,
	}}
	store := &CapacityNativeWorkerProfileTransitionStore{state: st}
	st.life.workers.profileTransitions = store
	return store, nil
}

func (s *CapacityNativeWorkerProfileTransitionStore) borrow(effect bool) (*nativeProfileStoreState, func(), error) {
	if s == nil || s.state == nil || s.state.life == nil {
		return nil, nil, ErrCapacityDisabled
	}
	st := s.state
	st.life.mu.Lock()
	defer st.life.mu.Unlock()
	if *st.life.closed || len(st.life.key) != 32 || effect && (*st.life.sealed || !st.life.enabled) {
		return nil, nil, ErrCapacityDisabled
	}
	*st.life.active++
	release := func() {
		st.life.mu.Lock()
		*st.life.active--
		st.life.mu.Unlock()
	}
	return st, release, nil
}

func (s *CapacityNativeWorkerProfileTransitionStore) Seal() {
	if s == nil || s.state == nil || s.state.life == nil {
		return
	}
	s.state.life.mu.Lock()
	*s.state.life.sealed = true
	s.state.life.mu.Unlock()
}

// Receiving is a separate join barrier. A caller timeout, expired lease, issued
// dispatch or UNKNOWN state never becomes an empty completed original.
func (s *CapacityNativeWorkerProfileTransitionStore) ReceivingOriginalsJoined(ctx context.Context) error {
	st, release, err := s.borrow(false)
	if err != nil {
		return err
	}
	defer release()
	if err = st.allFamiliesJoined(ctx); err != nil || ctx.Err() != nil {
		return ErrCapacityNativeReturnPending
	}
	return nil
}

// Only the owned key slice is cleared. Go crypto may retain internal historical
// copies; this is not a promise to erase every allocation made by the runtime.
func (s *CapacityNativeWorkerProfileTransitionStore) Close() error {
	if s == nil || s.state == nil || s.state.life == nil {
		return nil
	}
	s.Seal()
	life := s.state.life
	life.mu.RLock()
	closed := *life.closed
	life.mu.RUnlock()
	if closed {
		return nil
	}
	join, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.ReceivingOriginalsJoined(join); err != nil {
		return err
	}
	life.mu.Lock()
	defer life.mu.Unlock()
	if *life.active != 0 {
		return ErrCapacityNativeReturnPending
	}
	clear(life.key)
	life.key = nil
	*life.closed = true
	return nil
}

func (st *nativeProfileStoreState) crypt(id uuid.UUID, contextSHA, purpose string, sealed *nativeMemberCipher, raw []byte) (*nativeMemberCipher, []byte, error) {
	if st == nil || st.life == nil || id == uuid.Nil || !nativeMemberRevisionHash(contextSHA) || purpose == "" {
		return nil, nil, errNativeMember
	}
	st.life.mu.RLock()
	defer st.life.mu.RUnlock()
	if *st.life.closed || len(st.life.key) != 32 {
		return nil, nil, errNativeMember
	}
	block, err := aes.NewCipher(st.life.key)
	if err != nil {
		return nil, nil, errNativeMember
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errNativeMember
	}
	aad := []byte("native-profile-transition-private-v1/" + st.life.source + "/" + st.life.policy.ID.String() + "/" + st.life.scope + "/" + id.String() + "/" + contextSHA + "/" + purpose)
	if sealed != nil {
		if len(sealed.Nonce) != gcm.NonceSize() || len(sealed.Ciphertext) > model.CapacityNativeWorkerMemberMaxPrivateRecordBytes {
			return nil, nil, errNativeMember
		}
		plain, err := gcm.Open(nil, sealed.Nonce, sealed.Ciphertext, aad)
		if err != nil {
			return nil, nil, errNativeMember
		}
		return nil, plain, nil
	}
	if len(raw) == 0 || len(raw) > model.CapacityNativeWorkerMemberMaxPrivateRecordBytes-gcm.Overhead() {
		return nil, nil, errNativeMember
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, errNativeMember
	}
	return &nativeMemberCipher{Nonce: nonce, Ciphertext: gcm.Seal(nil, nonce, raw, aad)}, nil, nil
}
