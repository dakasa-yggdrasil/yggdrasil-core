package addons

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/controllers/message"
	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/runtime"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	amqp "github.com/rabbitmq/amqp091-go"
)

// The outer handles and private lifetime share one Close fence, including when
// copied by value. No listener or controller is started by this factory.
type nativeWorkerProfileTransitionOwner struct {
	store *repository.CapacityNativeWorkerProfileTransitionStore
	life  *nativeWorkerProfileTransitionOwnerLife
}

type nativeWorkerProfileTransitionOwnerLife struct {
	mu       *sync.Mutex
	clients  [2]*capacity.NativeWorkerRPCClient
	closed   *bool
	closeErr *error
}

func (nativeWorkerProfileTransitionOwner) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition installation]")
}
func (nativeWorkerProfileTransitionOwner) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}
func (nativeWorkerProfileTransitionOwnerLife) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition lifetime]")
}
func (nativeWorkerProfileTransitionOwnerLife) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}

func newNativeWorkerProfileTransitionOwner(ctx context.Context, db *sql.DB, policy model.Manifest, p model.CapacityPolicySpec, files nativeWorkerProfileTransitionFiles, broker func() *amqp.Connection, workers repository.CapacityNativeWorkerStore, ordinary *capacity.NativeWorkerRPCClient, ordinaryScope string) (out *nativeWorkerProfileTransitionOwner, err error) {
	if ctx == nil || ctx.Err() != nil || db == nil || broker == nil || ordinary == nil ||
		p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.ProfileTransition == nil {
		return nil, errNativeWorkerInstallation
	}
	c, key, e := nativeWorkerProfileTransitionConfiguration(ctx, policy, files)
	if e != nil {
		return nil, errNativeWorkerInstallation
	}
	defer clear(key)
	o := &nativeWorkerProfileTransitionOwner{life: &nativeWorkerProfileTransitionOwnerLife{mu: new(sync.Mutex), closed: new(bool), closeErr: new(error)}}
	ok := false
	defer func() {
		if !ok {
			err = errors.Join(err, o.Close())
			if errors.Is(err, runtime.ErrDependencyShutdownHeld) {
				out = o
			}
		}
	}()
	b := p.NativeWorkerLifecycleBinding.ProfileTransition
	configs := [2]capacity.NativeWorkerRPCConfig{
		c.Reader.config(b.Reader.Adapter, b.Reader.BindingName, b.Reader.BindingName, b.Reader.SourceCommit, b.Reader.ScopeSHA256, "observe_native_worker_pool"),
		c.Writer.config(b.Writer.Adapter, b.Writer.BindingName, b.Writer.BindingName, b.Writer.SourceCommit, b.Writer.ScopeSHA256, "ensure_native_worker_pool"),
	}
	for i, config := range configs {
		o.life.clients[i], e = capacity.NewNativeWorkerRPCClient(config)
		if e != nil || ctx.Err() != nil {
			return nil, errNativeWorkerInstallation
		}
	}
	ports, e := message.NewNativeWorkerProfileTransitionSDKPorts(db, broker, policy, o.life.clients[0], o.life.clients[1], ordinary, ordinaryScope)
	if e != nil {
		return nil, errNativeWorkerInstallation
	}
	enabled := os.Getenv("YGGDRASIL_CAPACITY_EXECUTION_ENABLED") == "true" && os.Getenv("YGGDRASIL_NATIVE_WORKER_LIFECYCLE_ENABLED") == "true"
	o.store, e = repository.NewCapacityNativeWorkerProfileTransitionStore(repository.NativeWorkerProfileTransitionStoreConfig{
		DB: db, Policy: policy, Workers: workers, Ports: ports, Key: key, ScopeSHA: files.SHA256, Enabled: enabled,
	})
	if e != nil || ctx.Err() != nil {
		return nil, errNativeWorkerInstallation
	}
	ok = true
	return o, nil
}

func (o *nativeWorkerProfileTransitionOwner) Seal() {
	if o != nil && o.store != nil {
		o.store.Seal()
	}
}

// Seal/receiving join precede key or SDK-client release. The existing ordinary
// reader is borrowed and is never closed here. A held join leaves this owner
// intact so late original custody can complete before a later explicit Close.
func (o *nativeWorkerProfileTransitionOwner) Close() error {
	if o == nil || o.life == nil {
		return nil
	}
	life := o.life
	if life.mu == nil || life.closed == nil || life.closeErr == nil {
		return errors.Join(errNativeWorkerInstallation, runtime.ErrDependencyShutdownHeld)
	}
	life.mu.Lock()
	defer life.mu.Unlock()
	if *life.closed {
		return *life.closeErr
	}
	if o.store != nil {
		o.store.Seal()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := o.store.ReceivingOriginalsJoined(ctx)
		cancel()
		if err != nil {
			return errors.Join(errNativeWorkerInstallation, runtime.ErrDependencyShutdownHeld)
		}
		if o.store.Close() != nil {
			return errors.Join(errNativeWorkerInstallation, runtime.ErrDependencyShutdownHeld)
		}
	}
	var errs []error
	for i := len(life.clients) - 1; i >= 0; i-- {
		if life.clients[i] != nil {
			errs = append(errs, life.clients[i].Close())
		}
	}
	*life.closed = true
	*life.closeErr = errors.Join(errs...)
	return *life.closeErr
}
