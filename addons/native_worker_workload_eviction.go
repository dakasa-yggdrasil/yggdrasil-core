package addons

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/controllers/httpapi"
	"github.com/dakasa-yggdrasil/yggdrasil-core/controllers/message"
	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/goroutine"
	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/runtime"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	amqp "github.com/rabbitmq/amqp091-go"
)

// Workerless composition owns only DB, two protected workload SDK profiles and
// its independent verifier. It cannot borrow/fabricate a Worker, Phase, Creator
// or provider grant. The parent merely supplies existing joined role listeners.
type nativeWorkerWorkloadOwner struct {
	mu              sync.Mutex
	store           *repository.CapacityNativeWorkerWorkloadEvictionStore
	authority       *repository.NativeWorkerWorkloadAuthority
	clients         []*capacity.NativeWorkerRPCClient
	cancel          context.CancelFunc
	done            chan struct{}
	started, closed bool
	closeErr        error
}

func (*nativeWorkerWorkloadOwner) String() string {
	return "[private workerless workload installation]"
}
func (o *nativeWorkerWorkloadOwner) GoString() string { return o.String() }
func (*nativeWorkerWorkloadOwner) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}

func newNativeWorkerWorkloadOwner(ctx context.Context, db *sql.DB, policy model.Manifest, scope string, files repository.NativeWorkerWorkloadFiles, broker func() *amqp.Connection) (out *nativeWorkerWorkloadOwner, err error) {
	if ctx == nil || ctx.Err() != nil || db == nil || broker == nil {
		return nil, errNativeWorkerInstallation
	}
	done := make(chan struct{})
	close(done)
	o := &nativeWorkerWorkloadOwner{done: done}
	ok := false
	defer func() {
		if !ok {
			err = errors.Join(err, o.Close())
			if errors.Is(err, runtime.ErrDependencyShutdownHeld) {
				out = o
			}
		}
	}()
	wc, rc, e := repository.NativeWorkerWorkloadRPCConfiguration(policy, scope, files)
	if e != nil {
		return nil, e
	}
	for _, cfg := range []capacity.NativeWorkerRPCConfig{wc, rc} {
		client, e := capacity.NewNativeWorkerRPCClient(cfg)
		if e != nil {
			return nil, e
		}
		o.clients = append(o.clients, client)
	}
	ports, e := message.NewNativeWorkerWorkloadSDKPorts(db, broker, o.clients[0], o.clients[1])
	if e != nil {
		return nil, e
	}
	enabled := os.Getenv("YGGDRASIL_CAPACITY_EXECUTION_ENABLED") == "true" && os.Getenv("YGGDRASIL_NATIVE_WORKER_LIFECYCLE_ENABLED") == "true"
	o.store, o.authority, e = repository.NewCapacityNativeWorkerWorkloadEvictionStoreFromProtectedFile(ctx, db, policy, scope, files, ports, enabled)
	if e != nil {
		return nil, e
	}
	ok = true
	return o, nil
}

func (o *nativeWorkerWorkloadOwner) listener(role string) (*httpapi.NativeWorkerWorkloadListenerBinding, error) {
	if o == nil {
		return nil, nil
	}
	if role != repository.NativeMemberReaderRole && role != repository.NativeMemberWriterRole {
		return nil, nil
	}
	caller, err := o.store.CallbackCaller(role)
	if err != nil {
		return nil, err
	}
	return &httpapi.NativeWorkerWorkloadListenerBinding{BindingName: caller.Endpoint.BindingName, Backend: nativeWorkerWorkloadBackend{store: o.store, caller: caller}}, nil
}

func (o *nativeWorkerWorkloadOwner) Start(ctx context.Context) error {
	if o == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return errNativeWorkerInstallation
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.started {
		return errNativeWorkerInstallation
	}
	// An owned process lifetime is independent of a bounded installation call.
	root, cancel := context.WithCancel(context.Background())
	o.cancel = cancel
	o.done = make(chan struct{})
	o.started = true
	store, done := o.store, o.done
	goroutine.SafeGo("native_workload_zero_idle_controller", func() { defer close(done); _ = store.Run(root) })
	return nil
}

// Keep receiving listeners and keys alive until remote original custody joins.
// A failed join is retained as a dependency hold; no timeout discards history.
func (o *nativeWorkerWorkloadOwner) StopAndJoin(ctx context.Context) error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	if o.store != nil {
		o.store.Seal()
	}
	if o.cancel != nil {
		o.cancel()
	}
	done := o.done
	o.mu.Unlock()
	select {
	case <-ctx.Done():
		return runtime.ErrDependencyShutdownHeld
	case <-done:
	}
	if o.store != nil && o.store.ReceivingOriginalsJoined(ctx) != nil {
		return runtime.ErrDependencyShutdownHeld
	}
	return nil
}

func (o *nativeWorkerWorkloadOwner) Close() error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	if o.closed || errors.Is(o.closeErr, runtime.ErrDependencyShutdownHeld) {
		err := o.closeErr
		o.mu.Unlock()
		return err
	}
	o.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	err := o.StopAndJoin(ctx)
	cancel()
	o.mu.Lock()
	defer o.mu.Unlock()
	if err != nil {
		o.closeErr = errors.Join(err, runtime.ErrDependencyShutdownHeld)
		return o.closeErr
	}
	if o.authority != nil {
		if err = o.authority.Close(); err != nil {
			o.closeErr = errors.Join(err, runtime.ErrDependencyShutdownHeld)
			return o.closeErr
		}
	}
	var errs []error
	if o.store != nil {
		errs = append(errs, o.store.Close())
	}
	for i := len(o.clients) - 1; i >= 0; i-- {
		errs = append(errs, o.clients[i].Close())
	}
	o.closed = true
	o.closeErr = errors.Join(errs...)
	return o.closeErr
}

type nativeWorkerWorkloadBackend struct {
	store  *repository.CapacityNativeWorkerWorkloadEvictionStore
	caller repository.NativeWorkerWorkloadEvictionCaller
}

func (b nativeWorkerWorkloadBackend) ReadRequest(ctx context.Context, in model.CapacityNativeWorkerWorkloadObserveSelectors) (model.CapacityNativeWorkerWorkloadObserveRead, error) {
	return b.store.ReadRequest(ctx, in, b.caller)
}
func (b nativeWorkerWorkloadBackend) Read(ctx context.Context, in model.CapacityNativeWorkerWorkloadEvictionSelectors) (model.CapacityNativeWorkerWorkloadEvictionRead, error) {
	return b.store.Read(ctx, in, b.caller)
}
func (b nativeWorkerWorkloadBackend) Redeem(ctx context.Context, in model.CapacityNativeWorkerWorkloadEvictionSelectors) (model.CapacityNativeWorkerWorkloadEvictionPermit, error) {
	return b.store.Redeem(ctx, in, b.caller)
}
func (b nativeWorkerWorkloadBackend) Receive(ctx context.Context, in model.CapacityNativeWorkerWorkloadEvictionReceive) error {
	return b.store.Receive(ctx, in, b.caller)
}
