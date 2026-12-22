//go:build linux

package configvalidator

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/5gpn/configvalidator/wire"
)

const ReverseSocket = "/run/5gpn-config-validator/validate.sock"

// Internal frames carry two bounded 16MiB snapshots plus base64 overhead.
// This is intentionally separate from the 8MiB public RPC cap.
const InternalFrame = 48 << 20
const VerdictFrame = 16 << 10

type response struct {
	Verdict Verdict `json:"verdict"`
	Error   string  `json:"error,omitempty"`
}

// ReverseValidator owns no process launcher. A trusted service manager starts
// one non-root worker per lifetime; broker listens, worker connects to root.
// Listener creation/activation and directory metadata are startup duties.
type ReverseValidator struct {
	Listener  *net.UnixListener
	WorkerUID uint32
	Dialect   string
	mu        sync.Mutex
}

// afterCancel joins an already-running callback before returning. A callback
// from an earlier request must not change a later request's listener deadline.
func afterCancel(ctx context.Context, fn func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); fn() })
	return func() {
		if !stop() {
			<-done
		}
	}
}

func deadline(ctx context.Context) time.Time {
	end := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		return d
	}
	return end
}
func (v *ReverseValidator) Validate(ctx context.Context, r Request) (Verdict, error) {
	if err := ctx.Err(); err != nil {
		return Verdict{}, err
	}
	// Fail closed on accidental concurrent use rather than sharing listener
	// deadlines between independent transactions.
	if !v.mu.TryLock() {
		return Verdict{}, errors.New("validator busy")
	}
	defer v.mu.Unlock()
	if v.Listener == nil || v.WorkerUID == 0 || v.Dialect == "" || r.Binding.Dialect != v.Dialect {
		return Verdict{}, errors.New("validator startup identity mismatch")
	}
	// The caller serializes transactions; this listener is not a multiplexed RPC.
	if err := v.Listener.SetDeadline(deadline(ctx)); err != nil {
		return Verdict{}, err
	}
	stop := afterCancel(ctx, func() { v.Listener.SetDeadline(time.Now()) })
	defer stop()
	conn, err := v.Listener.AcceptUnix()
	if err != nil {
		return Verdict{}, err
	}
	defer conn.Close()
	if err = wire.RequireUID(conn, v.WorkerUID); err != nil {
		return Verdict{}, err
	}
	if err = conn.SetDeadline(deadline(ctx)); err != nil {
		return Verdict{}, err
	}
	cancelIO := afterCancel(ctx, func() { conn.Close() })
	defer cancelIO()
	if err = wire.Write(conn, r, InternalFrame); err != nil {
		return Verdict{}, err
	}
	if err = conn.CloseWrite(); err != nil {
		return Verdict{}, err
	}
	var reply response
	if err = wire.Read(conn, &reply, VerdictFrame); err != nil {
		return Verdict{}, err
	}
	if ctx.Err() != nil {
		return Verdict{}, ctx.Err()
	}
	if reply.Error != "" || !reply.Verdict.Approved || reply.Verdict.Binding != r.Binding {
		return Verdict{}, errors.New("validator declined or unbound verdict")
	}
	return reply.Verdict, nil
}

// ServeOne is used by the fixed worker entrypoint, with sandbox verification
// before input. It never takes a peer UID or socket path from a request.
func ServeOne(ctx context.Context, dialect string) error {
	if os.Geteuid() == 0 {
		return errors.New("validator refuses root identity")
	}
	if err := VerifySandbox(); err != nil {
		return err
	}
	return serveOneWithAssetsAdmitted(ctx, ReverseSocket, dialect, 0, true, nil, true)
}

// ServeOneWithAssets receives only immutable evidence preloaded by the trusted
// executable before this one-shot worker connects, verifies its root peer, and
// seals its syscall surface. Asset bytes never arrive in the broker request.
func ServeOneWithAssets(ctx context.Context, dialect string, bootstrap FixedAssetBootstrap) error {
	if os.Geteuid() == 0 {
		return errors.New("validator refuses root identity")
	}
	if err := VerifySandbox(); err != nil {
		return err
	}
	return serveOneWithAssetsAdmitted(ctx, ReverseSocket, dialect, 0, true, &bootstrap, true)
}
func serveOneAt(ctx context.Context, path, dialect string, brokerUID uint32) error {
	return serveOneWithAssets(ctx, path, dialect, brokerUID, false, nil)
}
func serveOne(ctx context.Context, path, dialect string, brokerUID uint32, seal bool) error {
	return serveOneWithAssets(ctx, path, dialect, brokerUID, seal, nil)
}

// Internal transport/seal tests deliberately bypass production admission. This
// is not reachable through either exported worker entrypoint.
func serveOneWithAssets(ctx context.Context, path, dialect string, brokerUID uint32, seal bool, bootstrap *FixedAssetBootstrap) error {
	return serveOneWithAssetsAdmitted(ctx, path, dialect, brokerUID, seal, bootstrap, false)
}
func serveOneWithAssetsAdmitted(ctx context.Context, path, dialect string, brokerUID uint32, seal bool, bootstrap *FixedAssetBootstrap, productionAdmission bool) error {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = wire.RequireUID(conn, brokerUID); err != nil {
		return err
	}
	if err = conn.SetDeadline(deadline(ctx)); err != nil {
		return err
	}
	stop := afterCancel(ctx, func() { conn.Close() })
	defer stop()
	// Authenticate and set deadlines first; census the exact live socket before
	// syscall sealing and before reading even a frame header.
	if productionAdmission {
		if err = verifyWorkerConnectionFDs(conn); err != nil {
			return err
		}
	}
	if seal {
		if err = sealWorker(); err != nil {
			return err
		}
	}
	var req Request
	if err = wire.Read(conn, &req, InternalFrame); err != nil {
		return err
	}
	var reply response
	if dialect == "" || req.Binding.Dialect != dialect {
		reply.Error = "validator build mismatch"
	} else {
		var verdict Verdict
		var e error
		if bootstrap != nil {
			expected := bootstrap.CatalogExpectationForRequest()
			if req.Binding.AssetCatalog != bootstrap.Digest || req.Binding.AssetGeneration != bootstrap.Generation {
				e = errors.New("trusted asset handoff mismatch")
			} else {
				verdict, e = ValidateWithAssets(ctx, req, bootstrap.Snapshot, expected)
			}
		} else {
			verdict, e = Validate(ctx, req)
		}
		if e != nil {
			reply.Error = "validation rejected"
		} else {
			reply.Verdict = verdict
		}
	}
	if err = wire.Write(conn, reply, VerdictFrame); err != nil {
		return err
	}
	return conn.CloseWrite()
}
