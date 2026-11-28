package tunnel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var ErrRestart = errors.New("coordinated tunnel restart")
var errActive = errors.Join(errors.New("active client"), io.EOF)

type restartKey struct{}

// WithRestartRequests passes process-level restart requests to a tunnel runner.
func WithRestartRequests(ctx context.Context, requests <-chan os.Signal) context.Context {
	return context.WithValue(ctx, restartKey{}, requests)
}

type restartState struct {
	cancel     context.CancelFunc
	restarting atomic.Bool
	mu         sync.Mutex
	current    *restartControl
}

type restartControl struct {
	send func(Packet) error
	ack  chan struct{}
}

func restartContext(parent context.Context) (context.Context, *restartState) {
	ctx, cancel := context.WithCancel(parent)
	state := &restartState{cancel: cancel}
	if requests, ok := parent.Value(restartKey{}).(<-chan os.Signal); ok {
		go func() {
			select {
			case <-ctx.Done():
				return
			case <-requests:
			}
			state.mu.Lock()
			control := state.current
			state.mu.Unlock()
			if control != nil {
				sent := make(chan error, 1)
				go func() { sent <- control.send(Packet{Kind: "restart"}) }()
				timeout := time.NewTimer(2 * time.Second)
				defer timeout.Stop()
				select {
				case err := <-sent:
					if err == nil {
						select {
						case <-control.ack:
						case <-timeout.C:
						case <-ctx.Done():
						}
					}
				case <-timeout.C:
				case <-ctx.Done():
				}
			}
			state.request("local")
		}()
	}
	return ctx, state
}

func (s *restartState) request(origin string) {
	if s.restarting.CompareAndSwap(false, true) {
		slog.Info("tunnel restart requested", "origin", origin)
	}
	s.cancel()
}

func (s *restartState) attach(send func(Packet) error) (*restartControl, func()) {
	c := &restartControl{send: send, ack: make(chan struct{}, 1)}
	if s == nil {
		return c, func() {}
	}
	s.mu.Lock()
	s.current = c
	s.mu.Unlock()
	return c, func() {
		s.mu.Lock()
		if s.current == c {
			s.current = nil
		}
		s.mu.Unlock()
	}
}

func (s *restartState) receive(control *restartControl, p Packet) bool {
	if s == nil {
		return false
	}
	switch p.Kind {
	case "restart":
		control.send(Packet{Kind: "restart_ack"})
		s.request("peer")
	case "restart_ack":
		select {
		case control.ack <- struct{}{}:
		default:
		}
	default:
		return false
	}
	return true
}
