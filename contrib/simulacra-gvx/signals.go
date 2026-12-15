package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

// forwardedSignals are the host signals proxied to the guest's PID 1; SIGKILL and SIGSTOP cannot be caught, SIGPIPE is the host's own business, and SIGWINCH is already propagated by gvx's TTY handling.
var forwardedSignals = []os.Signal{
	syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM,
	syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGALRM, syscall.SIGCONT,
}

// pipeListener is a net.Listener whose only connections are the in-memory net.Pipe ends handed to it, so gvx's control server can be reached without any socket, which host lockdown would otherwise have to permit.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

// dial returns the client end of a fresh pipe whose server end the control server will accept.
func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	srv, cli := net.Pipe()
	select {
	case l.conns <- srv:
		return cli, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "simulacra-gvx-signal-proxy" }

// signalProxy forwards host signals to the guest's PID 1 through gvx's control protocol (`proc.signal`), because the Go SDK has no direct "signal the guest" call; the control channel is an in-process pipe, so nothing outside this process can reach it.
type signalProxy struct {
	ln    *pipeListener
	token string
}

func newSignalProxy() (*signalProxy, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &signalProxy{ln: newPipeListener(), token: hex.EncodeToString(b[:])}, nil
}

// run forwards signals until ctx is done.  A failed forward of a terminating signal falls back to cancelling the run, so the user is never stuck with an unkillable supervisor; a guest PID 1 that merely ignores the signal is NOT a failure (that is real PID 1 semantics).
func (p *signalProxy) run(ctx context.Context, log *slog.Logger, cancel context.CancelFunc) {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, forwardedSignals...)
	defer signal.Stop(ch)

	var client *control.Client
	defer func() {
		if client != nil {
			client.Close()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-ch:
			name := signalName(sig)
			if client == nil {
				dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
				c, err := p.connect(dctx)
				dcancel()
				if err != nil {
					log.WarnContext(ctx, "cannot reach the guest to forward a signal", "signal", name, "err", err)
					fallback(sig, cancel)
					continue
				}
				client = c
			}
			cctx, ccancel := context.WithTimeout(ctx, 5*time.Second)
			err := client.Call(cctx, control.MethodProcSignal, control.ProcSignalRequest{Signal: name}, nil)
			ccancel()
			if err != nil {
				log.WarnContext(ctx, "forwarding a signal to the guest failed", "signal", name, "err", err)
				client.Close()
				client = nil
				fallback(sig, cancel)
				continue
			}
			log.DebugContext(ctx, "forwarded signal to guest PID 1", "signal", name)
		}
	}
}

func (p *signalProxy) connect(ctx context.Context) (*control.Client, error) {
	nc, err := p.ln.dial(ctx)
	if err != nil {
		return nil, err
	}
	return control.DialConn(ctx, nc, control.DialOptions{Token: p.token, ClientName: "simulacra-gvx", HandshakeTimeout: 5 * time.Second})
}

// fallback cancels the run for signals whose default action is to terminate, when the proxy itself is broken.
func fallback(sig os.Signal, cancel context.CancelFunc) {
	switch sig {
	case syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT:
		cancel()
	}
}

// signalName maps a host signal to the "SIGNAME" form the control protocol parses.
func signalName(sig os.Signal) string {
	if s, ok := sig.(syscall.Signal); ok {
		switch s {
		case syscall.SIGHUP:
			return "SIGHUP"
		case syscall.SIGINT:
			return "SIGINT"
		case syscall.SIGQUIT:
			return "SIGQUIT"
		case syscall.SIGTERM:
			return "SIGTERM"
		case syscall.SIGUSR1:
			return "SIGUSR1"
		case syscall.SIGUSR2:
			return "SIGUSR2"
		case syscall.SIGALRM:
			return "SIGALRM"
		case syscall.SIGCONT:
			return "SIGCONT"
		}
	}
	return sig.String()
}
