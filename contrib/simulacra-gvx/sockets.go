package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/control"
)

// unixForwardHelperSubcmd is the subcommand rungvx's library entry point serves: a child that dials only the exact host socket paths on its command line, on behalf of a sandbox that may no longer create sockets.
const unixForwardHelperSubcmd = "__unix-forward-helper"

// startSocketHelper makes host unix sockets reachable from the guest.  A bind mount cannot do it (gvx's hostfs refuses to bind or create sockets, and a host socket node is not a connectable thing inside the guest), so each such `--mount type=bind,src=SOCKET,dst=PATH` becomes a gvx UnixForward: gvx binds a listening socket at PATH in the guest, and every guest connect() is relayed to a fresh connection to SOCKET.  One direction only, guest to host.
//
// gvx's host lockdown forbids socket(2) after the sandbox exists, so the dial cannot happen in this process.  It happens in a child that is spawned now, before lockdown, and that is told the exact set of paths it may dial; the forwards' Dial callbacks open a control stream to it over a pipe pair (the same arrangement as gvx's own `rungvx --unix-forward`, whose child side is reused unchanged via rungvx.Main).  The returned stop function only closes the pipes: reaping the child is a wait(2) that the lockdown forbids, and the child exits when it sees EOF.
func startSocketHelper(ctx context.Context, forwards []gvx.UnixForward) (stop func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{unixForwardHelperSubcmd}
	for _, uf := range forwards {
		args = append(args, uf.HostSocket)
	}
	cmd := exec.Command(exe, args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start socket helper: %w", err)
	}
	pc := &pipeConn{r: out, w: in}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, err := control.DialConn(dctx, pc, control.DialOptions{ClientName: "simulacra-gvx-sockets", HandshakeTimeout: 10 * time.Second})
	if err != nil {
		pc.Close()
		cmd.Process.Kill()
		cmd.Wait()
		return nil, fmt.Errorf("handshake with socket helper: %w", err)
	}
	for i := range forwards {
		idx := uint64(i + 1) // the helper numbers its sockets from 1, in argument order
		forwards[i].Dial = func(ctx context.Context) (net.Conn, error) {
			st, err := client.OpenStream(ctx, control.MethodUnixAccept, control.UnixAcceptRequest{ConnID: idx})
			if err != nil {
				return nil, err
			}
			if err := st.WaitResponse(ctx, nil); err != nil {
				st.Cancel(err)
				return nil, err
			}
			return newStreamConn(st), nil
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			client.Close()
			pc.Close()
		})
	}, nil
}

// pipeConn adapts a child's stdout/stdin pipes to the net.Conn the control client wants.
type pipeConn struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (p *pipeConn) Read(b []byte) (int, error)       { return p.r.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error)      { return p.w.Write(b) }
func (p *pipeConn) LocalAddr() net.Addr              { return pipeAddr{} }
func (p *pipeConn) RemoteAddr() net.Addr             { return pipeAddr{} }
func (p *pipeConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }
func (p *pipeConn) Close() error {
	werr := p.w.Close()
	if err := p.r.Close(); err != nil {
		return err
	}
	return werr
}

// streamConn is one relayed connection: a control stream presented as a net.Conn, with half-close so that a guest shutting down its write side still lets the host finish its reply.
type streamConn struct {
	st     *control.Stream
	ctx    context.Context
	cancel context.CancelFunc
	r      io.Reader
	w      io.WriteCloser
	once   sync.Once
}

func newStreamConn(st *control.Stream) *streamConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &streamConn{
		st: st, ctx: ctx, cancel: cancel,
		r: st.ChannelReader(ctx, control.ChannelGeneric),
		w: st.ChannelWriter(ctx, control.ChannelGeneric, false),
	}
}

func (c *streamConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *streamConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *streamConn) CloseWrite() error                { return c.w.Close() }
func (c *streamConn) LocalAddr() net.Addr              { return pipeAddr{} }
func (c *streamConn) RemoteAddr() net.Addr             { return pipeAddr{} }
func (c *streamConn) SetDeadline(time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error { return nil }
func (c *streamConn) Close() error {
	c.once.Do(func() {
		c.w.Close()
		c.cancel()
		c.st.Close()
	})
	return nil
}
