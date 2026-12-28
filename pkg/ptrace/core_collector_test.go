//go:build linux

package ptrace

import (
	"bytes"
	"log/slog"
	"sync"
	"syscall"
	"testing"
	"time"
)

// coreLockedBuffer is a log destination that goroutines other than the test's may write to.
type coreLockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *coreLockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *coreLockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// coreCapturedLog puts the default logger's output in a buffer for as long as the test runs, at every level.
func coreCapturedLog(t *testing.T) *coreLockedBuffer {
	t.Helper()
	out := new(coreLockedBuffer)
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(was) })
	return out
}

// A wait that a signal interrupted is made again, with nothing lost: the task that was waited for in the second call is the one whose stop is delivered.
func TestCoreCollectorWaitsAgainAfterEINTR(t *testing.T) {
	c := newCollector()
	var calls int
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	c.wait4 = func(pid int, wstatus *syscall.WaitStatus, options int, rusage *syscall.Rusage) (int, error) {
		calls++
		switch calls {
		case 1:
			return 0, syscall.EINTR
		case 2:
			*wstatus = 0
			return 5150, nil
		}
		<-release
		return 0, syscall.ECHILD
	}
	s := &supervisor{stopsReady: make(chan struct{}, 1)}
	c.join()
	c.claim(5150, s)
	select {
	case <-s.stopsReady:
	case <-time.After(3 * time.Second):
		t.Fatal("the exit that was waited for after the interrupted call was not delivered")
	}
	if got := s.takeStops(); len(got) != 1 || got[0].pid != 5150 {
		t.Errorf("delivered %v, want the exit of 5150", got)
	}
	c.leave()
	eventually(t, "the loop to finish", func() bool { return !c.isRunning() })
}

// A wait that fails for a reason that is not the end of the children is logged, and the loop goes on to wait for what has changed rather than spin on it.
func TestCoreCollectorLogsAWaitThatFails(t *testing.T) {
	log := coreCapturedLog(t)
	c := newCollector()
	var mu sync.Mutex
	var calls int
	c.wait4 = func(pid int, wstatus *syscall.WaitStatus, options int, rusage *syscall.Rusage) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if calls++; calls == 1 {
			return 0, syscall.EIO
		}
		return 0, syscall.ECHILD
	}
	c.join()
	c.claim(5151, &supervisor{stopsReady: make(chan struct{}, 1)})
	eventually(t, "the failed wait to be logged", func() bool { return bytes.Contains([]byte(log.String()), []byte("wait4")) })
	c.leave()
	eventually(t, "the loop to finish", func() bool { return !c.isRunning() })
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Errorf("wait4 called %d times, want 2: the failed one, and the one after the simulation left (which finds no child)", calls)
	}
}
