//go:build linux

package ptrace

import (
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// coreFakeTracer is a tracer thread that a script answers for: it takes the requests that the supervisor makes of the kernel about a task, as T_ptrace does, and answers each from the function it is given, which fills in what the request is to read (the message of an event, a siginfo) and says what error it fails with.  What is asked is kept, so that a test says what the supervisor did of the task next.
type coreFakeTracer struct {
	mu   sync.Mutex
	asks []ptraceReq
}

// coreServeFakeTracer makes s ask fn for each request that the supervisor makes of it, one after another, until the test is over.
func coreServeFakeTracer(t *testing.T, s *supervisor, fn func(r ptraceReq) error) *coreFakeTracer {
	t.Helper()
	f := new(coreFakeTracer)
	s.ptraceReqCh = make(chan ptraceReq, 16)
	s.runnerDone = make(chan struct{})
	over, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case r := <-s.ptraceReqCh:
				var err error
				for q := &r; q != nil && err == nil; q = q.then {
					f.mu.Lock()
					f.asks = append(f.asks, *q)
					f.mu.Unlock()
					err = fn(*q)
				}
				r.resultCh <- err
			case <-over:
				return
			}
		}
	}()
	t.Cleanup(func() {
		close(over)
		<-finished
	})
	return f
}

// ops is the operation of each request that was made, in order.
func (f *coreFakeTracer) ops() []uintptr {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ops []uintptr
	for _, r := range f.asks {
		ops = append(ops, r.op)
	}
	return ops
}

// resumed is how many times the task pid was resumed with PTRACE_SYSCALL.
func (f *coreFakeTracer) resumed(pid int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.asks {
		if r.op == unix.PTRACE_SYSCALL && r.pid == pid {
			n++
		}
	}
	return n
}

// coreEventMessage answers a PTRACE_GETEVENTMSG with msg.
func coreEventMessage(r ptraceReq, msg uintptr) {
	*(*uintptr)(r.dataPtr) = msg
}

// coreStoppedAt answers a PTRACE_GETSIGINFO as the kernel does for a task that is in the stop of ptrace event: its code holds the event in its high bits, as the supervisor reads it.
func coreStoppedAt(r ptraceReq, event int) {
	info := (*unix.Siginfo)(r.dataPtr)
	info.Signo = int32(unix.SIGTRAP)
	info.Code = int32(event<<8) | int32(unix.SIGTRAP)
}
