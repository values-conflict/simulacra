// Package fault is the seam through which a test makes the supervisor meet what it seldom does: a guest that dies in the middle of a call.  Much of the supervisor's code is for a task that is gone when a request is made of the kernel about it (a register that cannot be read, a word of memory that cannot be put back), which runs only when a guest is killed at the wrong moment, so that no test of what a guest does reaches it, and a hang there shows once in a hundred runs and is not found twice.
//
// The supervisor asks [At] before each request of that kind: of ptrace(2), and of a task's memory.  With no plan in use, which is always but in a test, the answer is a load of a pointer that is nil.  A plan is told which request it is, and of which task; it may kill the task there (and so make the request fail as it would for a guest that was killed at that moment, which is what the sweep of a run does, one request after another), or fail the request with an error of its own.
package fault

import "sync/atomic"

// A Point is the kind of request that At is asked before.
type Point uint8

const (
	Ptrace   Point = iota + 1 // a request of ptrace(2), made on the tracer's thread
	ReadMem                   // a read of a task's memory
	WriteMem                  // a write of a task's memory
)

func (p Point) String() string {
	switch p {
	case Ptrace:
		return "ptrace"
	case ReadMem:
		return "read of memory"
	case WriteMem:
		return "write of memory"
	}
	return "unknown"
}

// A Plan is asked before each request, of the task with the host ID pid (and, for a request of ptrace(2), with the operation op of it), and answers with the error that the request is to fail with instead of being made, or with nil to have it made.  It is called from several goroutines at once.
type Plan func(p Point, pid int, op uintptr) error

var current atomic.Pointer[Plan]

// At is what the supervisor asks before a request: nil to make it, or the error that it fails with.
func At(p Point, pid int, op uintptr) error {
	if plan := current.Load(); plan != nil {
		return (*plan)(p, pid, op)
	}
	return nil
}

// Use puts plan in use, and returns what takes it out again.  There is one at a time, since a plan is for the supervisors of the process, and one that finds another there is a test that did not wait for the last.
func Use(plan Plan) (done func()) {
	if !current.CompareAndSwap(nil, &plan) {
		panic("fault: a plan is in use already")
	}
	return func() { current.CompareAndSwap(&plan, nil) }
}
