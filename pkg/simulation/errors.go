package simulation

import "errors"

// ErrSupervisorCrashed wraps an error returned by the supervisor frontend's Run when the tracer goroutine panicked and recovered.
// Callers that need to distinguish this from an ordinary startup error should use errors.Is.
var ErrSupervisorCrashed = errors.New("supervisor: internal crash")

// ErrWatchdogStalled wraps an error returned by the supervisor frontend's Run when the watchdog detected a stalled per-guest goroutine.
// Callers that need to distinguish this from an ordinary startup error should use errors.Is.
var ErrWatchdogStalled = errors.New("supervisor: watchdog detected a stalled goroutine")
