package scaling

import (
	"errors"
	"testing"
	"time"
)

// recorder is a testing.TB that notes a failure and does not fail the test that holds it, and counts the looks that are taken (the guard says each in a line of the log).
type recorder struct {
	testing.TB
	errors []string
	fatal  string
	looks  int
}

func (r *recorder) Helper()                        {}
func (r *recorder) Logf(string, ...any)            { r.looks++ }
func (r *recorder) Errorf(format string, _ ...any) { r.errors = append(r.errors, format) }
func (r *recorder) Fatal(args ...any)              { r.fatal = args[0].(error).Error(); panic(r) }

// virtualClock makes the guard's clock one that only the operations move, each by the cost it says, for as long as the test that asks for it lasts, so that what the test says of the guard is true of a machine that is busy as of one that is not.  It returns the function that an operation moves it on by.
func virtualClock(t *testing.T) (advance func(time.Duration)) {
	t.Helper()
	now := time.Unix(0, 0)
	saved := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = saved })
	return func(d time.Duration) { now = now.Add(d) }
}

func TestLevel(t *testing.T) {
	for _, tt := range []struct {
		name string
		cost func(size int) time.Duration // what one operation takes, for a size
		fail bool
	}{
		{"what stays level", func(int) time.Duration { return 50 * time.Microsecond }, false},
		{"what grows a little with the cache", func(size int) time.Duration { return 50*time.Microsecond + time.Duration(size/1000)*time.Microsecond }, false},
		{"what grows with the size", func(size int) time.Duration { return time.Duration(size) * 200 * time.Nanosecond }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			advance := virtualClock(t)
			r := &recorder{TB: t}
			Level(r, 1000, 10000, 5, func(_ testing.TB, size int) Op {
				return func() error { advance(tt.cost(size)); return nil }
			})
			if failed := len(r.errors) > 0; failed != tt.fail {
				t.Errorf("failed = %v, want %v", failed, tt.fail)
			}
		})
	}
}

// the first ratio that is over the limit is not the verdict: a machine that was busy for a moment is measured again
func TestLevelTakesAnotherLookAtAHighRatio(t *testing.T) {
	advance := virtualClock(t)
	r := &recorder{TB: t}
	Level(r, 1, 10, 5, func(_ testing.TB, size int) Op {
		return func() error {
			if size == 10 && r.looks == 0 { // slow while the first look is taken, and not after
				advance(2 * time.Millisecond)
			}
			advance(100 * time.Microsecond)
			return nil
		}
	})
	if len(r.errors) != 0 {
		t.Errorf("a ratio that is high once failed: %v", r.errors)
	}
}

func TestLevelStopsAtTheErrorOfAnOperation(t *testing.T) {
	r := &recorder{TB: t}
	defer func() {
		if recover() == nil || r.fatal != "boom" {
			t.Errorf("fatal = %q", r.fatal)
		}
	}()
	Level(r, 1, 10, 5, func(testing.TB, int) Op { return func() error { return errors.New("boom") } })
}
