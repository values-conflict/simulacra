package scaling

import (
	"errors"
	"testing"
	"time"
)

// recorder is a testing.TB that notes a failure and does not fail the test that holds it.
type recorder struct {
	testing.TB
	errors []string
	fatal  string
}

func (r *recorder) Helper()                        {}
func (r *recorder) Logf(string, ...any)            {}
func (r *recorder) Errorf(format string, _ ...any) { r.errors = append(r.errors, format) }
func (r *recorder) Fatal(args ...any)              { r.fatal = args[0].(error).Error(); panic(r) }

func spin(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); {
	}
}

func TestLevel(t *testing.T) {
	for _, tt := range []struct {
		name string
		cost func(size int) time.Duration // what one operation takes, for a size
		fail bool
	}{
		{"what stays level", func(int) time.Duration { return 50 * time.Microsecond }, false},
		{"what grows a little with the cache", func(size int) time.Duration { return 50*time.Microsecond + time.Duration(size/1000)*time.Microsecond }, false},
		{"what grows with the size", func(size int) time.Duration { return time.Duration(size) * 200 * time.Nanosecond }, true}, // 200 µs and 2 ms, so that a clock that is slow to read (an emulated one) is a small part of the larger
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &recorder{TB: t}
			Level(r, 1000, 10000, 5, func(_ testing.TB, size int) Op {
				return func() error { spin(tt.cost(size)); return nil }
			})
			if failed := len(r.errors) > 0; failed != tt.fail {
				t.Errorf("failed = %v, want %v", failed, tt.fail)
			}
		})
	}
}

// the first ratio that is over the limit is not the verdict: a machine that was busy for a moment is measured again
func TestLevelTakesAnotherLookAtAHighRatio(t *testing.T) {
	r := &recorder{TB: t}
	calls := 0
	Level(r, 1, 10, 5, func(_ testing.TB, size int) Op {
		return func() error {
			if size == 10 {
				calls++
				if calls < 40 { // slow while the first look is taken, and not after
					spin(2 * time.Millisecond)
				}
			}
			spin(100 * time.Microsecond)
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
