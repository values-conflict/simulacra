// Package scaling is for the tests of a cost that must not grow with the size of what it is done to: a hot path that looked at every file of a layer at each create made a build of 40000 files take twice as long as one of 20000, and nothing that a test of a few files does shows that.  The check is a ratio between two sizes taken in one run, which a shared machine's speed does not move, and not a time, which it does.
package scaling

import (
	"runtime"
	"testing"
	"time"
)

const (
	trial    = 20 * time.Millisecond // each timing runs at least this long
	trials   = 5                     // the least of this many is the cost
	attempts = 3                     // a ratio over the limit is taken again this many times, and fails only if every one is over
)

// clock is what a time is taken by: the wall clock, except in the tests of the guard itself, which give it one that the operations they make up move on by their cost.  What they ask of the guard is whether it tells a cost that grows from one that does not, which a wall clock on a machine that is busy cannot be asked: a process that is starved has trials that run across the gaps in its time, and an operation that is long enough to fall within one has a time of its own.
var clock = time.Now

// Op is one operation, whose time is taken.  Its error stops the measurement.
type Op func() error

// Build makes what the operation is done to, with the size that is asked, and returns the operation.
type Build func(tb testing.TB, size int) Op

// Level fails tb if the operation that build makes for large is more than limit times as slow as the one it makes for small.  Linear growth between the sizes is large/small, so a limit of half of that tells it from what stays level, with room for the cache of a larger working set.
func Level(tb testing.TB, small, large int, limit float64, build Build) {
	tb.Helper()
	ops := [2]Op{build(tb, small), build(tb, large)}
	var ratio float64
	for attempt := 1; attempt <= attempts; attempt++ {
		var cost [2]time.Duration
		for i, op := range ops {
			var err error
			if cost[i], err = least(op); err != nil {
				tb.Fatal(err)
			}
		}
		ratio = float64(cost[1]) / float64(cost[0])
		tb.Logf("%d against %d: %v and %v an operation, %.2f times (the limit is %.1f)", large, small, cost[1], cost[0], ratio, limit)
		if ratio <= limit {
			return
		}
	}
	tb.Errorf("an operation at %d takes %.1f times as long as at %d, which is over %.1f in each of %d tries: it grows with the size", large, ratio, small, limit, attempts)
}

// least is the time of one operation, the least of several runs of enough of them to take a trial each.
func least(op Op) (time.Duration, error) {
	runtime.GC()
	n := 1
	best := time.Duration(-1)
	for run := 0; run < trials; {
		start := clock()
		for i := 0; i < n; i++ {
			if err := op(); err != nil {
				return 0, err
			}
		}
		elapsed := clock().Sub(start)
		if elapsed < trial && best < 0 { // the first runs find how many make a trial
			n *= 2
			continue
		}
		if per := elapsed / time.Duration(n); best < 0 || per < best {
			best = per
		}
		run++
	}
	return best, nil
}
