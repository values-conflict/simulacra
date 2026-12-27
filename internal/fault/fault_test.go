package fault

import (
	"errors"
	"testing"
)

func TestAtAsksThePlanInUse(t *testing.T) {
	if err := At(Ptrace, 1, 0); err != nil {
		t.Fatalf("no plan in use: %v", err)
	}
	boom := errors.New("boom")
	var seen []Point
	done := Use(func(p Point, pid int, op uintptr) error {
		seen = append(seen, p)
		if p == WriteMem && pid == 7 {
			return boom
		}
		return nil
	})
	if err := At(ReadMem, 7, 0); err != nil {
		t.Errorf("a plan that lets a read be made: %v", err)
	}
	if err := At(WriteMem, 8, 0); err != nil {
		t.Errorf("a plan that lets another task's write be made: %v", err)
	}
	if err := At(WriteMem, 7, 0); err != boom {
		t.Errorf("a plan that fails a write: %v", err)
	}
	if len(seen) != 3 || seen[0] != ReadMem || seen[2] != WriteMem {
		t.Errorf("the plan was asked of %v", seen)
	}

	// one at a time, and none once it is done
	func() {
		defer func() {
			if recover() == nil {
				t.Error("a second plan in use at once was not refused")
			}
		}()
		Use(func(Point, int, uintptr) error { return nil })
	}()
	done()
	done() // as often as it is called
	if err := At(WriteMem, 7, 0); err != nil {
		t.Errorf("a plan that is done: %v", err)
	}
	Use(func(Point, int, uintptr) error { return nil })() // and the next may be put in use
}

func TestPointsAreNamed(t *testing.T) {
	for _, p := range []Point{Ptrace, ReadMem, WriteMem, 0} {
		if p.String() == "" {
			t.Errorf("point %d has no name", p)
		}
	}
	if Point(0).String() != "unknown" {
		t.Errorf("Point(0) is %q", Point(0))
	}
}
