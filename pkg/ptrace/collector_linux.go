//go:build linux

// Wait event collection.  wait4(-1) reports on every child and tracee of the whole process, so one process-wide loop collects and routes each event to the simulation that owns the task.  Per-simulation loops would steal each other's events.

package ptrace

import (
	"log/slog"
	"sync"
	"syscall"
	"time"
)

type collector struct {
	mu      sync.Mutex
	changed *sync.Cond
	// generation counts changes that may give an idle loop something to do
	generation uint64
	running    bool
	active     int // simulations currently running

	owners    map[int]*supervisor // by host TID
	unclaimed map[int][]stop      // events that arrived before their task was claimed
	firstSeen map[int]time.Time   // when the first of those came, for each

	// wait4 is syscall.Wait4; a test replaces it
	wait4 func(pid int, wstatus *syscall.WaitStatus, options int, rusage *syscall.Rusage) (int, error)
}

var waits = newCollector()

// clockNow is the time that the collector dates its unclaimed tasks by; a test replaces it.
var clockNow = time.Now

func newCollector() *collector {
	c := &collector{owners: make(map[int]*supervisor), unclaimed: make(map[int][]stop), firstSeen: make(map[int]time.Time), wait4: syscall.Wait4}
	c.changed = sync.NewCond(&c.mu)
	return c
}

func (c *collector) notifyLocked() {
	c.generation++
	c.changed.Broadcast()
}

// join registers a running simulation, starting the loop if needed.
func (c *collector) join() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active++
	c.notifyLocked()
	if !c.running {
		c.running = true
		go c.run()
	}
}

// leave unregisters a simulation.  The loop ends once none remain and it owns no task left to reap.
func (c *collector) leave() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active--
	if c.active == 0 {
		clear(c.unclaimed)
		clear(c.firstSeen)
	}
	c.notifyLocked()
}

// claim routes events for hostTID to s, including any that already arrived.
func (c *collector) claim(hostTID int, s *supervisor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.owners[hostTID] = s
	for _, ev := range c.unclaimed[hostTID] {
		c.routeLocked(ev)
	}
	delete(c.unclaimed, hostTID)
	delete(c.firstSeen, hostTID)
	c.notifyLocked()
}

// strays are the tasks that have stopped, been waited for, and not been claimed for longer than d: a task that its parent's event was to tell of, and that the event never did (see [supervisor.adoptStrays]).
func (c *collector) strays(d time.Duration) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	var tids []int
	for tid, evs := range c.unclaimed {
		if clockNow().Sub(c.firstSeen[tid]) < d {
			continue
		}
		for _, ev := range evs {
			if ev.wstatus.Stopped() { // what is left of a child that is not the simulation's is its exit
				tids = append(tids, tid)
				break
			}
		}
	}
	return tids
}

// disown forgets a task that vanished without reporting an exit.
func (c *collector) disown(hostTID int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.owners, hostTID)
}

func (c *collector) routeLocked(ev stop) {
	owner, ok := c.owners[ev.pid]
	if !ok {
		if c.active > 0 {
			if _, waiting := c.unclaimed[ev.pid]; !waiting {
				c.firstSeen[ev.pid] = clockNow()
			}
			c.unclaimed[ev.pid] = append(c.unclaimed[ev.pid], ev)
		}
		return
	}
	if ev.wstatus.Exited() || ev.wstatus.Signaled() {
		delete(c.owners, ev.pid) // the ID may be reused from here on
	}
	owner.deliver(ev)
}

func (c *collector) run() {
	for {
		c.mu.Lock()
		// Waiting while no task is owned could only reach a child that is not the simulation's, such as the compiler the next test starts in the moment between a simulation's last task being reaped and its leaving.  A task not owned yet loses nothing: the kernel keeps its stops until it is claimed, which wakes the loop.
		for c.active > 0 && len(c.owners) == 0 {
			c.changed.Wait()
		}
		if c.active == 0 && len(c.owners) == 0 {
			c.running = false
			c.mu.Unlock()
			return
		}
		generation := c.generation
		c.mu.Unlock()

		var ev stop
		pid, err := c.wait4(-1, &ev.wstatus, syscall.WALL, &ev.rusage)
		if err == syscall.EINTR {
			continue
		}

		c.mu.Lock()
		if err == nil {
			ev.pid = pid
			c.routeLocked(ev)
			c.mu.Unlock()
			continue
		}
		if err != syscall.ECHILD {
			slog.Error("wait4", "err", err)
		}
		if c.active == 0 {
			clear(c.owners) // nothing is left to reap, whatever was owned
		}
		// nothing to wait for: sleep until that can have changed
		for c.generation == generation && c.active > 0 {
			c.changed.Wait()
		}
		c.mu.Unlock()
	}
}

// deliver queues a wait event for the simulation's tracer goroutine.  It never blocks: the collector serves every simulation.
func (s *supervisor) deliver(ev stop) {
	s.stopsMu.Lock()
	s.stops = append(s.stops, ev)
	s.stopsMu.Unlock()
	select {
	case s.stopsReady <- struct{}{}:
	default:
	}
}

func (s *supervisor) takeStops() []stop {
	s.stopsMu.Lock()
	defer s.stopsMu.Unlock()
	stops := s.stops
	s.stops = nil
	return stops
}
