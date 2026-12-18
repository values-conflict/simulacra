//go:build linux && !posix_trap

package process_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
)

// simulations sharing a host process must each see only their own tasks' events
func TestConcurrentSimulations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	supervisable.Require(t, "/bin/sh")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rt := newRT()
			defer rt.Close()
			result, err := rt.Run(ctx, "/bin/sh", "-c", "for i in 1 2 3 4 5 6 7 8; do /bin/true || exit 1; done; exit 7")
			if err != nil || result.ExitCode != 7 {
				t.Errorf("simulation %d: %+v, %v; want exit 7", i, result, err)
			}
		}()
	}
	wg.Wait()
}
