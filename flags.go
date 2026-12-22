package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime/pprof"
	"sync"

	"github.com/spf13/pflag"

	"github.com/values-conflict/simulacra/pkg/envs"
)

// envFlag collects --env and --env-unset into one list, preserving their relative order on the command line.
type envFlag struct {
	changes *[]envs.Change
	parse   func(string) (envs.Change, error)
}

func (f envFlag) Set(arg string) error {
	c, err := f.parse(arg)
	if err != nil {
		return err
	}
	*f.changes = append(*f.changes, c)
	return nil
}

func (f envFlag) String() string { return "" }
func (f envFlag) Type() string   { return "KEY[=VAL]" }

// onceFlag makes a second occurrence of a single-valued flag an error.
type onceFlag struct {
	pflag.Value
	seen bool
}

func (f *onceFlag) Set(arg string) error {
	if f.seen {
		return errors.New("may only be specified once")
	}
	f.seen = true
	return f.Value.Set(arg)
}

// singleValued applies onceFlag to the named flags.
func singleValued(flags *pflag.FlagSet, names ...string) {
	for _, name := range names {
		flag := flags.Lookup(name)
		flag.Value = &onceFlag{Value: flag.Value}
	}
}

// failsafeWriter carries log output until a write fails, then says so once on stderr and discards the rest: logs are observability, not correctness.
type failsafeWriter struct {
	mu     sync.Mutex
	w      io.Writer
	failed bool
}

func (f *failsafeWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.failed {
		if _, err := f.w.Write(p); err != nil {
			f.failed = true
			fmt.Fprintf(os.Stderr, "simulacra: log write failed: %v; further log output will be discarded\n", err)
		}
	}
	return len(p), nil
}

// startCPUProfile starts a CPU profile of this process into the file at path, which is created (or emptied), and returns what ends it: stop writes the profile out and closes the file, and may be called more than once, since an exit that skips the deferred calls has to call it itself.  An empty path profiles nothing.
//
// What it samples is the supervisor and nothing else: the guest is a process of its own, which no sample of this one reaches, so the profile is of the cost of serving a guest and not of what the guest does.  It is CPU time, too: the time that the supervisor spends waiting for the guest is not in it.
func startCPUProfile(path string) (stop func(), err error) {
	if path == "" {
		return func() {}, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("--cpuprofile: %w", err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		f.Close() //nolint:errcheck // the profile is what failed
		return nil, fmt.Errorf("--cpuprofile: %w", err)
	}
	return sync.OnceFunc(func() {
		pprof.StopCPUProfile()
		if err := f.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "simulacra: --cpuprofile: %v\n", err)
		}
	}), nil
}

// newLogHandler builds the log handler for --log-output: "" is stderr, "-" is stdout, "/dev/null" discards, and anything else is a file to create.  close releases that file.
func newLogHandler(output string, level slog.Level) (handler slog.Handler, close func(), err error) {
	var w io.Writer
	close = func() {}
	switch output {
	case "/dev/null":
		return slog.DiscardHandler, close, nil
	case "":
		w = os.Stderr
	case "-":
		w = os.Stdout
	default:
		f, err := os.Create(output)
		if err != nil {
			return nil, close, fmt.Errorf("open log output: %w", err)
		}
		w, close = f, func() { f.Close() } //nolint:errcheck // nothing to do about it at exit
	}
	return slog.NewTextHandler(&failsafeWriter{w: w}, &slog.HandlerOptions{Level: level}), close, nil
}
