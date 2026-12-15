package main

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestSignalName(t *testing.T) {
	for sig, want := range map[os.Signal]string{
		syscall.SIGHUP: "SIGHUP", syscall.SIGINT: "SIGINT", syscall.SIGQUIT: "SIGQUIT", syscall.SIGTERM: "SIGTERM",
		syscall.SIGUSR1: "SIGUSR1", syscall.SIGUSR2: "SIGUSR2", syscall.SIGALRM: "SIGALRM", syscall.SIGCONT: "SIGCONT",
	} {
		if got := signalName(sig); got != want {
			t.Errorf("signalName(%v) = %q, want %q", sig, got, want)
		}
	}
	// every forwarded signal must have an explicit name, or the control protocol would be sent Go's prose ("terminated")
	for _, sig := range forwardedSignals {
		if n := signalName(sig); len(n) < 4 || n[:3] != "SIG" {
			t.Errorf("forwarded signal %v maps to %q", sig, n)
		}
	}
}

func TestFallbackOnlyTerminating(t *testing.T) {
	for sig, want := range map[os.Signal]bool{
		syscall.SIGINT: true, syscall.SIGTERM: true, syscall.SIGHUP: true, syscall.SIGQUIT: true,
		syscall.SIGUSR1: false, syscall.SIGUSR2: false, syscall.SIGALRM: false, syscall.SIGCONT: false,
	} {
		cancelled := false
		fallback(sig, func() { cancelled = true })
		if cancelled != want {
			t.Errorf("fallback(%v) cancelled = %v, want %v", sig, cancelled, want)
		}
	}
}

func TestPipeListener(t *testing.T) {
	ln := newPipeListener()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- c
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := ln.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	srv := <-accepted
	go srv.Write([]byte("x"))
	buf := make([]byte, 1)
	if _, err := cli.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatalf("pipe round trip = %q, %v", buf, err)
	}

	ln.Close()
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close = %v, want net.ErrClosed", err)
	}
	if _, err := ln.dial(ctx); !errors.Is(err, net.ErrClosed) {
		t.Errorf("dial after Close = %v, want net.ErrClosed", err)
	}
}
