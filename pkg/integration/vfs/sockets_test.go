//go:build linux && !posix_trap

package vfs_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// socketGuest reaches the sockets the host serves in its root at /run, and no others; the host path of one outside it is its argument, compiled in as OUTSIDE.
const socketGuest = `
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define WANT(call, err) do { errno = 0; long got = (long)(call); \
	if ((err) ? (got != -1 || errno != (err)) : got < 0) { fprintf(stderr, "line %d: %s = %ld (%s), want %s\n", __LINE__, #call, got, strerror(errno), (err) ? strerror(err) : "success"); return 1; } } while (0)

static struct sockaddr_un at(const char *path) {
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	strncpy(a.sun_path, path, sizeof a.sun_path - 1);
	return a;
}

/* connects to path and reads the server's greeting */
static int greeted(const char *path) {
	struct sockaddr_un a = at(path);
	char buf[16] = "";
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	int ok = !connect(s, (void *)&a, sizeof a) && read(s, buf, sizeof buf - 1) > 0 && !strcmp(buf, "hello");
	int err = errno;
	close(s);
	errno = err;
	return ok ? 0 : -1;
}

static struct sockaddr_un flipping;
static volatile int stop;

static void *flip(void *unused) {
	while (!stop) {
		memcpy(flipping.sun_path, OUTSIDE, sizeof OUTSIDE);
		memcpy(flipping.sun_path, "/run/server.sock", 17);
	}
	return 0;
}

int main(void) {
	WANT(greeted("/run/server.sock"), 0);
	WANT(greeted(OUTSIDE), ENOENT); /* it is only on the host */
	if (chdir("/run")) return 3;
	WANT(greeted("server.sock"), 0);
	WANT(greeted("/run/link.sock"), 0); /* an absolute link stays in the root */

	/* every way of naming a datagram's destination */
	int d = socket(AF_UNIX, SOCK_DGRAM, 0);
	struct sockaddr_un to = at("/run/dgram.sock"), out = at(OUTSIDE);
	WANT(sendto(d, "sendto", 6, 0, (void *)&to, sizeof to), 0);
	WANT(sendto(d, "x", 1, 0, (void *)&out, sizeof out), ENOENT);
	struct iovec iov[3] = {{"sendmsg", 7}, {"many-1", 6}, {"many-two", 8}};
	struct msghdr msg = { .msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &iov[0], .msg_iovlen = 1 };
	WANT(sendmsg(d, &msg, 0), 0);
	msg.msg_name = &out;
	WANT(sendmsg(d, &msg, 0), ENOENT);
	if (msg.msg_name != &out || msg.msg_namelen != sizeof out) { fprintf(stderr, "the header was changed\n"); return 1; }
	struct mmsghdr many[2] = {
		{ .msg_hdr = { .msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &iov[1], .msg_iovlen = 1 } },
		{ .msg_hdr = { .msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &iov[2], .msg_iovlen = 1 } },
	};
	for (int sent = 0, n; sent < 2; sent += n) { /* fewer than asked may go at once */
		WANT(n = sendmmsg(d, many + sent, 2 - sent, 0), 0);
	}
	if (many[0].msg_len != 6 || many[1].msg_len != 8) { fprintf(stderr, "lengths %u %u\n", many[0].msg_len, many[1].msg_len); return 1; }

	/* connected sockets need no address */
	WANT(connect(d, (void *)&to, sizeof to), 0);
	iov[0] = (struct iovec){"connected", 9};
	msg.msg_name = 0;
	msg.msg_namelen = 0;
	WANT(sendmsg(d, &msg, 0), 0);

	/* nothing is created */
	struct sockaddr_un fresh = at("/run/new.sock"), taken = at("/run/server.sock");
	WANT(bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&fresh, sizeof fresh), EROFS);
	WANT(bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&taken, sizeof taken), EADDRINUSE);

	/* abstract names and other families are the kernel's */
	struct sockaddr_un abstract = { .sun_family = AF_UNIX };
	int length = offsetof(struct sockaddr_un, sun_path) + 1 + snprintf(abstract.sun_path + 1, sizeof abstract.sun_path - 1, "simulacra-test-%s", NONCE);
	int server = socket(AF_UNIX, SOCK_STREAM, 0);
	WANT(bind(server, (void *)&abstract, length), 0);
	WANT(listen(server, 1), 0);
	WANT(connect(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&abstract, length), 0);
	struct sockaddr_in loop = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof loop;
	int u = socket(AF_INET, SOCK_DGRAM, 0);
	WANT(bind(u, (void *)&loop, sizeof loop), 0);
	WANT(getsockname(u, (void *)&loop, &len), 0);
	char buf[8] = "";
	WANT(sendto(u, "self", 4, 0, (void *)&loop, sizeof loop), 0);
	WANT(recv(u, buf, sizeof buf, 0), 0);
	WANT(connect(u, (void *)&loop, 200), EINVAL);
	WANT(connect(u, (void *)1, sizeof loop), EFAULT);

	/* another thread rewriting the address cannot get it past the check */
	flipping = at("/run/server.sock");
	pthread_t t;
	pthread_create(&t, 0, flip, 0);
	for (int i = 0; i < 500; i++) {
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		/* an address caught half rewritten may name nothing, or something below the socket */
		if (connect(s, (void *)&flipping, sizeof flipping) && errno != ENOENT && errno != ENOTDIR && errno != ECONNREFUSED) { fprintf(stderr, "racing connect: %s\n", strerror(errno)); return 1; }
		close(s);
	}
	stop = 1;
	pthread_join(t, 0);
	return 0;
}
`

// serveSockets listens in dir, greeting every stream connection and collecting datagrams, and then moves the sockets to dest.
func serveSockets(t *testing.T, dest string) (datagrams <-chan string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sock") // short enough for the test itself to bind
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck
	listener, err := net.Listen("unix", filepath.Join(dir, "server.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() }) //nolint:errcheck
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello")) //nolint:errcheck // the guest reports what it gets
			c.Close()                //nolint:errcheck
		}
	}()
	packets, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, "dgram.sock"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { packets.Close() }) //nolint:errcheck
	received := make(chan string, 16)
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := packets.Read(buf)
			if err != nil {
				return
			}
			received <- string(buf[:n])
		}
	}()
	for _, name := range []string{"server.sock", "dgram.sock"} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(dest, name)); err != nil {
			t.Skipf("the test's temporary directories are on different filesystems: %v", err)
		}
	}
	return received
}

func TestUnixSockets(t *testing.T) {
	for name, tt := range map[string]struct{ prefix, skip string }{
		"short paths": {"r", ""},
		// it fails closed (EACCES) rather than reaching anything it should not
		"host paths too long for an address": {strings.Repeat("long-", 24), "a socket whose host path does not fit an address is reached through /proc/SUPERVISOR/fd/N, which a non-dumpable supervisor forbids until descriptors are injected (Phase 8; PHASES.md, Phase 2 gaps)"},
	} {
		t.Run(name, func(t *testing.T) {
			if tt.skip != "" {
				t.Skip(tt.skip)
			}
			root := filepath.Join(t.TempDir(), tt.prefix)
			for _, dir := range []string{"run", "proc"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			datagrams := serveSockets(t, filepath.Join(root, "run"))
			if err := os.Symlink("/run/server.sock", filepath.Join(root, "run/link.sock")); err != nil {
				t.Fatal(err)
			}

			outsideDir, err := os.MkdirTemp("", "out")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(outsideDir) }) //nolint:errcheck
			outside := filepath.Join(outsideDir, "host.sock")
			listener, err := net.Listen("unix", outside)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close() //nolint:errcheck
			var reached atomic.Int32
			go func() {
				for {
					c, err := listener.Accept()
					if err != nil {
						return
					}
					reached.Add(1)
					c.Close() //nolint:errcheck
				}
			}()

			build := t.TempDir()
			guest := filepath.Join(root, "guest")
			compileC(t, build, guest, socketGuest, "-static", fmt.Sprintf("-DOUTSIDE=%q", outside), fmt.Sprintf("-DNONCE=%q", filepath.Base(outsideDir)))
			runGuestProgram(t, privateRoot(root), "/guest")

			var got []string
			for len(got) < 5 {
				select {
				case d := <-datagrams:
					got = append(got, d)
				case <-time.After(5 * time.Second):
					t.Fatalf("datagrams received: %q", got)
				}
			}
			if want := []string{"sendto", "sendmsg", "many-1", "many-two", "connected"}; !slices.Equal(got, want) {
				t.Errorf("datagrams = %q, want %q", got, want)
			}
			if n := reached.Load(); n != 0 {
				t.Errorf("the guest reached the socket outside its root %d times", n)
			}
		})
	}
}
