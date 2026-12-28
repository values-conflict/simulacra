//go:build linux && !posix_trap

package compat

import (
	_ "embed"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

//go:embed testdata/socks_sock.c
var socksSockSource string

// socksListeners makes what the sockets program is given of the host: a socket that something is listening on, and a directory that is too deep for the path of a socket in it to be an address, with two of them in it (one that may not be written to).  The listeners are made by the test, so that they are the host's own and no guest's.
func socksListeners(t *testing.T) (hostSocket, deepDir string) {
	t.Helper()
	dir := t.TempDir()
	hostSocket = filepath.Join(dir, "host.sock")
	listen := func(path string) net.Listener {
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() }) //nolint:errcheck // a socket of the test
		return l
	}
	listen(hostSocket)
	deepDir = dir
	for i := range 3 {
		deepDir = filepath.Join(deepDir, strings.Repeat("d", 60)+fmt.Sprint(i))
	}
	if err := os.MkdirAll(deepDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// the sockets are made by the descriptor of the directory, whose path is short
	f, err := os.Open(deepDir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only
	for _, name := range []string{"long", "long-ro"} {
		listen(fmt.Sprintf("/proc/self/fd/%d/%s", f.Fd(), name))
	}
	if err := os.Chmod(filepath.Join(deepDir, "long-ro"), 0o444); err != nil {
		t.Fatal(err)
	}
	return hostSocket, deepDir
}

// The sockets program binds, connects, accepts and passes messages on unix sockets, by names of a path and abstract ones, and says what each call answered, and the names and the identities that it was told of.
func TestSocksSockets(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "socks_sock", commonSource+socksSockSource)
	hostSocket, deepDir := socksListeners(t)
	compare(t, "socks_sock", program, simulacraCommand(t, dir), "", hostSocket, deepDir)
}

//go:embed testdata/socks_proc.c
var socksProcSource string

// The processes program names processes, groups and threads, by numbers that are some and numbers that are none, in the calls that wait for them, signal them, read what they may do and what their limits are, and says what each answered.
func TestSocksProcesses(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "socks_proc", commonSource+socksProcSource)
	compare(t, "socks_proc", program, simulacraCommand(t, dir), "")
}

func init() {
	// what the supervisor answers of the sockets that it makes for a guest, and of the processes it keeps the numbers of
	everywhere := func(m map[string]string) map[string]map[string]string {
		return map[string]map[string]string{"in-memory": m, "directory-layer": m, "bare": m}
	}
	const littleRoom = "the kernel is given no more room for a name than the guest gave, and what it writes of the real path of the socket (the supervisor made it, in a directory of its own) is a beginning that cannot be told from another's: the length is the real path's, and what is written is blanked, where the kernel says the length of the name that was bound"
	const sendmmsg = "sendmmsg sends the first of its messages, and says that it sent one (see handleSendHeader): a caller is to expect fewer sent than asked, which it asks again for"
	const longHostPath = "a bind in a directory layer is made at the real path of the host, which an address holds 107 bytes of: a name in a directory that is deeper than that is ENAMETOOLONG, where the kernel binds it by the relative name"
	const groupOwner = "a descriptor's owner that is a group of processes is refused (EPERM) until process groups are virtual (phase 6), since the host's group reaches the processes outside the simulation"
	sockets := everywhere(merge(map[string]string{
		"little-room-length-is-the-name's": littleRoom,
		"sendmmsg-two":                     sendmmsg,
		"sendmmsg-length-of-the-second":    sendmmsg,
	}, nil))
	for _, layer := range []string{"directory-layer", "bare"} {
		sockets[layer] = merge(merge(map[string]string{}, sockets[layer]), map[string]string{
			"bind-to-a-name-with-no-end":    longHostPath,
			"connect-to-a-name-with-no-end": "the name was not bound (a bind in a directory layer is refused when the real path is long), so there is no socket for the kernel to refuse a connection to",
		})
	}
	knownDifferences["socks_sock"] = sockets
	knownDifferences["socks_proc"] = everywhere(map[string]string{
		"setown-ex-the-group": groupOwner,
		"setown-the-group":    groupOwner,
	})
}
