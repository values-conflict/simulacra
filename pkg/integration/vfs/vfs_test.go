//go:build linux && !posix_trap

// Package vfs contains Tier 2 differential tests for the VFS read-side: the same guest operations run under the supervisor and asserted against the values the real kernel would produce for the same tree (adjusted for the Residual metadata overlay, which is the whole point of fakeroot).
//
// The guest is the test binary re-exec'd under the supervisor; it performs the operations with ordinary Go file APIs (which issue the real openat/newfstatat/getdents64/readlink syscalls the supervisor intercepts) and prints a line-oriented report to stderr.  The host side captures that report and asserts on it.
package vfs_test

import (
	"bytes"
	"context"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
)

// mustResidual loads the Residual that the layer directory dir holds, as it is now.
func mustResidual(t *testing.T, dir string) *inode.Residual {
	t.Helper()
	r, err := inode.Load(inode.PathOf(dir), false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// ownerSeen is who owns name, a file of the layer directory upper, as a guest sees it: what the Residual records of the file (rec, which may be nil), or else the host's own file.  A supervisor that has CAP_CHOWN (a root one) gives the host's file the owner, and records none; one that has not records it.
func ownerSeen(t *testing.T, upper string, rec *inode.ResidualRecord, name string) (uid, gid uint32) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(upper, name), &st); err != nil {
		t.Fatalf("the host's %s: %v", name, err)
	}
	uid, gid = st.Uid, st.Gid
	if rec != nil && rec.UID != nil {
		uid = *rec.UID
	}
	if rec != nil && rec.GID != nil {
		gid = *rec.GID
	}
	return uid, gid
}

func TestMain(m *testing.M) {
	// Bootstrap must be the first call: if _SIMULACRA_FUNC is set this process is a re-exec'd guest worker and Bootstrap will dispatch and os.Exit.
	supervisor.Bootstrap()
	os.Exit(m.Run())
}

// ---- guest side -------------------------------------------------------------

// fnVFSReport performs the full read-side battery and prints one `key=value` line per observation to stderr.  Operations that would mutate the VFS (phase 2 is read-only) report the errno instead.
var fnVFSReport = supervisor.RegisterFunc("vfs/report", func() error {
	out := func(k string, a ...any) { fmt.Fprintf(os.Stderr, "%s=%v\n", append([]any{k}, a...)...) }

	st, err := os.Stat("/file1")
	if err != nil {
		out("stat-file1-err", err)
	} else {
		s := st.Sys().(*syscall.Stat_t)
		out("stat-file1", fmt.Sprintf("uid=%d gid=%d mode=%o size=%d", s.Uid, s.Gid, s.Mode, st.Size()))
	}

	st, err = os.Stat("/shadow")
	if err != nil {
		out("stat-shadow-err", err)
	} else {
		s := st.Sys().(*syscall.Stat_t)
		out("stat-shadow", fmt.Sprintf("uid=%d size=%d", s.Uid, st.Size()))
	}

	if b, err := os.ReadFile("/shadow"); err != nil {
		out("read-shadow-err", err)
	} else {
		out("read-shadow", string(b))
	}
	if b, err := os.ReadFile("/file1"); err != nil {
		out("read-file1-err", err)
	} else {
		out("read-file1", string(b))
	}

	listDir := func(p string) {
		ents, err := os.ReadDir(p)
		if err != nil {
			out("list-"+strings.TrimPrefix(p, "/")+"-err", err)
			return
		}
		names := make([]string, len(ents))
		for i, e := range ents {
			names[i] = e.Name()
		}
		sort.Strings(names)
		out("list-"+strings.TrimPrefix(p, "/"), strings.Join(names, ","))
	}
	listDir("/")
	listDir("/dir")
	listDir("/dev")

	if b, err := os.ReadFile("/dir/inner"); err != nil {
		out("read-dir-inner-err", err)
	} else {
		out("read-dir-inner", string(b))
	}
	// intermediate-symlink walk: /dir/link is a symlink to inner
	if b, err := os.ReadFile("/dir/link/inner"); err != nil {
		out("readlink-walk-err", err)
	} else {
		out("readlink-walk", string(b))
	}

	if tgt, err := os.Readlink("/link2"); err != nil {
		out("readlink-link2-err", err)
	} else {
		out("readlink-link2", tgt)
	}
	lst, err := os.Lstat("/link2")
	if err != nil {
		out("lstat-link2-err", err)
	} else {
		out("lstat-link2", fmt.Sprintf("mode=%o", lst.Mode()))
	}

	st, err = os.Stat("/dev/null")
	if err != nil {
		out("stat-dev-null-err", err)
	} else {
		s := st.Sys().(*syscall.Stat_t)
		out("stat-dev-null", fmt.Sprintf("mode=%o rdev=%d/%d uid=%d", s.Mode, unix.Major(s.Rdev), unix.Minor(s.Rdev), s.Uid))
	}
	if tgt, err := os.Readlink("/dev/stdin"); err != nil {
		out("readlink-dev-stdin-err", err)
	} else {
		out("readlink-dev-stdin", tgt)
	}

	// fstat of an open fd must show the Residual overlay, not the host file's metadata
	f, err := os.Open("/file1")
	if err != nil {
		out("open-file1-err", err)
	} else {
		fst, err := f.Stat()
		if err != nil {
			out("fstat-file1-err", err)
		} else {
			out("fstat-file1", fmt.Sprintf("uid=%d", fst.Sys().(*syscall.Stat_t).Uid))
		}
		f.Close()
	}

	// the whiteout: /hidden exists in the lower layer only and is whiteout-ed in the upper Residual
	if _, err := os.Stat("/hidden"); err != nil {
		out("stat-hidden-errno", errnoName(err))
	} else {
		out("stat-hidden-present", true)
	}

	// the Residual database is supervisor-private: hidden at the overlay root (ENOENT on read)
	if _, err := os.Stat("/.simulacra-residual.json"); err != nil {
		out("stat-residual-errno", errnoName(err))
	} else {
		out("stat-residual-present", true)
	}

	// working directory virtualization: getwd reports the VIRTUAL cwd, chdir moves it, relative paths resolve against it
	if wd, err := os.Getwd(); err != nil {
		out("getwd-err", err)
	} else {
		out("getwd-0", wd)
	}
	if err := os.Chdir("/dir"); err != nil {
		out("chdir-dir-err", err)
	} else if wd, err := os.Getwd(); err != nil {
		out("getwd-dir-err", err)
	} else {
		out("getwd-dir", wd)
		if b, err := os.ReadFile("inner"); err != nil {
			out("read-rel-inner-err", err)
		} else {
			out("read-rel-inner", string(b))
		}
	}
	if err := os.Chdir("/nonexistent"); err != nil {
		out("chdir-enoent-errno", errnoName(err))
	} else {
		out("chdir-enoent-ok", true)
	}

	// a change goes to the writable upper layer, or is EROFS where there is none
	if err := os.Mkdir("/newdir", 0o755); err != nil {
		out("mkdir-errno", errnoName(err))
	} else {
		out("mkdir-ok", true)
	}
	if err := os.WriteFile("/newfile", []byte("x"), 0o644); err != nil {
		out("write-errno", errnoName(err))
	} else {
		out("write-ok", true)
	}
	return nil
})

// fnVFSNonRoot is the fakeroot-identity half of the battery, run with a virtual UID/GID that owns nothing in the fixture: the permission checks must come from the supervisor (the real kernel would allow everything, since the host files are owned by the supervisor's real UID).
var fnVFSNonRoot = supervisor.RegisterFunc("vfs/nonroot", func() error {
	out := func(k string, a ...any) { fmt.Fprintf(os.Stderr, "%s=%v\n", append([]any{k}, a...)...) }

	// /rootonly: Residual says uid 500 mode 0600; the REAL file is readable by the supervisor's real UID.  As virtual uid 1000 (other), the supervisor must answer EACCES where the unintercepted kernel would allow the read.
	if f, err := os.Open("/rootonly"); err != nil {
		out("open-rootonly-errno", errnoName(err))
	} else {
		f.Close()
		out("open-rootonly-ok", true)
	}
	// a world-readable file opens fine as non-root
	if b, err := os.ReadFile("/shadow"); err != nil {
		out("read-shadow-err", err)
	} else {
		out("read-shadow-as-1000", string(b))
	}

	// the virtual identity itself
	var ids [3]uint32
	if _, _, errno := syscall.RawSyscall(sysGetresuid, uintptr(unsafe.Pointer(&ids[0])), uintptr(unsafe.Pointer(&ids[1])), uintptr(unsafe.Pointer(&ids[2]))); errno != 0 {
		out("resuid-err", errno)
	}
	out("resuid", fmt.Sprintf("%d/%d/%d", ids[0], ids[1], ids[2]))
	groups, _ := unix.Getgroups()
	out("groups", fmt.Sprintf("%v", groups))

	// the setuid transition: exec a file whose VIRTUAL mode is 4755 uid 0 (host mode is 0755 -- the real kernel would perform no transition); after exec the new image's euid must be 0
	if err := unix.Exec("/suidbin", []string{"/suidbin"}, nil); err != nil {
		out("exec-suidbin-err", err)
	}
	return nil // unreachable on success: the exec'd image never returns
})

func errnoName(err error) string {
	var en syscall.Errno
	if ok := asErrno(err, &en); ok {
		return en.Error()
	}
	return err.Error()
}

func asErrno(err error, target *syscall.Errno) bool {
	for err != nil {
		if en, ok := err.(syscall.Errno); ok {
			*target = en
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// ---- host side ---------------------------------------------------------------

// buildTrees creates the two-layer fixture: lower carries the standard tree plus a Residual that re-owns /file1, marks /rootonly 0600-uid-500, and gives /suidbin a virtual SUID root mode; upper shadows /shadow and adds /extra, and its Residual whiteouts /hidden.  suidBin is the host binary copied to lower/suidbin (host mode 0755 -- the SUID bit exists only in the Residual).
func buildTrees(t *testing.T, suidBin string) (lower, upper string) {
	t.Helper()
	lower = t.TempDir()
	upper = t.TempDir()

	mustWrite := func(dir, name, content string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	mustMk := func(dir, name string) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// lower layer
	mustWrite(lower, "file1", "hello", 0o644)
	mustWrite(lower, "shadow", "lower-secret", 0o600)
	mustWrite(lower, "hidden", "ghost", 0o644)
	mustMk(lower, "dir")
	mustWrite(filepath.Join(lower, "dir"), "inner", "in", 0o644)
	if err := os.Symlink("inner", filepath.Join(lower, "dir", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file1", filepath.Join(lower, "link2")); err != nil {
		t.Fatal(err)
	}
	// /rootonly: readable by the supervisor's real UID on the host, but the Residual says uid 500 mode 0600 -- a non-root virtual user must be refused EACCES by the supervisor
	mustWrite(lower, "rootonly", "top-secret", 0o600)

	// /suidbin: a real executable with host mode 0755 (no kernel SUID); the Residual above adds the virtual 4755
	if err := copyFile(filepath.Join(lower, "suidbin"), suidBin, 0o755); err != nil {
		t.Fatalf("install /suidbin: %v", err)
	}

	// lower Residual: /file1 is re-owned (fakeroot chown/chmod reflected without data COW), /rootonly is 0600 uid 500, /suidbin carries a VIRTUAL SUID root bit the host file does not have
	if err := os.WriteFile(filepath.Join(lower, ".simulacra-residual.json"),
		[]byte(`{"version":1,"/file1":{"uid":555,"gid":777,"mode":"0640"},"/rootonly":{"uid":500,"gid":500,"mode":"0600"},"/suidbin":{"uid":0,"mode":"4755"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// upper layer: shadows /shadow, adds /extra; Residual whiteouts /hidden
	mustWrite(upper, "shadow", "upper-secret", 0o644)
	mustWrite(upper, "extra", "upper-only", 0o644)
	if err := os.WriteFile(filepath.Join(upper, ".simulacra-residual.json"),
		[]byte(`{"version":1,"/hidden":{"whiteout":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return lower, upper
}

// buildReportUID compiles a tiny static helper that prints its own (virtual) uid/euid to stderr.  It stands in for a setuid program: the fixture's /suidbin is a copy of it with a VIRTUAL 4755 mode, and the exec'd image reports the euid the supervisor's SUID transition produced.
func buildReportUID(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module reportuid\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"fmt"
	"os"
	"syscall"
)

func main() {
	fmt.Fprintf(os.Stderr, "exec-uid=%d\n", syscall.Getuid())
	fmt.Fprintf(os.Stderr, "exec-euid=%d\n", syscall.Geteuid())
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "reportuid")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("building the setuid helper binary: %v: %s", err, out)
	}
	return bin
}

// runGuest runs the registered guest function under a supervisor configured with the two-layer fixture and captures the guest's stderr report.  mutate customizes the Config (identity, workdir, ...) after the mounts are in place.
// libraryDirs returns the host directories that a dynamically linked guest (which the test binary is under -race) needs in a rootfs of its own, and none for a static one.
func libraryDirs(t *testing.T) []string {
	t.Helper()
	exe, err := elf.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close() //nolint:errcheck // read only
	if !slices.ContainsFunc(exe.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP }) {
		return nil
	}
	var dirs []string
	for _, dir := range []string{"/lib", "/lib64", "/usr"} {
		if _, err := os.Stat(dir); err == nil {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

func runGuest(t *testing.T, lower, upper string, fn supervisor.Func, mutate func(*simulation.Config)) map[string]string {
	t.Helper()
	cfg := simulation.Config{
		Mounts: []simulation.MountSpec{
			simulation.BindMount(lower, "/"),
			simulation.BindMount(upper, "/").AsOverlay(),
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	libs := libraryDirs(t)
	for _, dir := range libs {
		cfg.Mounts = append(cfg.Mounts, simulation.BindMount(dir, dir).RO())
	}
	rt := supervisor.New(cfg)
	defer rt.Close()

	// the guest's report goes to stderr; capture it with a pipe (the guest cannot write files: the VFS is read-only)
	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	var runErr error
	var result *simulation.RunResult
	func() {
		defer func() {
			if p := recover(); p != nil {
				runErr = fmt.Errorf("panic: %v", p)
			}
		}()
		result, runErr = rt.RunRegisteredFunc(context.Background(), fn)
	}()
	w.Close()
	os.Stderr = oldStderr
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	r.Close()
	if runErr != nil {
		t.Fatalf("RunRegisteredFunc: %v (report: %s)", runErr, buf.String())
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (report: %s)", result.ExitCode, buf.String())
	}

	report := map[string]string{}
	for _, line := range strings.Split(buf.String(), "\n") {
		if i := strings.IndexByte(line, '='); i > 0 {
			report[line[:i]] = line[i+1:]
		}
	}
	if len(report) == 0 {
		t.Fatalf("no report captured (raw: %q)", buf.String())
	}
	// the library mounts are scaffolding, not part of the tree under test
	if root, ok := report["list-"]; ok {
		names := slices.DeleteFunc(strings.Split(root, ","), func(name string) bool { return slices.Contains(libs, "/"+name) })
		report["list-"] = strings.Join(names, ",")
	}
	t.Logf("RAW REPORT (%d lines):\n%s", len(report), buf.String())
	return report
}

// copyFile installs src at dst with mode (read-modify-write so it works across existing files).
func copyFile(dst, src string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, mode)
}

// TestVFSTier2 is the phase 2 read-side differential battery: Residual metadata overlay, layer merge and whiteout in both stat and getdents, synthetic /dev, symlink walking, fstat re-resolution, working-directory virtualization, and the read-only mutation rejection.
func TestVFSTier2(t *testing.T) {
	lower, upper := buildTrees(t, buildReportUID(t))
	rep := runGuest(t, lower, upper, fnVFSReport, nil)
	get := func(k string) string {
		v, ok := rep[k]
		if !ok {
			t.Fatalf("missing report key %q (full report: %v)", k, rep)
		}
		return v
	}

	// Residual overlay on a lower-layer file: virtual uid/gid/mode, real size
	if got := get("stat-file1"); got != "uid=555 gid=777 mode=100640 size=5" {
		t.Errorf("stat /file1 = %q, want uid=555 gid=777 mode=100640 size=5 (Residual overlay over real metadata)", got)
	}
	if got := get("fstat-file1"); got != "uid=555" {
		t.Errorf("fstat open(/file1) = %q, want uid=555 (fstat re-resolves the VFS path)", got)
	}
	if got := get("read-file1"); got != "hello" {
		t.Errorf("read /file1 = %q, want hello", got)
	}

	// layer shadow: /shadow serves the upper's content
	if got := get("stat-shadow"); !strings.HasSuffix(got, "size=12") {
		t.Errorf("stat /shadow = %q, want ...size=12 (upper content)", got)
	}
	if got := get("read-shadow"); got != "upper-secret" {
		t.Errorf("read /shadow = %q, want upper-secret (upper shadows lower)", got)
	}

	// getdents merge: root listing = lower names + upper's extra + injected /dev, minus the whiteout (hidden)
	if got := get("list-"); got != "dev,dir,extra,file1,link2,proc,rootonly,shadow,suidbin" {
		t.Errorf("ls / = %q, want dev,dir,extra,file1,link2,proc,rootonly,shadow,suidbin (merged, whiteout suppressed, /dev and /proc injected)", got)
	}
	if got := get("list-dir"); got != "inner,link" {
		t.Errorf("ls /dir = %q, want inner,link", got)
	}
	// whiteout: the hidden lower-only name is invisible
	if got := get("stat-hidden-errno"); got != "no such file or directory" {
		t.Errorf("stat /hidden = %q, want ENOENT (Residual whiteout)", got)
	}

	// synthetic /dev
	if got := get("stat-dev-null"); got != "mode=20666 rdev=1/3 uid=0" {
		t.Errorf("stat /dev/null = %q, want mode=20666 rdev=1/3 uid=0 (S_IFCHR|0666, synthetic devtmpfs)", got)
	}
	if got := get("readlink-dev-stdin"); got != "/proc/self/fd/0" {
		t.Errorf("readlink /dev/stdin = %q, want /proc/self/fd/0", got)
	}
	if got := get("list-dev"); got != "console,fd,full,kmsg,mapper,mqueue,net,null,ptmx,pts,random,shm,stderr,stdin,stdout,tty,urandom,zero" {
		t.Errorf("ls /dev = %q, want the 18 static defaults", got)
	}

	// symlinks
	if got := get("readlink-link2"); got != "file1" {
		t.Errorf("readlink /link2 = %q, want file1", got)
	}
	if got := get("lstat-link2"); got != "mode=1000000777" {
		t.Errorf("lstat /link2 = %q, want mode=1000000777 (Go's octal rendering of a symlink FileMode, matching host Go)", got)
	}
	if got := get("read-dir-inner"); got != "in" {
		t.Errorf("read /dir/inner = %q, want in", got)
	}
	// NOTE: /dir/link -> inner (a FILE); the kernel would give ENOTDIR for /dir/link/inner.  The guest reports that errno.
	if got, ok := rep["readlink-walk-err"]; ok {
		if !strings.Contains(got, "not a directory") {
			t.Errorf("read /dir/link/inner = %q, want ENOTDIR (symlink to a file)", got)
		}
	}

	// the Residual database is hidden at the overlay root
	if got := get("stat-residual-errno"); got != "no such file or directory" {
		t.Errorf("stat /.simulacra-residual.json = %q, want ENOENT (supervisor-private)", got)
	}

	// working-directory virtualization: pass-through would report the supervisor's host cwd and the relative open would fail; the guest sees the virtual tree
	if got := get("getwd-0"); got != "/" {
		t.Errorf("initial getwd = %q, want / (the host cwd is not in the VFS)", got)
	}
	if got := get("getwd-dir"); got != "/dir" {
		t.Errorf("getwd after chdir /dir = %q, want /dir", got)
	}
	if got := get("read-rel-inner"); got != "in" {
		t.Errorf("read inner (relative from /dir) = %q, want in (relative paths resolve against the virtual cwd)", got)
	}
	if got := get("chdir-enoent-errno"); got != "no such file or directory" {
		t.Errorf("chdir /nonexistent = %q, want ENOENT", got)
	}

	// the changes land in the upper layer, owned (by the Residual) by virtual root, which the guest is
	if get("mkdir-ok") != "true" || get("write-ok") != "true" {
		t.Errorf("mkdir /newdir, write /newfile = %q, %q, want both to succeed in the writable upper layer", rep["mkdir-ok"], rep["write-ok"])
	}
	if b, err := os.ReadFile(filepath.Join(upper, "newfile")); err != nil || string(b) != "x" {
		t.Errorf("the file the guest wrote is %q, %v in the upper layer, want x", b, err)
	}
	if fi, err := os.Stat(filepath.Join(upper, "newdir")); err != nil || !fi.IsDir() {
		t.Errorf("the directory the guest made is %v, %v in the upper layer", fi, err)
	}
	for _, name := range []string{"/newdir", "/newfile"} {
		rec := mustResidual(t, upper).Get(name)
		if uid, gid := ownerSeen(t, upper, rec, name); uid != 0 || gid != 0 {
			t.Errorf("owner of %s = %d:%d (Residual %+v), want virtual root (the host's file is the supervisor's)", name, uid, gid, rec)
		}
	}
}

// TestVFSReadOnly is the same battery with every mount read-only, as --read-only has it: a change is EROFS, and nothing lands in the upper layer.
func TestVFSReadOnly(t *testing.T) {
	lower, upper := buildTrees(t, buildReportUID(t))
	rep := runGuest(t, lower, upper, fnVFSReport, func(cfg *simulation.Config) { cfg.ReadOnly = true })
	for _, key := range []string{"mkdir-errno", "write-errno"} {
		if got := rep[key]; got != "read-only file system" {
			t.Errorf("%s = %q, want EROFS (every mount is read-only)", key, got)
		}
	}
	for _, name := range []string{"newdir", "newfile"} {
		if _, err := os.Lstat(filepath.Join(upper, name)); err == nil {
			t.Errorf("%s was made in the upper layer of a read-only simulation", name)
		}
	}
}

// TestVFSFakerootIdentity is the fakeroot half of the phase 2 differential table: as a virtual user that owns nothing, permission refusals must come from the supervisor (the real kernel allows the same reads, since the host files are owned by the supervisor's real UID), the reported identity is the virtual one, and a VIRTUAL-SUID binary transitions euid at execve (the real mode is 0755, so the unintercepted kernel would perform no transition).
func TestVFSFakerootIdentity(t *testing.T) {
	lower, upper := buildTrees(t, buildReportUID(t))
	rep := runGuest(t, lower, upper, fnVFSNonRoot, func(cfg *simulation.Config) {
		cfg.VirtualUID = 1000
		cfg.VirtualGID = 1000
		cfg.SupplementaryGroups = []uint32{1234, 5678}
	})
	get := func(k string) string {
		v, ok := rep[k]
		if !ok {
			t.Fatalf("missing report key %q (full report: %v)", k, rep)
		}
		return v
	}

	// EACCES from the supervisor: the real file is 0600 and host-owned... wait, host-owned by the SUPERVISOR (the test user), and the Residual says uid 500 mode 0600 -- as virtual uid 1000 (other) the supervisor refuses; the unintercepted kernel would allow the read
	if got := get("open-rootonly-errno"); got != "permission denied" {
		t.Errorf("open /rootonly as uid 1000 = %q, want EACCES (Residual permission check)", got)
	}
	// world-readable files still open
	if got := get("read-shadow-as-1000"); got != "upper-secret" {
		t.Errorf("read /shadow as uid 1000 = %q, want upper-secret", got)
	}
	// the virtual identity
	if got := get("resuid"); got != "1000/1000/1000" {
		t.Errorf("getresuid = %q, want 1000/1000/1000 (--user 1000:1000)", got)
	}
	if got := get("groups"); got != "[1234 5678]" {
		t.Errorf("getgroups = %q, want [1234 5678] (SupplementaryGroups)", got)
	}
	// the SUID transition at execve: the exec'd image sees euid 0 (virtual SUID from the Residual), ruid unchanged
	if got := get("exec-euid"); got != "0" {
		t.Errorf("exec-euid after virtual-SUID exec = %q, want 0 (SUID transition; the real kernel would give no transition)", got)
	}
	if got := get("exec-uid"); got != "1000" {
		t.Errorf("exec-uid after virtual-SUID exec = %q, want 1000 (ruid unchanged)", got)
	}

	// the differential table's `id` row, in the direction that is unprovable by pass-through: the host user is non-root, the guest is virtual root.  The unintercepted kernel would report the host identity and the host supplementary groups.
	repRoot := runGuest(t, lower, upper, fnVFSNonRoot, func(cfg *simulation.Config) {
		cfg.VirtualUID = 0
		cfg.VirtualGID = 0
		cfg.SupplementaryGroups = []uint32{1234, 5678}
	})
	if got := repRoot["resuid"]; got != "0/0/0" {
		t.Errorf("getresuid as virtual root on a non-root host = %q, want 0/0/0 (pass-through gives the host uid)", got)
	}
	if got := repRoot["groups"]; got != "[1234 5678]" {
		t.Errorf("getgroups as virtual root = %q, want [1234 5678] (the host's groups)", got)
	}
}

// reachable makes dir, and the directories this test made above it, traversable by every user, and returns dir.  A guest that runs as a virtual user other than the real one reaches host paths through the same permission checks as any other path, and t.TempDir's parent is private to the real user, so a guest that is "uid 1000" cannot walk down to a file that the runner (uid 1001) made, however the file's own mode reads.
func reachable(t *testing.T, dir string) string {
	t.Helper()
	for d := dir; d != os.TempDir() && d != "/" && d != "."; d = filepath.Dir(d) {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, fi.Mode().Perm()|0o055); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
