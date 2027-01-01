//go:build linux

package ptrace

import (
	"fmt"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/vfs"
)

// defaultPath is searched when the guest environment has no PATH.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// planCommand decides how to run the guest command name as the initial program.
func (s *supervisor) planCommand(name, cwd string) (execPlan, error) {
	creds := &vfs.Creds{RUID: s.sim.VirtualUID, EUID: s.sim.VirtualUID, RGID: s.sim.VirtualGID, EGID: s.sim.VirtualGID, Groups: s.sim.SupplementaryGroups, Caps: uint64(s.sim.InitialCaps.Effective)}
	opts := vfs.ResolveOpts{Follow: true, Creds: creds}
	found, vpath, err := s.lookCommand(name, cwd, opts)
	if err != nil {
		return execPlan{}, err
	}
	plan, err := s.planExec(found, vpath, cwd, execArg{text: name}, opts, false, false)
	if err != nil {
		return execPlan{}, fmt.Errorf("%s: %w", name, err)
	}
	return plan, nil
}

// texts returns the rewritten arguments of a plan made from text alone, as the initial program's is.
func (p *execPlan) texts() []string {
	out := make([]string, len(p.argv))
	for i, a := range p.argv {
		out[i] = a.text
	}
	return out
}

// lookCommand finds the guest command name as a shell in the guest would: on the guest's PATH when name has no slash, and otherwise relative to cwd.  The host's files are never searched on their own account.
func (s *supervisor) lookCommand(name, cwd string, opts vfs.ResolveOpts) (*vfs.Resolved, string, error) {
	if strings.Contains(name, "/") {
		vpath := joinVPath(cwd, name)
		r, errno := s.executable(vpath, opts)
		if errno != 0 {
			return nil, "", fmt.Errorf("%s: %w", name, errno)
		}
		return r, vpath, nil
	}
	search := defaultPath
	for _, kv := range s.sim.Environ {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			search = v
		}
	}
	found := syscall.ENOENT
	for _, dir := range strings.Split(search, ":") {
		if dir == "" {
			dir = "."
		}
		if dir[0] != '/' {
			dir = joinVPath(cwd, dir)
		}
		vpath := joinVPath(dir, name)
		r, errno := s.executable(vpath, opts)
		if errno == 0 {
			return r, vpath, nil
		}
		if errno == syscall.EACCES {
			found = errno // keep looking, but report it if nothing else turns up
		}
	}
	return nil, "", fmt.Errorf("%s: %w", name, found)
}

// executable resolves the guest file vpath, if the identity in opts may execute it.
func (s *supervisor) executable(vpath string, opts vfs.ResolveOpts) (*vfs.Resolved, syscall.Errno) {
	r, err := s.sim.VFS.Resolve(vpath, opts)
	if err != nil {
		return nil, vfs.ErrnoOf(err)
	}
	if errno := executeErrno(r, opts.Creds); errno != 0 {
		return nil, errno
	}
	return r, 0
}
