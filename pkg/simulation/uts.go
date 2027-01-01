package simulation

import (
	"os"
	"sync"
	"sync/atomic"
)

// firstNSInode is where the inode numbers of the namespaces that the guests are told of begin: as the kernel's do, high in the range of 32 bits, so that a program that is built without large files can stat them.
const firstNSInode = 4026532000

var nsInodes atomic.Uint64

// nextNSInode is an inode number that no other namespace of this process has had.
func nextNSInode() uint64 { return firstNSInode + nsInodes.Add(1) }

// cloneNewUTS is the guest's clone(2) and unshare(2) flag for a UTS namespace: the Linux ABI value, whatever the host.
const cloneNewUTS = 0x04000000 // CLONE_NEWUTS

// UTSNameMax is the longest host name or domain name that sethostname(2) and setdomainname(2) take (the kernel's __NEW_UTS_LEN), not counting the terminator that the fields of uname's answer have room for.
const UTSNameMax = 64

// noDomain is the NIS domain name of a namespace that has none set, as the kernel reports it for a host that has none.  It is never the host's own: a host's NIS domain is nothing that a guest is to be told.
const noDomain = "(none)"

// UTSNamespace holds the host name and the NIS domain name that the tasks of a UTS namespace see.
//
// A name that is empty is not set, and is the parent's: Hostname asks up the chain, and at the root asks the host, so that a change of the host's name is seen by every namespace that has not set its own.  That is a deliberate difference from the kernel's, which copies the parent's names when it makes a namespace.  It is seen only by a guest that makes a namespace and reads the name before it sets one, and a namespace that has been set behaves as the kernel's does.  Setting the empty name gives the delegation back, which the kernel would take for a host that has no name.
type UTSNamespace struct {
	parent *UTSNamespace // nil for the root of a simulation

	inode uint64 // the number that /proc/PID/ns/uts says of it

	mu         sync.RWMutex
	hostname   string
	domainname string
}

// Inode is the number that the namespace has in the link of /proc/PID/ns/uts.
func (n *UTSNamespace) Inode() uint64 { return n.inode }

// newUTSNamespace makes a namespace that has set nothing, inside parent.
func newUTSNamespace(parent *UTSNamespace) *UTSNamespace {
	return &UTSNamespace{parent: parent, inode: nextNSInode()}
}

// hostHostname is the host's own name for itself, which an unset root reports; a test replaces it.
var hostHostname = os.Hostname

// Hostname is the host name that tasks of the namespace see.
func (n *UTSNamespace) Hostname() string {
	for ns := n; ns != nil; ns = ns.parent {
		ns.mu.RLock()
		name := ns.hostname
		ns.mu.RUnlock()
		if name != "" {
			return name
		}
	}
	name, err := hostHostname()
	if err != nil { // a host that cannot say has no name to give
		return ""
	}
	return name
}

// SetHostname gives the namespace a host name of its own, which the empty name takes away.  The caller has checked its length against [UTSNameMax].
func (n *UTSNamespace) SetHostname(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hostname = name
}

// Domainname is the NIS domain name that tasks of the namespace see: the nearest that is set, and "(none)" where none is.
func (n *UTSNamespace) Domainname() string {
	for ns := n; ns != nil; ns = ns.parent {
		ns.mu.RLock()
		name := ns.domainname
		ns.mu.RUnlock()
		if name != "" {
			return name
		}
	}
	return noDomain
}

// SetDomainname gives the namespace a domain name of its own, which the empty name takes away.  The caller has checked its length against [UTSNameMax].
func (n *UTSNamespace) SetDomainname(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.domainname = name
}

// UTS is the UTS namespace that the task is in.
func (p *Process) UTS() *UTSNamespace {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.uts
}

// inheritUTS applies the kernel's rule for a new task made by parent: it is in the parent's namespace, unless CLONE_NEWUTS gives it one of its own.
func inheritUTS(parent *Process, cloneFlags uint64) *UTSNamespace {
	ns := parent.UTS()
	if cloneFlags&cloneNewUTS != 0 {
		return newUTSNamespace(ns)
	}
	return ns
}

// SetUTS puts p, and only p, in the namespace ns, which is what a setns into one does.
func (p *Process) SetUTS(ns *UTSNamespace) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.uts = ns
}

// unshareUTS puts p, and only p (a thread that has unshared leaves the others of its process where they are), in a namespace of its own.
func (p *Process) unshareUTS() {
	own := newUTSNamespace(p.UTS())
	p.mu.Lock()
	defer p.mu.Unlock()
	p.uts = own
}
