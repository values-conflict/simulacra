// Package seccomp implements seccomp BPF filter compilation, rewriting
// (TSYNC flag stripping, KILL_THREAD→KILL_PROCESS, ERRNO→ALLOW downgrade),
// and SECCOMP_RET_USER_NOTIF dispatch for the Phase 2+ fast path.
package seccomp
