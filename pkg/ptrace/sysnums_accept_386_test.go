//go:build linux && 386

package ptrace

import "testing"

// the number that stands for accept, which i386 has no call of (its is a form of socketcall), is the number of none of the calls that only i386 has: the handler of one would serve the other
func TestAcceptStandsInForNoOtherCall(t *testing.T) {
	for name, call := range map[string]uintptr{
		"set_thread_area": callSetThreadArea,
		"get_thread_area": callGetThreadArea,
		"socketcall":      callSocketcall,
		"getrlimit":       callOldGetrlimit,
		"ipc":             callIpc,
	} {
		if call == sysAccept {
			t.Errorf("%s is call %#x, which is the number that stands for accept", name, call)
		}
	}
}
