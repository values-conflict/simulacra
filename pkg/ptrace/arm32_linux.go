//go:build linux && (arm64 || arm)

// What belongs to arm32 in particular, wherever it is served: by an arm64 build as its 32-bit ABI, and by an arm build as its own.

package ptrace

// the calls only the arm32 ABI has, which have no native call to stand for: they get numbers of their own, no syscall's
const (
	callCacheflush = 0x7ffe0000 + iota
	callSetTLS
	callSend
	callRecv
)

// the numbers ARM reserves for calls the kernel answers itself (__ARM_NR_*)
const (
	armNRCacheflush = 0x0f0002
	armNRSetTLS     = 0x0f0005
)

// archNarrowRows are the calls the arm32 ABI has that others do not, by name.
var archNarrowRows = []narrowRow{
	{"accept", sysAccept}, // i386's is a form of socketcall
	{"semop", sysSemop},   // and so are its semaphores
	{"semtimedop", sysSemtimedop},
	{"arm_fadvise64_64", sysFadvise64},
	{"arm_sync_file_range", sysSyncFileRange},
	{"send", callSend}, // sendto without an address, which i386 has as a form of socketcall
	{"recv", callRecv},
}

// archNumberedRows are calls with a number and no name in the tables.
var archNumberedRows = []numberedRow{
	{armNRCacheflush, callCacheflush},
	{armNRSetTLS, callSetTLS},
}

// archNarrowPassthrough reports whether call, one of the arm32 calls that stand for no native call, passes through: a task flushes caches for its own memory, or sets its own thread pointer, which reach nothing outside it, and sends or receives on a socket with no address to read or to translate.
func archNarrowPassthrough(call uintptr) bool {
	return call == callCacheflush || call == callSetTLS || call == callSend || call == callRecv
}

// stat32 is arm32's struct stat64 (104 bytes).
var stat32 = stat32Layout{total: 104, size: 48, blksize: 56, blocks: 64, times: 72, ino: 96}
