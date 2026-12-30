//go:build linux && !posix_trap

package compat

import (
	"debug/elf"
	_ "embed"
	"math/bits"
	"strings"
	"testing"
)

//go:embed testdata/execs_exec.c
var execsExecSource string

// execsName is the name that the exec program is listed by.
const execsName = "execs_exec"

func init() {
	runsWhatItBuilds[execsName] = true // a tmpfs of the host's that programs do not run from cannot hold what it makes and runs
	knownDifferences[execsName] = map[string]map[string]string{
		"in-memory": merge(execsInAllLayers(), map[string]string{
			"at-descriptor-of-an-unlinked-file": "the descriptor of a file of an in-memory tree is known by the name that it was opened by, which no longer leads to the file: it is not found (ENOENT), where a file of a directory is asked of the kernel, which says where it is now",
			"at-descriptor-of-a-renamed-file":   "as for an unlinked file: the name that the descriptor was opened by is not the file's now",
			"busy-open-for-writing":             "the program that is run from a tree in memory is a copy that nothing writes, so that a guest's own descriptor that is open for writing does not make it busy (ETXTBSY); a file of a directory is run by the kernel, which says so",
			"deep-relative-create":              execsDeepName,
			"deep-relative-stat":                execsDeepName,
		}),
		"directory-layer": merge(execsInAllLayers(), map[string]string{
			"deep-relative-create":      execsDeepName,
			"deep-relative-stat":        execsDeepName,
			"deep-relative-near-create": "the host's path to a file of a directory layer is the layer's directory and the guest's path, which is longer than PATH_MAX for a name that is not (ENAMETOOLONG)",
		}),
		"bare": merge(merge(execsInAllLayers(), unlessRoot(map[string]string{ // a root reads a program that has only the execute bit, as the supervisor does when it is root
			"elf-exec-only":                execsUnreadable,
			"script-exec-only":             execsUnreadable,
			"script-interpreter-exec-only": execsUnreadable,
			"loader-exec-only":             execsUnreadable,
		})), map[string]string{
			"deep-relative-create": execsDeepName,
			"deep-relative-stat":   execsDeepName,
		}),
	}
}

// execsUnreadable is why a program that the host user may run and may not read is refused of a bare run: the supervisor reads the program (its first bytes say what is to run it, and its loader), as the host user, where the kernel runs it without; a layer keeps the guest's own copy or record of the mode, and is not asked.
const execsUnreadable = "the supervisor reads a program to know what runs it, as the host user, which a file that has only the execute bit for it cannot be (EACCES), where the kernel runs it without reading it as the user"

// execsDeepName is why a name relative to a directory that is nearly too deep to be named is too long: the supervisor names the file by an absolute path in the guest's view (as the VFS resolves it) before it does anything else, where the kernel walks the name from the directory it is in.
const execsDeepName = "the supervisor makes the guest's relative name an absolute path before it resolves it, so that a name that is short is too long (ENAMETOOLONG) when the directory it is relative to has a path of nearly PATH_MAX; the kernel walks it from the directory"

// execsInAllLayers are the differences that a program has with the kernel in every layer.
func execsInAllLayers() map[string]string {
	differences := map[string]string{
		"execfn-of-a-name":                    "the supervisor gives the kernel the path of the file it found (the host's, or a descriptor that the kernel is to run), which is what the program is told it was run by (AT_EXECFN), where the kernel says the name the guest wrote",
		"at-script-relative-to-a-directory":   "a script that is run by a name relative to a directory descriptor is told its own absolute path in the guest's view, where the kernel's name for it is /dev/fd/N/name, which is the descriptor's to open again",
		"script-with-70000-arguments":         execsManyArguments,
		"shm-attach-at-an-address-with-remap": "the supervisor refuses SHM_REMAP at an address below the end of its own scratch mapping (EINVAL), since the size of the segment is not an argument and the mapping must not be replaced; the kernel attaches it where there is nothing",
	}
	if bits.UintSize != 64 { // the scratch mapping of a 32-bit build is not above the address that the program attaches at
		delete(differences, "shm-attach-at-an-address-with-remap")
	}
	return differences
}

const execsManyArguments = "a script's argument vector is rebuilt in scratch memory, in a slot of 256 KiB, which holds some 32000 arguments (and some 65000 of a 32-bit program's), so that a script that is run with more is refused (E2BIG), where the kernel takes as many as the stack allows"

// The exec program runs programs, scripts and ELF programs with a loader of their own in every way that a guest can name them (by a path, by a descriptor, relative to a directory), with what is wrong with each, and says what each answered and what the program that was run was given.
func TestExecsExec(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "execs_exec", commonSource+execsExecSource)
	if !execsHasLoader(t, program) {
		// the loader cases are of a program that is run by the loader that this one has, and a program with none says nothing of them
		for _, layer := range knownDifferences[execsName] {
			for label := range layer {
				if strings.HasPrefix(label, "loader-") {
					delete(layer, label)
				}
			}
		}
	}
	compare(t, execsName, program, simulacraCommand(t, dir), "")
}

// execsHasLoader says whether the program at path is run by a loader of its own, which a program that is linked statically is not.
func execsHasLoader(t *testing.T, path string) bool {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only
	return f.Section(".interp") != nil
}
