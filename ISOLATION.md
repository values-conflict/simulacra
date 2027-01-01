# Isolation

Every place where the supervisor uses a resource of the host that guests share, or that a guest's choice could reach, carries an `// ISOLATION:` comment next to it, which says what it uses, which invariant of [DESIGN.md](DESIGN.md)'s "The Isolation Invariant" it was checked against, and why it is safe.  This file is generated from those comments by `go generate` (`gen_isolation.go`): do not edit it, change the comment.  A comment that is missing a part, or cites an invariant that DESIGN.md does not have, makes the generation fail.

73 places.

## the isolation invariant

- `internal/scratch/scratch.go`, `osHost`: unmount of a tmpfs that a supervisor which is gone mounted (the mount backend).
  - Checked: the mount table is shared, and only the mounts that a supervisor made are taken out of it.
  - Safe because: target is a mount point at or below a directory that the supervisor made for the purpose (simulacra-ID, mode 0700, the user's own), whose lock no supervisor holds, and MNT_DETACH leaves a mount that a file still holds to go when the last is closed.

- `pkg/ptrace/execmem_linux.go`, `supervisor.closeProgramFD`: native close in the guest process.
  - Checked: it closes one descriptor of the guest's own, which the supervisor gave it for the execve that failed and has just found to be still the same file.
  - Safe because: the number is the one the supervisor was told when it gave it, and the guest has no use for it: nothing of the guest's has been told of it.

- `pkg/ptrace/inject_linux.go`, `supervisor.commCall`: native prctl in the guest process.
  - Checked: it changes only the calling task's own name.
  - Safe because: the effect is confined to the supervised task.

- `pkg/ptrace/inject_linux.go`, `supervisor.noNewPrivsCall`: native prctl in the initial guest process.
  - Checked: it only takes privileges from the initial process and its descendants, and gives none.
  - Safe because: the kernel's flag cannot be unset, and it is the guest's own, as the flag of the command line says.

- `pkg/ptrace/inject_linux.go`, `supervisor.subreaperCall`: native prctl in the initial guest process.
  - Checked: it changes only which supervised process adopts supervised orphans.
  - Safe because: the effect is confined to the initial process's own descendants.

- `pkg/ptrace/memopen_linux.go`, `supervisor.handOverCalls`: native mmap in the guest process.
  - Checked: it maps anonymous memory of the guest's own, which is unmapped again before the guest's syscall is answered.
  - Safe because: it maps nothing of the host, and what is read from it is read with care for what a thread of the guest could have written there.

- `pkg/ptrace/memopen_linux.go`, `supervisor.handOverCalls`: native socket in the guest process.
  - Checked: it makes one descriptor of the guest's own, which is closed again before the guest's syscall is answered.
  - Safe because: nothing is bound, and it is connected only to the supervisor's own listening socket.

- `pkg/ptrace/memopen_linux.go`, `supervisor.handOverCalls`: native connect in the guest process.
  - Checked: the address is the supervisor's own abstract listening socket, which the supervisor wrote and which no path of the guest's view leads to.
  - Safe because: the supervisor accepts the one connection it is expecting, from this process, and closes any other.

- `pkg/ptrace/memopen_linux.go`, `supervisor.handOverCalls`: native recvmsg in the guest process.
  - Checked: it receives, on the guest's own socket, the one description the supervisor sent.
  - Safe because: the data is waiting already, so it cannot block, and what arrives is a description of the file the guest asked to open.

- `pkg/ptrace/memopen_linux.go`, `supervisor.handOverCalls`: native dup3 in the guest process.
  - Checked: it copies one descriptor of the guest's own over another of its own, both made by this hand-over, and the one that it closes is the supervisor's socket.
  - Safe because: nothing of the host is named, and the descriptor that is closed by it is still the socket that was made for this hand-over, which nothing else of the guest has been given.

- `pkg/ptrace/orphans_linux.go`, `supervisor.adoptStrays`: native SIGKILL from the supervisor.
  - Checked: only supervised processes are signalled.
  - Safe because: the task is one that this supervisor traces, which the kernel says by its tracer, and that no handler of the simulation was told of.

- `pkg/ptrace/pidfields_linux.go`, `supervisor.handleTimerCreate`: native syscall naming a thread by host ID.
  - Checked: a timer signals only a thread of the caller's own process.
  - Safe because: only IDs of supervised tasks resolve, and the kernel requires the thread to be in the caller's thread group.

- `pkg/ptrace/pids_linux.go`, `supervisor.selectedPriority`: native syscall naming a task by host ID.
  - Checked: no resource shared outside the supervised process tree is modified.
  - Safe because: only the host IDs of tasks of this simulation are named, which the supervisor's table has.

- `pkg/ptrace/pids_linux.go`, `supervisor.translatePIDs`: native syscall naming a task by host ID.
  - Checked: no resource shared outside the supervised process tree is modified.
  - Safe because: only IDs of supervised tasks resolve (outside --pid=host, which asks for host IDs by design).

- `pkg/ptrace/process_linux.go`, `detachKilled`: native PTRACE_DETACH of a supervised task, by the supervisor that traces it.
  - Checked: only tasks of the simulation are touched.
  - Safe because: the IDs come from the simulation's own tables, the task has been sent SIGKILL, and the call fails for a task this thread does not trace.

- `pkg/ptrace/process_linux.go`, `signalTraced`: native signal from the supervisor.
  - Checked: only supervised processes are signalled.
  - Safe because: the kernel has just said that this supervisor traces the task.

- `pkg/ptrace/process_linux.go`, `startWithUmask`: native umask of the supervisor process.
  - Checked: a umask is per-process and reaches nothing outside the process.
  - Safe because: it is put back to 0 before the lock is released, and the value set is the one simulacra itself was started with.

- `pkg/ptrace/process_linux.go`, `supervisor.keepZombie`: native kill(pid, 0) existence probe.
  - Checked: signal 0 delivers nothing and modifies nothing.
  - Safe because: hostPID is the kernel's ID of a task that this supervisor traced and has just read the end of.

- `pkg/ptrace/process_linux.go`, `supervisor.killGuest`: native SIGKILL from the supervisor.
  - Checked: only supervised processes are signalled.
  - Safe because: hostPID comes from the simulation's own process table, and is signalled only if the kernel says that this supervisor traces it.

- `pkg/ptrace/proxy_linux.go`, `supervisor.proxySignal`: native kill from the supervisor.
  - Checked: only supervised processes are signalled.
  - Safe because: the target is the simulation's own initial process, never a guest-supplied ID.

- `pkg/ptrace/ptrace.go`, `supervisor.applyInitialRlimits`: native prlimit on the initial guest process.
  - Checked: per-process limits reach nothing outside that process (per-user ones are virtual only).
  - Safe because: hostPID is the guest process just started.

- `pkg/ptrace/rlimit_linux.go`, `applyRlimit`: native prlimit on a guest process.
  - Checked: per-process limits reach nothing outside that process (per-user ones are virtual only).
  - Safe because: target is a supervised process.

- `pkg/ptrace/robust_linux.go`, `nativeHead`: native get_robust_list on a guest thread.
  - Checked: it only reads, and only a supervised thread.
  - Safe because: hostTID is the guest thread whose stop is being handled.

- `pkg/ptrace/signals_linux.go`, `supervisor.killMany`: native kill from the supervisor.
  - Checked: only supervised processes are signalled.
  - Safe because: targets come from the simulation's own process table, never from a host process group, and each is signalled only if the kernel says that this supervisor traces it.

- `pkg/ptrace/wait_linux.go`, `forgetIfReaped`: native kill(pid, 0) existence probe.
  - Checked: signal 0 delivers nothing and modifies nothing.
  - Safe because: child is a PID the kernel just reported to the guest's own wait.

- `pkg/ptrace/wait_linux.go`, `supervisor.handleWait`: native wait4/waitid on the guest's behalf.
  - Checked: no resource shared outside the supervised process tree is modified.
  - Safe because: the kernel only lets a process wait for its own children, all of them supervised, and single PIDs are translated in both directions.

- `pkg/simulation/tmpfsbackend.go`, `tmpfsBacking.canMount`: mount of a tmpfs, to find out whether the host allows it (the mount backend).
  - Checked: the mount table of the supervisor's mount namespace is shared with the processes outside the supervised tree, and a mount is a change of it, so it is made only on a directory that the supervisor made for it alone (simulacra-ID, mode 0700, in a temporary directory), over nothing that was there, and is detached when the VirtualFS is closed, as the cgroup subtree the invariant allows is its own.
  - Safe because: the probe's directory is new and empty, the tmpfs is of 1 KiB and is unmounted at once, and the only thing that can see it in between is a listing of the mount table.

- `pkg/simulation/tmpfsbackend.go`, `tmpfsBacking.layer`: mount of a tmpfs that is the backing of a guest's tmpfs (the mount backend).
  - Checked: the mount table of the supervisor's mount namespace is shared with the processes outside the supervised tree, and a mount is a change of it, so it is made only on a directory that the supervisor made for it alone (simulacra-ID, mode 0700, in a temporary directory), over nothing that was there, and is detached when the VirtualFS is closed, as the cgroup subtree the invariant allows is its own.
  - Safe because: the directory is the supervisor's own and empty, the mount is nosuid and nodev (a setuid file or a device node of the guest's is a record, never the host's), and the guest reaches it only by the paths of its own tree.

- `pkg/simulation/tmpfsbackend.go`, `tmpfsBacking.layer`: unmount of the tmpfs that this supervisor mounted (the mount backend).
  - Checked: the mount table is shared, and only the mounts that the supervisor made are taken out of it.
  - Safe because: dir is the path that the supervisor mounted a tmpfs on, a moment of its own history that nothing a guest does changes, and MNT_DETACH leaves a mount that a file still holds to go when the last is closed.

- `pkg/supervisor/run_linux.go`, `protectSupervisor`: native prctl on the supervisor process itself.
  - Checked: it only removes the ability of other processes to read or write this one.
  - Safe because: it is per-process, and guests regain the default at execve.

## the supervisor file access rule

- `internal/scratch/scratch.go`, `RemoveTree`: removal of a directory tree of the host's.
  - Checked: the path is one that the supervisor made (simulacra-ID, in a temporary directory), and what is below it a guest made.
  - Safe because: RemoveAll does not follow a symbolic link, so a link that a guest made in it is removed and not what it names, and the directory is the supervisor's, taken away at the end of the run that made it, or by the next supervisor when its own was killed.

- `pkg/ptrace/backing_linux.go`, `backingStore.close`: removal of the supervisor's own directory, by the name it made it with.
  - Checked: the path is the one the store made, not a guest's.
  - Safe because: it is a directory this supervisor made, and holds only what it made.

- `pkg/ptrace/backing_linux.go`, `backingStore.diskProgram`: a file of the supervisor's own private directory, made to hold what a program of an in-memory tree is, which the kernel can run and a memory file cannot be.
  - Checked: the name is the store's own counter, and what is copied into it is a file of the tree that the guest was allowed to run.
  - Safe because: it is made with mode 0700 in a directory of mode 0700 that holds only what the supervisor made, and it goes with the supervisor, which removes the directory.

- `pkg/ptrace/backing_linux.go`, `backingStore.fifo`: mkfifo of a name the supervisor chose, in its own directory.
  - Checked: the name is the store's own counter, not the guest's.
  - Safe because: a FIFO holds no data, and it is only opened by a guest that the tree's permissions let open it.

- `pkg/ptrace/backing_linux.go`, `backingStore.memoryProgram`: a file of memory, made to hold what a program of an in-memory tree is, which the kernel can run and the tree's own file cannot be.
  - Checked: it has no name, is of the supervisor's own, and what is copied into it is a file of the tree that the guest was allowed to run.
  - Safe because: it is made close-on-exec and is never given to a guest but as a read-only description, and it is sealed against every change, so that no description of it can write it.

- `pkg/ptrace/backing_linux.go`, `backingStore.memoryProgram`: seals on the supervisor's own file of memory.
  - Checked: the descriptor is the one made above.
  - Safe because: sealing only takes away what could be done to the file.

- `pkg/ptrace/backing_linux.go`, `backingStore.memoryProgram`: open of the supervisor's own descriptor through its own /proc, for a description that can only read.
  - Checked: the file is the sealed memory file of the program, which the guest was allowed to run.
  - Safe because: it is opened read-only, and the supervisor opens only its own descriptors this way (which the supervisor's being non-dumpable does not keep it from).

- `pkg/ptrace/backing_linux.go`, `backingStore.path`: a directory of the supervisor's own, made in the host's temporary directory.
  - Checked: nothing of the guest's choosing is in the path.
  - Safe because: it is made with mode 0700 by the supervisor's user, which is the guest's too, and holds only what the supervisor made in it; it is removed when the supervisor ends.

- `pkg/ptrace/changes_linux.go`, `supervisor.pinChangeable`: O_PATH open of what a guest descriptor or /proc magic link leads to.
  - Checked: host is what the VFS resolved, or names a descriptor of a supervised task.
  - Safe because: O_PATH gives no access to the file, which is only examined until it is known to be one the guest may change.

- `pkg/ptrace/changes_linux.go`, `supervisor.recordHandedFiles`: listing of the initial guest process's descriptors through the host's /proc.
  - Checked: the path is built from the PID of the process just started.
  - Safe because: only the descriptors' modes and metadata are read.

- `pkg/ptrace/exec_linux.go`, `closesOnExec`: read of the host's /proc for one descriptor of one supervised task.
  - Checked: the path is built from the ID of a supervised task and one of its descriptors.
  - Safe because: nothing is modified, and what is read, the open flags, decides only whether a script that is run by that descriptor is refused, as the kernel refuses it.

- `pkg/ptrace/exec_linux.go`, `heldProgram`: stat of a guest descriptor through the host's /proc.
  - Checked: the path is built from a supervised task ID and a number.
  - Safe because: it leads only to what the guest already holds open.

- `pkg/ptrace/exec_linux.go`, `openProgram`: open of a program file.
  - Checked: host is what the VFS resolved, or one of the calling task's own descriptors.
  - Safe because: opened read-only, without blocking, and only a regular file is read.

- `pkg/ptrace/exec_linux.go`, `sameHostFile`: stat of a host path that a guest program names as its ELF loader.
  - Checked: nothing is read; the answer only decides whether the kernel's own lookup of the name would reach the file the guest's view holds.
  - Safe because: when it would not, the kernel is never given that name to look up.

- `pkg/ptrace/exec_linux.go`, `sameHostFile`: stat of the resolved loader.
  - Checked: resolved is what the VFS resolved.
  - Safe because: only metadata is read.

- `pkg/ptrace/execmem_linux.go`, `holdsDescriptor`: stat of a descriptor of a supervised task through the host's /proc.
  - Checked: the path is built from a supervised task ID and the number of a descriptor the supervisor gave that task.
  - Safe because: nothing is read or changed, and the answer only decides whether the supervisor closes that descriptor.

- `pkg/ptrace/fds_linux.go`, `descriptorLink`: read of the link of a guest descriptor in the host's /proc.
  - Checked: the path is built from a supervised PID and a descriptor number.
  - Safe because: nothing is opened or modified.

- `pkg/ptrace/fds_linux.go`, `supervisor.execFDs`: existence check in the host's /proc for a guest descriptor.
  - Checked: the path is built from a supervised PID and a tracked descriptor number.
  - Safe because: nothing is opened or modified.

- `pkg/ptrace/heldname_linux.go`, `sameFile`: stat of what a supervised task's descriptor leads to, and of the host path the VFS resolved a name to.
  - Checked: the first is built from a stopped tracee's ID, the second is what the VFS resolved.
  - Safe because: nothing is read of either but who they are (device and inode number).

- `pkg/ptrace/heldname_linux.go`, `supervisor.heldNameOf`: read of where a supervised task's descriptor leads, in the host's /proc.
  - Checked: the path is built from the ID of a stopped tracee and a descriptor number, and what is read is only compared with the directories of the layers.
  - Safe because: nothing is modified, and the answer decides only which path the supervisor looks up the metadata of the guest's file by.

- `pkg/ptrace/heldname_linux.go`, `supervisor.inDirLayer`: read of where a descriptor of the supervisor's own leads.
  - Checked: the path is that of a descriptor the supervisor opened a moment ago.
  - Safe because: nothing is modified, and the answer is compared with the directories of the layers.

- `pkg/ptrace/heldname_linux.go`, `supervisor.namelessFileOf`: O_PATH open of what a guest descriptor leads to.
  - Checked: the path is built from the ID of a stopped tracee and a descriptor number, and the file is used only if it is in a directory layer that guests change.
  - Safe because: O_PATH gives no access to the file, and the supervisor changes it only through the descriptor it pinned, after it has been seen to be the layer's.

- `pkg/ptrace/memopen_linux.go`, `guestUmask`: read of the host's /proc for one process.
  - Checked: the path is built from the ID of a supervised process, not from guest input.
  - Safe because: nothing is modified, and what is read, a number, decides only the mode a file is made with.

- `pkg/ptrace/memopen_linux.go`, `sendDescription`: open of the supervisor's own descriptor through its own /proc, and the descriptors of a socket the supervisor listens on.
  - Checked: the file is the anonymous memfd the supervisor itself holds for the file the guest asked to open, and the connection is the supervisor's own.
  - Safe because: what is sent is a file the guest was entitled to open, with the access it asked for and was checked for, to the process that asked, and every descriptor made here is closed in this function.

- `pkg/ptrace/memquota_linux.go`, `guestOffset`: read of the host's /proc for one descriptor of one supervised process.
  - Checked: the path is built from the ID of a supervised process and one of its descriptors.
  - Safe because: nothing is modified, and what is read, an offset and the open flags, decides only how much of a write the size limit lets through.

- `pkg/ptrace/orphans_linux.go`, `supervisor.adoptOrphans`: read of the host's /proc for the tasks of one process.
  - Checked: the path is built from a task ID that a ptrace event gave.
  - Safe because: nothing is modified, and the names listed are only looked at as task IDs, each of them checked to be a task of ours.

- `pkg/ptrace/orphans_linux.go`, `taskStatus`: read of the host's /proc for one task.
  - Checked: the path is built from a task ID that a ptrace event gave.
  - Safe because: nothing is modified, and what is read, which group the task is in and who traces it, decides only whether a task that no handler was told of is let go on to its end.

- `pkg/ptrace/pids_linux.go`, `supervisor.isGuestZombie`: read of the host's /proc for one PID.
  - Checked: the path is built from the supervisor's own PID table, not from guest input.
  - Safe because: nothing is modified, and nothing read reaches the guest.

- `pkg/ptrace/process_linux.go`, `taskGone`: read of the host's /proc for one task.
  - Checked: the path is built from the supervisor's own task table, not from guest input.
  - Safe because: nothing is modified, and nothing read reaches the guest.

- `pkg/ptrace/process_linux.go`, `tracedByUs`: read of the host's /proc for one task.
  - Checked: the path is built from a task ID that a ptrace event gave.
  - Safe because: nothing is modified, and what is read, who traces the task, decides only whether the event is taken for a new task of the simulation.

- `pkg/ptrace/procfiles_linux.go`, `mountNames`: statfs of a directory that a mount of the simulation is made of.
  - Checked: the path is the directory of a layer that the user gave, or the host's own root.
  - Safe because: nothing is modified, and only the type of the filesystem is taken from it.

- `pkg/ptrace/procfiles_linux.go`, `supervisor.procFileData`: read of the host's /proc for one supervised task.
  - Checked: the path is the host's name for a task of the guest's own PID namespace, which the VFS made from the number that the guest named, and not from guest input.
  - Safe because: nothing is modified, and what is read is rewritten to the guest's own values before the guest has any of it.

- `pkg/ptrace/proxy_linux.go`, `terminalSent`: ioctl on the supervisor's own controlling terminal.
  - Checked: the path is a constant, not guest input.
  - Safe because: only the foreground process group is read.

- `pkg/ptrace/ptrace.go`, `taskName`: read of the host's /proc for one task.
  - Checked: the path is built from the ID of a stopped tracee, not from guest input.
  - Safe because: nothing is modified, and what is read, a name the guest may choose, goes only to the log.

- `pkg/ptrace/pty_linux.go`, `supervisor.ptySlaves`: read of the host's /proc for the descriptors of one supervised process.
  - Checked: the path is built from the ID of a supervised process, not from guest input.
  - Safe because: nothing is modified, and what is read decides only which terminals /dev/pts lists, of those the guest holds.

- `pkg/ptrace/scratch_linux.go`, `newScratchArena`: open of a guest descriptor through the host's /proc.
  - Checked: the path is built from a supervised PID and the descriptor an injected memfd_create just returned, not from guest input.
  - Safe because: the file is the anonymous memfd the supervisor itself created.

- `pkg/ptrace/sockets_linux.go`, `supervisor.bindAddress`: a symbolic link to the directory that a socket is made in, in the supervisor's own directory.
  - Checked: the target is the real path of a directory that the VFS resolved for the bind, which the kernel would have been given as part of the address.
  - Safe because: the directory that holds the link is the supervisor's alone (mode 0700) and is not in any guest's view of the host (scratch.Own), so that nothing but this supervisor makes or changes the link; it is removed when the syscall is over, and the kernel is as free to make the socket in what it leads to as it would be at the path itself.

- `pkg/ptrace/sockets_linux.go`, `supervisor.hostAddress`: a symbolic link to a resolved socket, in the supervisor's own directory.
  - Checked: the target is what the VFS resolved.
  - Safe because: the directory is the supervisor's alone (mode 0700) and the link is removed when the syscall is over; the guest's kernel follows it to the socket that was resolved, and asks for the guest's own access to that socket as it does.

- `pkg/ptrace/xattr_linux.go`, `hostXattrNames`: listing the attributes of a resolved file.
  - Checked: the path is what the VFS resolved.
  - Safe because: only attribute names are read.

- `pkg/vfs/dirstore.go`, `dirStore.xattrState`: query of an extended attribute of the host file a layer holds.
  - Checked: the path is what the VFS resolved.
  - Safe because: the call only asks whether the attribute is there, and does not follow a final symbolic link.

- `pkg/vfs/resolve.go`, `VirtualFS.resolveDev`: stat of a slave of the host's devpts that a guest holds or may open.
  - Checked: the number is one of a terminal that a guest holds (see PtySlave), and the path is built from it.
  - Safe because: only metadata is read, and it is the metadata of a terminal that the guest has already.

- `pkg/vfs/resolve.go`, `followByKernel`: stat of a host /proc path that traverses a magic link.
  - Checked: reached only through a mount that exposes the host's /proc, which is passed through until it is synthesized (phase 6).
  - Safe because: only metadata is read.

- `pkg/vfs/write_target.go`, `copyFileUp`: read of the host file a lower layer holds, to copy it into the tree.
  - Checked: the path is what the VFS resolved.
  - Safe because: it is opened read-only, and only a regular file is copied.
