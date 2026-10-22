package inode

import (
	"os"
	"syscall"
)

// sigOf is the signature of the file fi describes (the zero signature for nil, which matches no file).  The change time is part of it because it is the one timestamp that cannot be set: `cp -p` and `touch -r` put a file's size and modification time back, but not this.
func sigOf(fi os.FileInfo) fileSig {
	var st *syscall.Stat_t
	if fi != nil {
		st, _ = fi.Sys().(*syscall.Stat_t)
	}
	if st == nil {
		return fileSig{}
	}
	return fileSig{
		dev: uint64(st.Dev), ino: st.Ino, size: st.Size,
		mtime: st.Mtim.Nano(), ctime: st.Ctim.Nano(),
	}
}
