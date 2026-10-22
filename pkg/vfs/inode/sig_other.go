//go:build !linux

package inode

import "os"

// sigOf is the signature of the file fi describes (the zero signature for nil, which matches no file).  Without a portable change time or inode number it is the size and modification time alone, so a replacement that keeps both goes unnoticed until the file's content is next compared.
func sigOf(fi os.FileInfo) fileSig {
	if fi == nil {
		return fileSig{}
	}
	return fileSig{size: fi.Size(), mtime: fi.ModTime().UnixNano(), ctime: fi.ModTime().UnixNano()}
}
