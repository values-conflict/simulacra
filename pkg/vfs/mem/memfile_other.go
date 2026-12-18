//go:build !linux

package mem

import "errors"

// newMemFile has no anonymous file to make where the platform has no layer for one yet (shm_open and shm_unlink on the POSIX platforms, a file mapping on Windows: DESIGN.md §Platform portability layer).
func newMemFile() (File, error) { return nil, errors.ErrUnsupported }
