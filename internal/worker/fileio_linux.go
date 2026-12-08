//go:build linux

package worker

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

var errNotRegularFile = errors.New("not a regular file")

type fileStamp struct {
	size        int64
	modTimeNS   int64
	ctimeSec    int64
	ctimeNS     int64
	ino         uint64
	hasUnixMeta bool
}

func stampFromInfo(info fs.FileInfo) fileStamp {
	st := fileStamp{
		size:      info.Size(),
		modTimeNS: info.ModTime().UnixNano(),
	}
	if raw, ok := info.Sys().(*syscall.Stat_t); ok && raw != nil {
		st.ctimeSec = int64(raw.Ctim.Sec)
		st.ctimeNS = int64(raw.Ctim.Nsec)
		st.ino = raw.Ino
		st.hasUnixMeta = true
	}
	return st
}

// openRegularNoFollow opens path without following symlinks and without
// blocking on FIFOs, then re-verifies via fstat that the opened descriptor
// refers to a regular file.
func openRegularNoFollow(path string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, errNotRegularFile
		}
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errNotRegularFile
	}
	return f, info, nil
}
