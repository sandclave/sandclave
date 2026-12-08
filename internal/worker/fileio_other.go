//go:build !linux && !darwin

package worker

import (
	"errors"
	"io/fs"
	"os"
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
	return fileStamp{
		size:      info.Size(),
		modTimeNS: info.ModTime().UnixNano(),
	}
}

func openRegularNoFollow(path string) (*os.File, fs.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, errNotRegularFile
	}
	f, err := os.Open(path)
	if err != nil {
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
