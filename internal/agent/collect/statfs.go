package collect

import "syscall"

// FSStat is the size of one mounted file system.
type FSStat struct {
	BlockSize  uint64
	Blocks     uint64
	BlocksFree uint64 // including what only root may use
	BlocksAv   uint64 // available to everyone
	Files      uint64
	FilesFree  uint64
}

func statfs(path string) (FSStat, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return FSStat{}, err
	}
	return FSStat{
		BlockSize: uint64(s.Bsize), Blocks: s.Blocks, BlocksFree: s.Bfree,
		BlocksAv: s.Bavail, Files: s.Files, FilesFree: s.Ffree,
	}, nil
}
