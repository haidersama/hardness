//go:build unix

package actions

import (
	"fmt"
	"os"
	"syscall"
)

func preserveOwner(origPath, tmpPath string) {
	if st, err := os.Stat(origPath); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			_ = os.Chown(tmpPath, int(sys.Uid), int(sys.Gid)) // best effort (needs root)
		}
	}
}

func statOwnerGroup(path string) (uid, gid int, mode uint32, err error) {
	info, statErr := os.Lstat(path)
	if statErr != nil {
		err = statErr
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		err = fmt.Errorf("refusing to inspect or modify symlink %s", path)
		return
	}
	mode = toPOSIXMode(info.Mode())
	if sys, ok := info.Sys().(*syscall.Stat_t); ok {
		uid = int(sys.Uid)
		gid = int(sys.Gid)
	}
	return
}
