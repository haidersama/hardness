//go:build windows

package actions

import (
	"fmt"
	"os"
)

func preserveOwner(origPath, tmpPath string) {}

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
	return
}
