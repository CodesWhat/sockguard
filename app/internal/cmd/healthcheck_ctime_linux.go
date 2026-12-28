package cmd

import (
	"os"
	"syscall"
	"time"
)

// fileChangeTime is the later of mtime and ctime. ctime catches a rename over
// the file and a write that restored the old mtime.
func fileChangeTime(info os.FileInfo) time.Time {
	changed := info.ModTime()
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		//nolint:unconvert // Ctim's fields are 32 bits wide on 386 and arm.
		if ctime := time.Unix(int64(stat.Ctim.Sec), int64(stat.Ctim.Nsec)); ctime.After(changed) {
			changed = ctime
		}
	}
	return changed
}
