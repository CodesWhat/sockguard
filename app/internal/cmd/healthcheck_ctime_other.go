//go:build !linux

package cmd

import (
	"os"
	"time"
)

// fileChangeTime is the mtime. The check only reads PID 1 on Linux.
func fileChangeTime(info os.FileInfo) time.Time {
	return info.ModTime()
}
