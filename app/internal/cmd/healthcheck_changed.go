package cmd

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// healthcheckUserHZ is the unit of the start time in /proc/<pid>/stat.
	healthcheckUserHZ = 100
	// healthcheckChangeSlack absorbs the whole-second boot time.
	healthcheckChangeSlack = 2 * time.Second
	healthcheckMaxStat     = 1 << 20
)

// configChangedSinceStart reports whether the file at path changed after PID 1
// started. What can't be read counts as unchanged.
func configChangedSinceStart(procRoot, path string) bool {
	start, ok := initStartTime(procRoot)
	if !ok {
		return false
	}
	info, err := os.Stat(path) // follows symlinks, as the config load does
	if err != nil {
		return false
	}
	return fileChangeTime(info).Sub(start) > healthcheckChangeSlack
}

// initStartTime is when PID 1 started: the boot time plus its start offset.
func initStartTime(procRoot string) (time.Time, bool) {
	data, ok := readProcFile(filepath.Join(procRoot, "1", "stat"))
	if !ok {
		return time.Time{}, false
	}
	// The command name, field 2, may hold spaces and parentheses, so count from
	// the last ')'. What follows starts at field 3; the start time is field 22.
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return time.Time{}, false
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 20 {
		return time.Time{}, false
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	data, ok = readProcFile(filepath.Join(procRoot, "stat"))
	if !ok {
		return time.Time{}, false
	}
	for line := range strings.Lines(string(data)) {
		value, found := strings.CutPrefix(line, "btime ")
		if !found {
			continue
		}
		boot, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(boot, 0).Add(time.Duration(ticks) * (time.Second / healthcheckUserHZ)), true
	}
	return time.Time{}, false
}

func readProcFile(path string) ([]byte, bool) {
	file, err := os.Open(path) // #nosec G304 -- a file under /proc, or a test fixture.
	if err != nil {
		return nil, false
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, healthcheckMaxStat))
	return data, err == nil
}
