//go:build !windows

package admin

import "syscall"

// diskUsagePct returns used percentage of the filesystem containing path, or
// -1 when the metric is unavailable.
func diskUsagePct(path string) float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil || st.Blocks == 0 {
		return -1
	}
	used := float64(st.Blocks-st.Bfree) / float64(st.Blocks) * 100
	if used < 0 {
		return 0
	}
	if used > 100 {
		return 100
	}
	return used
}
