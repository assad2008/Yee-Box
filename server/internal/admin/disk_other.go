//go:build windows

package admin

// diskUsagePct is unavailable on Windows; callers display "unavailable"
// instead of treating missing metrics as zero.
func diskUsagePct(path string) float64 { return -1 }
