//go:build !linux

package privateagent

// EphemeralStateWarning is only checked on Linux, where containers are.
func EphemeralStateWarning(dir string) string { return "" }
