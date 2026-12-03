package privateagent

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// EphemeralStateWarning is a warning when the agent runs in a container and its state directory is not on a mount:
// the credential would be lost with the container, and the enroll token is already spent.
func EphemeralStateWarning(dir string) string {
	if !inContainer() {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		mountPoint := fields[4]
		if mountPoint != "/" && (abs == mountPoint || strings.HasPrefix(abs, mountPoint+"/")) {
			return ""
		}
	}
	return "the state directory " + abs + " is not a mounted volume: the credential is lost when this container is replaced, " +
		"and the enroll token cannot be used twice. Start the container with -v observe-agent:" + abs +
		" (or reset enrollment in Observe to get a new token)"
}

func inContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}
