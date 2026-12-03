package privateagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateFilesAreOwnerOnlyAndLooseOnesAreTightened(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	state := State{Dir: dir}
	if err := state.Prepare(); err != nil {
		t.Fatal(err)
	}
	if _, err := state.LoadOrCreateKey(); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveCredential(Credential{AgentID: "a", Credential: "oba_x"}); err != nil {
		t.Fatal(err)
	}
	mode := func(path string) os.FileMode {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	for _, name := range []string{keyFile, credentialFile} {
		if got := mode(filepath.Join(dir, name)); got != 0o600 {
			t.Fatalf("%s is %o", name, got)
		}
	}
	if got := mode(dir); got != 0o700 {
		t.Fatalf("state dir is %o", got)
	}

	// Somebody (a backup restore, an old version) left them readable by others.
	for _, name := range []string{keyFile, credentialFile} {
		if err := os.Chmod(filepath.Join(dir, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := state.Prepare(); err != nil {
		t.Fatal(err)
	}
	if _, err := state.LoadOrCreateKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := state.LoadCredential(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{keyFile, credentialFile} {
		if got := mode(filepath.Join(dir, name)); got != 0o600 {
			t.Fatalf("%s was not tightened: %o", name, got)
		}
	}
	if got := mode(dir); got != 0o700 {
		t.Fatalf("the state dir was not tightened: %o", got)
	}
}

func TestRemoveEnvSettingKeepsTheRestOfTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.env")
	original := "OBSERVE_URL=https://observe.example.com\nOBSERVE_ENROLL_TOKEN=obe_enroll_abc\nexport OBSERVE_ENROLL_TOKEN=obe_enroll_def\nOBSERVE_STATE_DIR=/var/lib/x\n"
	if err := os.WriteFile(path, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := removeEnvSetting(path, "OBSERVE_ENROLL_TOKEN"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if want := "OBSERVE_URL=https://observe.example.com\nOBSERVE_STATE_DIR=/var/lib/x\n"; string(got) != want {
		t.Fatalf("got %q", got)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed to %o", info.Mode().Perm())
	}
	if strings.Contains(string(got), "obe_enroll_") {
		t.Fatal("token still there")
	}
	// A file without the setting is left alone, and a missing one is an error to report.
	if err := removeEnvSetting(path, "OBSERVE_ENROLL_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if err := removeEnvSetting(path+".gone", "OBSERVE_ENROLL_TOKEN"); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}
