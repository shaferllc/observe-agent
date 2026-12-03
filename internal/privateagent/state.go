package privateagent

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	credentialFile = "credential"
	keyFile        = "ed25519.key"
	spoolFile      = "spool.jsonl"
)

// Credential is what Observe issued at enrollment (and at each rotation). It lives in the state directory with mode
// 0600.
type Credential struct {
	AgentID    string    `json:"agent_id"`
	Credential string    `json:"credential"`
	IssuedAt   time.Time `json:"issued_at"`
}

// State is the agent's state directory: the credential, the Ed25519 signing key and the result spool. It must be a
// persistent volume, or the agent cannot present its credential again after a restart.
type State struct{ Dir string }

func (s State) path(name string) string { return filepath.Join(s.Dir, name) }

// Prepare creates the directory (0700), tightens an existing one that others can read (it holds the key and the
// credential) and checks that it can be written.
func (s State) Prepare() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("state directory %s: %w", s.Dir, err)
	}
	if info, err := os.Stat(s.Dir); err == nil && info.IsDir() && info.Mode().Perm()&0o077 != 0 {
		// Best effort: a directory owned by somebody else (a bind mount) cannot be changed from here.
		_ = os.Chmod(s.Dir, 0o700)
	}
	probe, err := os.CreateTemp(s.Dir, ".write-test-*")
	if err != nil {
		return fmt.Errorf("state directory %s is not writable: %w", s.Dir, err)
	}
	name := probe.Name()
	probe.Close()
	return os.Remove(name)
}

// LoadCredential is the saved credential, or (nil, nil) when the agent has not enrolled yet.
func (s State) LoadCredential() (*Credential, error) {
	s.tighten(credentialFile)
	data, err := os.ReadFile(s.path(credentialFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c Credential
	if err := json.Unmarshal(data, &c); err != nil || c.Credential == "" {
		return nil, fmt.Errorf("%s is damaged (delete it and enroll again with a new token): %v", s.path(credentialFile), err)
	}
	return &c, nil
}

// SaveCredential replaces the credential atomically: write a temporary file, fsync, rename.
func (s State) SaveCredential(c Credential) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path(credentialFile), data, 0o600)
}

// LoadOrCreateKey is the signing key, generating and saving a new Ed25519 keypair on first use.
func (s State) LoadOrCreateKey() (ed25519.PrivateKey, error) {
	s.tighten(keyFile)
	data, err := os.ReadFile(s.path(keyFile))
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("%s is damaged (delete it and enroll again with a new token)", s.path(keyFile))
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.path(keyFile), err)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s is not an Ed25519 key", s.path(keyFile))
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(s.path(keyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// tighten repairs a state file somebody made readable by others: it holds secrets.
func (s State) tighten(name string) {
	if info, err := os.Stat(s.path(name)); err == nil && info.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(s.path(name), 0o600)
	}
}

// writeFileAtomic writes data to path through a temporary file in the same directory, so a crash leaves either the
// old file or the new one, never half of it.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileStream(path, mode, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// writeFileStream is writeFileAtomic for content produced piece by piece: fill writes it to a temporary file in the
// same directory, which is synced and renamed over path.
func writeFileStream(path string, mode os.FileMode, fill func(io.Writer) error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { tmp.Close(); os.Remove(name) }
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	out := bufio.NewWriterSize(tmp, 64<<10)
	if err := fill(out); err != nil {
		cleanup()
		return err
	}
	if err := out.Flush(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// removeEnvSetting deletes the NAME=value lines of name from an env file (the settings file the agent was started
// with), keeping its mode and everything else in it. A file without the setting is left alone.
func removeEnvSetting(path, name string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var kept []string
	removed := false
	for _, line := range strings.SplitAfter(string(data), "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if strings.HasPrefix(trimmed, name+"=") {
			removed = true
			continue
		}
		kept = append(kept, line)
	}
	if !removed {
		return nil
	}
	return writeFileAtomic(path, []byte(strings.Join(kept, "")), info.Mode().Perm())
}
