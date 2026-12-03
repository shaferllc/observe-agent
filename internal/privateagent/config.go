// Package privateagent is the Observe private agent: it enrolls with Observe, polls for the checks assigned to it,
// runs them inside the customer's network on its own schedule and posts signed results back. It only ever makes
// outbound HTTPS requests to Observe.
package privateagent

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"
)

const (
	DefaultURL      = "https://observe.live"
	DefaultStateDir = "/var/lib/observe-private-agent"
	// APIPath is the root of the agent API on the Observe server.
	APIPath = "/api/private-agent/v1"
)

// Config is the agent's configuration, read from the environment (OBSERVE_*, plus the standard proxy variables).
type Config struct {
	EnrollToken string
	// EnrollTokenFile is a file holding the enroll token (a Docker or Kubernetes secret), read when
	// OBSERVE_ENROLL_TOKEN is empty and deleted once the agent has enrolled, if it can be.
	EnrollTokenFile string
	// EnvFile is the settings file OBSERVE_ENROLL_TOKEN came from, when the agent can rewrite it: the token line is
	// removed once the agent has enrolled.
	EnvFile       string
	URL           string
	StateDir      string
	AllowTargets  string
	BlockMetadata bool
	CaptureBody   bool
	CAFile        string
}

// LoadConfig reads the configuration through getenv (os.Getenv in the agent) and reports every problem it finds
// in the values, not only the first.
func LoadConfig(getenv func(string) string) (Config, []error) {
	var problems []error
	cfg := Config{
		EnrollToken:   strings.TrimSpace(getenv("OBSERVE_ENROLL_TOKEN")),
		EnvFile:       strings.TrimSpace(getenv("OBSERVE_ENV_FILE")),
		URL:           strings.TrimRight(strings.TrimSpace(getenv("OBSERVE_URL")), "/"),
		StateDir:      strings.TrimSpace(getenv("OBSERVE_STATE_DIR")),
		AllowTargets:  strings.TrimSpace(getenv("OBSERVE_ALLOW_TARGETS")),
		CAFile:        strings.TrimSpace(getenv("OBSERVE_CA_FILE")),
		BlockMetadata: true,
		CaptureBody:   true,
	}
	if path := strings.TrimSpace(getenv("OBSERVE_ENROLL_TOKEN_FILE")); path != "" && cfg.EnrollToken == "" {
		cfg.EnrollTokenFile = path
		raw, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// Already used and deleted, or not mounted: only an agent that has not enrolled needs it.
		case err != nil:
			problems = append(problems, fmt.Errorf("OBSERVE_ENROLL_TOKEN_FILE: %w", err))
		default:
			cfg.EnrollToken = strings.TrimSpace(string(raw))
		}
	}
	if cfg.URL == "" {
		cfg.URL = DefaultURL
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	for _, flag := range []struct {
		name string
		dst  *bool
	}{{"OBSERVE_BLOCK_METADATA", &cfg.BlockMetadata}, {"OBSERVE_CAPTURE_BODY", &cfg.CaptureBody}} {
		raw := strings.TrimSpace(getenv(flag.name))
		if raw == "" {
			continue
		}
		value, ok := parseBool(raw)
		if !ok {
			problems = append(problems, fmt.Errorf("%s=%q is not true or false", flag.name, raw))
			continue
		}
		*flag.dst = value
	}

	parsed, err := url.Parse(cfg.URL)
	switch {
	case err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http"):
		problems = append(problems, fmt.Errorf("OBSERVE_URL=%q must be an http(s) URL such as %s", cfg.URL, DefaultURL))
	case parsed.Scheme == "http" && !isLoopback(parsed.Hostname()):
		problems = append(problems, fmt.Errorf("OBSERVE_URL=%q is plain http: the credential would travel unencrypted, use https", cfg.URL))
	}
	if cfg.EnrollToken != "" && !strings.HasPrefix(cfg.EnrollToken, "obe_enroll_") {
		problems = append(problems, fmt.Errorf("OBSERVE_ENROLL_TOKEN does not look like an enroll token (it starts with obe_enroll_)"))
	}
	return cfg, problems
}

func parseBool(raw string) (value, ok bool) {
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

// APIBase is the URL every API path hangs off.
func (c Config) APIBase() string { return c.URL + APIPath }

// RootCAs is the system pool plus the OBSERVE_CA_FILE bundle, or nil (the system pool) when none is set.
func (c Config) RootCAs() (*x509.CertPool, error) {
	if c.CAFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("OBSERVE_CA_FILE: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("OBSERVE_CA_FILE %s has no PEM certificates in it", c.CAFile)
	}
	return pool, nil
}

// Redacted is the configuration as one line for logs: the enroll token is never printed.
func (c Config) Redacted() string {
	token := "none"
	if c.EnrollToken != "" {
		token = "set"
	}
	allow := c.AllowTargets
	if allow == "" {
		allow = "any"
	}
	return fmt.Sprintf("url=%s state_dir=%s enroll_token=%s allow_targets=%s block_metadata=%t capture_body=%t ca_file=%q",
		c.URL, c.StateDir, token, allow, c.BlockMetadata, c.CaptureBody, c.CAFile)
}
