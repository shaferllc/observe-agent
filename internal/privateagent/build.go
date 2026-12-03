package privateagent

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"runtime"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/netcheck"
	"github.com/shaferllc/observe-agent/internal/policy"
	"github.com/shaferllc/observe-agent/internal/transport"
)

// MaxCheckBodyBytes is how much of a target's response the agent reads. Observe's own checks read 10 MB; here several
// checks run at once on a customer's machine, so the cap is lower and a larger response fails the check.
const MaxCheckBodyBytes = 5 << 20

// ProductName is the agent's name in User-Agent headers and logs.
const ProductName = "observe-private-agent"

// NewAPIClient is the HTTP client for talking to Observe: the proxy from the environment and the extra CA bundle,
// but not the target policy, which governs what the checks reach, not Observe itself.
func NewAPIClient(cfg Config) (*http.Client, error) {
	roots, err := cfg.RootCAs()
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConns:          4,
			IdleConnTimeout:       60 * time.Second,
		},
		// An API answer is never a redirect; following one would send the credential somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// New wires an Agent from the configuration: the target policy and the guarded transport the checks use, and the
// signed client for Observe.
func New(cfg Config, version string, logger *log.Logger) (*Agent, error) {
	pol, err := policy.Parse(cfg.AllowTargets, cfg.BlockMetadata)
	if err != nil {
		return nil, err
	}
	pol.ExemptProxies()
	roots, err := cfg.RootCAs()
	if err != nil {
		return nil, err
	}
	api, err := NewAPIClient(cfg)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	agentUA := transport.UserAgent(ProductName, version) + " (" + runtime.GOOS + "; " + runtime.GOARCH + ")"
	return &Agent{
		Cfg:     cfg,
		State:   State{Dir: cfg.StateDir},
		Version: version,
		Log:     logger,
		Client:  &Client{Base: cfg.APIBase(), HTTP: api, UserAgent: agentUA},
		Runner: &httpcheck.Runner{
			Transport:   httpcheck.NewTransport(pol.DialContext(dialer), roots),
			Policy:      pol,
			CaptureBody: cfg.CaptureBody,
			UserAgent:   httpcheck.DefaultUserAgent,
			// With defaultConcurrent checks in flight at once this keeps the agent's peak memory in the tens of MB.
			MaxBodyBytes: MaxCheckBodyBytes,
		},
		Net: &netcheck.Runner{
			Policy: pol,
			Dial:   pol.DialContext(dialer),
		},
		Sched:  NewScheduler(),
		Sender: &Sender{},
	}, nil
}
