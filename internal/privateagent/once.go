package privateagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/shaferllc/observe-agent/internal/policy"
)

// Once runs one assigned check right now and prints the result as JSON, without posting it: for trying a monitor
// from the machine the agent runs on. The agent must already be enrolled.
func (a *Agent) Once(ctx context.Context, monitorID string, w io.Writer) error {
	cred, err := a.State.LoadCredential()
	if err != nil {
		return err
	}
	if cred == nil {
		return errors.New("this agent is not enrolled yet: start it once with OBSERVE_ENROLL_TOKEN set")
	}
	key, err := a.State.LoadOrCreateKey()
	if err != nil {
		return err
	}
	a.Client.SetIdentity(key, cred.Credential)

	assignments, err := a.Client.Assignments(ctx, "")
	if err != nil {
		return err
	}
	if assignments == nil {
		return errors.New("Observe sent no assignments")
	}
	for _, check := range a.runnable(assignments.Checks) {
		if check.MonitorID != monitorID {
			continue
		}
		started := a.now()
		out := a.execute(ctx, check)
		encoded, err := json.MarshalIndent(NewResult(check, out, started), "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(encoded))
		return err
	}
	return fmt.Errorf("monitor %q is not assigned to this agent (or is a check type this agent cannot run)", monitorID)
}

// CheckConfig validates the configuration without starting: the values, the allowlist, the CA file, the state
// directory and whether Observe answers. It prints one line per check and returns an error when any failed.
func CheckConfig(ctx context.Context, cfg Config, httpClient *http.Client, w io.Writer) error {
	failed := 0
	report := func(ok bool, format string, args ...any) {
		mark := "ok  "
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Fprintf(w, "%s %s\n", mark, fmt.Sprintf(format, args...))
	}

	report(true, "configuration: %s", cfg.Redacted())

	if _, err := policy.Parse(cfg.AllowTargets, cfg.BlockMetadata); err != nil {
		report(false, "%v", err)
	} else {
		report(true, "target policy")
	}

	if _, err := cfg.RootCAs(); err != nil {
		report(false, "%v", err)
	} else if cfg.CAFile != "" {
		report(true, "CA bundle %s", cfg.CAFile)
	}

	state := State{Dir: cfg.StateDir}
	switch err := state.Prepare(); {
	case err != nil:
		report(false, "state directory %s: %v", cfg.StateDir, err)
	default:
		cred, err := state.LoadCredential()
		switch {
		case err != nil:
			report(false, "credential: %v", err)
		case cred != nil:
			report(true, "state directory %s (enrolled as agent %s)", cfg.StateDir, cred.AgentID)
		case cfg.EnrollToken != "":
			report(true, "state directory %s (not enrolled yet; will enroll with OBSERVE_ENROLL_TOKEN)", cfg.StateDir)
		default:
			report(false, "state directory %s holds no credential and OBSERVE_ENROLL_TOKEN is not set", cfg.StateDir)
		}
		if warning := EphemeralStateWarning(cfg.StateDir); warning != "" {
			fmt.Fprintf(w, "warn %s\n", warning)
		}
	}

	// Reachability, without credentials: any HTTP answer (even a 401) means Observe is there.
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, cfg.APIBase()+"/assignments", nil)
	if err == nil {
		var resp *http.Response
		if resp, err = httpClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		report(false, "cannot reach %s: %v", cfg.URL, err)
	} else {
		report(true, "reached %s", cfg.URL)
	}

	if failed > 0 {
		return fmt.Errorf("%d check(s) failed", failed)
	}
	return nil
}
