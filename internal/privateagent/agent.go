package privateagent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/netcheck"
	"github.com/shaferllc/observe-agent/internal/transport"
)

// ErrRevoked means Observe no longer accepts this agent's credential: it was revoked or deleted. The agent stops
// and exits non-zero rather than retrying forever.
var ErrRevoked = errors.New("Observe no longer accepts this agent's credential (revoked or deleted): stopping")

const (
	defaultPoll       = 30 * time.Second
	minPoll           = 5 * time.Second
	maxPoll           = 5 * time.Minute
	failedPollRetry   = 30 * time.Second
	defaultConcurrent = 8
	defaultRotateAge  = 30 * 24 * time.Hour
	defaultTick       = 500 * time.Millisecond
	signatureRetry    = 5 * time.Minute
	rotateRetry       = time.Minute
	finalFlushTimeout = 5 * time.Second
)

// Agent is a private agent: it enrolls, polls Observe for its assignments, runs them on a local schedule and posts
// the results. Only outbound HTTPS connections are made.
type Agent struct {
	Cfg    Config
	State  State
	Client *Client
	Runner *httpcheck.Runner
	// Net runs the TCP, ping and DNS checks; nil leaves those types skipped (as an older agent would).
	Net     *netcheck.Runner
	Sched   *Scheduler
	Sender  *Sender
	Log     *log.Logger
	Version string
	Now     func() time.Time

	// Tunables, left zero in production.
	Concurrency int
	PlanBackoff time.Duration
	RotateEvery time.Duration
	// RotateRetryEvery is how long a failed rotation waits before it is tried again (a minute unless a test shortens it).
	RotateRetryEvery time.Duration
	TickEvery        time.Duration
	// PollEvery overrides the interval Observe asks for.
	PollEvery time.Duration

	mu            sync.Mutex
	cred          *Credential
	rotateHold    time.Time
	rotatePending bool
	etag          string
	pollInterval  time.Duration
	confirm       Confirm
	leaseSeconds  int
	leaseUntil    time.Time
	strictLease   bool
	failing       string
	warnedTypes   map[string]bool
	announcedNews string
	// confirmJobs tracks running confirm jobs, so a shutdown waits for their results.
	confirmJobs sync.WaitGroup
	// slots bounds the checks in flight at once, the scheduler's and confirm jobs' together (Concurrency).
	slots     chan struct{}
	slotsOnce sync.Once
}

// checkSlots is the semaphore shared by scheduled checks and confirm jobs: Concurrency slots (defaultConcurrent
// when unset).
func (a *Agent) checkSlots() chan struct{} {
	a.slotsOnce.Do(func() {
		limit := a.Concurrency
		if limit <= 0 {
			limit = defaultConcurrent
		}
		a.slots = make(chan struct{}, limit)
	})
	return a.slots
}

// acquireSlot waits for a free check slot; false when ctx ends first.
func (a *Agent) acquireSlot(ctx context.Context) bool {
	select {
	case a.checkSlots() <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (a *Agent) releaseSlot() { <-a.checkSlots() }

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Agent) logf(format string, args ...any) {
	if a.Log != nil {
		a.Log.Printf(format, args...)
	}
}

func (a *Agent) info() AgentInfo {
	host, _ := os.Hostname()
	return AgentInfo{Version: a.Version, Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH}
}

// Run enrolls if needed and then works until ctx ends (returning nil) or Observe revokes the agent (ErrRevoked).
// Results that could not be posted are kept in the state directory for the next run.
func (a *Agent) Run(ctx context.Context) error {
	if a.Sched == nil {
		a.Sched = NewScheduler()
	}
	if err := a.State.Prepare(); err != nil {
		return err
	}
	if warning := EphemeralStateWarning(a.State.Dir); warning != "" {
		a.logf("warning: %s", warning)
	}
	key, err := a.State.LoadOrCreateKey()
	if err != nil {
		return err
	}
	cred, err := a.State.LoadCredential()
	if err != nil {
		return err
	}
	a.Client.SetIdentity(key, "")
	if cred == nil {
		if cred, err = a.enroll(ctx, key); err != nil {
			return err
		}
	}
	a.cred = cred
	a.Client.SetIdentity(key, cred.Credential)
	a.logf("agent %s ready (observe-private-agent %s)", cred.AgentID, a.Version)

	a.Sender.Client = a.Client
	a.Sender.Info = a.info()
	a.Sender.SpoolPath = a.State.path(spoolFile)
	a.Sender.Log = a.Log
	revoked := make(chan error, 1)
	if n, err := a.Sender.LoadSpool(); err != nil {
		a.logf("could not read the result spool: %v", err)
	} else if n > 0 {
		a.logf("replaying %d results kept from the last run", n)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.Sender.OnRevoked = func(err error) {
		select {
		case revoked <- fmt.Errorf("%w (%v)", ErrRevoked, err):
		default:
		}
		cancel()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.Sender.Run(runCtx) }()
	runner := &checkRunner{agent: a}
	go func() { defer wg.Done(); runner.loop(runCtx) }()

	pollErr := a.pollLoop(runCtx)
	select {
	case err := <-revoked:
		pollErr = err
	default:
	}
	cancel()
	runner.wait()
	a.confirmJobs.Wait()
	wg.Wait()

	if !errors.Is(pollErr, ErrRevoked) {
		flushCtx, stop := context.WithTimeout(context.Background(), finalFlushTimeout)
		a.Sender.Flush(flushCtx)
		stop()
	}
	if err := a.Sender.SaveSpool(); err != nil {
		a.logf("could not write the result spool: %v", err)
	}
	if errors.Is(pollErr, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return pollErr
}

// enroll trades the one-time token for a credential. It retries what may pass (Observe down, network) and gives up
// on what will not (a spent or unknown token).
func (a *Agent) enroll(ctx context.Context, key []byte) (*Credential, error) {
	if a.Cfg.EnrollToken == "" {
		return nil, errors.New("this agent is not enrolled yet and OBSERVE_ENROLL_TOKEN is not set: create a private agent in Observe and pass its enroll token")
	}
	info := a.info()
	req := EnrollRequest{
		EnrollToken: a.Cfg.EnrollToken,
		PublicKey:   PublicKey(key),
		Hostname:    info.Hostname,
		OS:          info.OS,
		Arch:        info.Arch,
		Version:     a.Version,
	}
	wait := 5 * time.Second
	// lostAnswer is set when an attempt may have reached Observe without its answer reaching us: if the token then
	// turns out to be spent, it was probably spent by that attempt.
	lostAnswer := false
	for {
		resp, err := a.Client.Enroll(ctx, req)
		if err == nil {
			cred := Credential{AgentID: resp.AgentID, Credential: resp.Credential, IssuedAt: a.now().UTC()}
			if err := a.State.SaveCredential(cred); err != nil {
				return nil, fmt.Errorf("enrolled, but could not save the credential (the enroll token is now spent): %w", err)
			}
			a.scrubEnrollToken()
			if resp.PollSeconds > 0 {
				a.setPollInterval(time.Duration(resp.PollSeconds) * time.Second)
			}
			a.logf("enrolled as agent %s", resp.AgentID)
			return &cred, nil
		}
		var api *APIError
		if errors.As(err, &api) {
			switch {
			case api.Status == http.StatusTooManyRequests || api.Status == http.StatusServiceUnavailable || api.Status == http.StatusNotFound:
				// Rate limited, Observe mid-deploy, or the feature switched off on the server: the token is untouched.
				wait = orDefault(api.RetryAfter, transport.DefaultRetryAfter)
			case api.Status == http.StatusForbidden:
				wait = a.planBackoff()
				a.logf("Observe refused to enroll this agent (%s): %v", api.Code, err)
			case api.Status >= 500:
				lostAnswer = true
			default:
				refusal := enrollRefusal(api)
				if lostAnswer && api.Code == "token_used" {
					refusal += ". If an earlier attempt of this run was answered but the answer was lost, Observe enrolled the agent without us getting the credential: use Reset enrollment in Observe and start again with the new token"
				}
				return nil, fmt.Errorf("%s: %w", refusal, err)
			}
		} else {
			lostAnswer = true // a network error: the request may have been processed
		}
		a.logf("could not enroll, retrying in %s: %v", wait.Round(time.Second), err)
		if !sleep(ctx, wait) {
			return nil, ctx.Err()
		}
		if wait < 5*time.Minute {
			wait *= 2
		}
	}
}

// scrubEnrollToken removes the spent enroll token from where the agent was given it, as far as it can: the settings
// file it came from (OBSERVE_ENV_FILE) and the token file (OBSERVE_ENROLL_TOKEN_FILE). It never logs the token. The
// installer removes it from the service settings as well; the process environment of a container cannot be changed.
func (a *Agent) scrubEnrollToken() {
	a.Cfg.EnrollToken = ""
	if a.Cfg.EnvFile != "" {
		if err := removeEnvSetting(a.Cfg.EnvFile, "OBSERVE_ENROLL_TOKEN"); err != nil {
			a.logf("enrolled; could not remove the spent enroll token from %s (delete that line): %v", a.Cfg.EnvFile, err)
		}
	}
	if a.Cfg.EnrollTokenFile != "" {
		if err := os.Remove(a.Cfg.EnrollTokenFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.logf("enrolled; could not delete the spent enroll token file %s (delete it): %v", a.Cfg.EnrollTokenFile, err)
		}
	}
}

// enrollRefusal explains a refused enrollment, which the agent does not retry.
func enrollRefusal(api *APIError) string {
	switch api.Code {
	case "token_used":
		return "enrollment refused: the enroll token was already used (use Reset enrollment in Observe for a new one)"
	case "token_expired":
		return "enrollment refused: the enroll token has expired (use Reset enrollment in Observe for a new one)"
	case "invalid_token":
		return "enrollment refused: Observe does not know this enroll token, or the agent was revoked"
	case "timestamp":
		return "enrollment refused: this machine's clock is more than five minutes off Observe's (fix the clock and start again)"
	case "validation", "public_key":
		return "enrollment refused: Observe did not accept the enroll request"
	}
	return "enrollment was refused"
}

func retryAfterOf(err error) time.Duration {
	var api *APIError
	if errors.As(err, &api) {
		return api.RetryAfter
	}
	return 0
}

func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (a *Agent) setPollInterval(d time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pollInterval = d
}

// pollLoop fetches assignments until ctx ends or the agent is revoked.
func (a *Agent) pollLoop(ctx context.Context) error {
	for {
		next, err := a.poll(ctx)
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !sleep(ctx, jitter(next)) {
			return ctx.Err()
		}
	}
}

// jitter spreads polls by up to 10% so a fleet restarted together does not poll together.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d + time.Duration(rand.Int63n(int64(d)/10+1))
}

// poll fetches the assignments once and applies them. It returns how long to wait before the next poll.
func (a *Agent) poll(ctx context.Context) (time.Duration, error) {
	a.mu.Lock()
	etag := a.etag
	a.mu.Unlock()

	got, err := a.Client.Assignments(ctx, etag)
	if err != nil {
		return a.pollFailed(ctx, err)
	}
	a.recovered()
	if got == nil { // 304: nothing changed
		a.mu.Lock()
		a.renewLease(a.leaseSeconds, a.strictLease)
		wait := a.pollWait()
		a.mu.Unlock()
		if err := a.maybeRotate(ctx, false); err != nil {
			return 0, err
		}
		return wait, nil
	}

	now := a.now()
	checks := a.runnable(got.Checks)
	a.Sched.Apply(checks, now)
	if n := a.Sched.RunNow(got.RunNow, now); n > 0 {
		a.logf("running %d check(s) now, as asked", n)
	}
	a.startConfirmJobs(ctx, got.ConfirmJobs, now)

	a.mu.Lock()
	a.etag = got.ETag
	a.confirm = got.Confirm
	a.renewLease(got.LeaseSeconds, got.StrictLease)
	if got.PollSeconds > 0 {
		a.pollInterval = time.Duration(got.PollSeconds) * time.Second
	}
	wait := a.pollWait()
	newer := got.LatestAgentVersion != "" && got.LatestAgentVersion != a.Version && got.LatestAgentVersion != a.announcedNews
	if newer {
		a.announcedNews = got.LatestAgentVersion
	}
	a.mu.Unlock()
	if newer {
		a.logf("a newer agent is available: %s (running %s)", got.LatestAgentVersion, a.Version)
	}
	if err := a.maybeRotate(ctx, got.Rotate); err != nil {
		return 0, err
	}
	return wait, nil
}

// runnable keeps the checks this agent can run: HTTP, and TCP, ping and DNS when the network runner is wired.
func (a *Agent) runnable(checks []httpcheck.Check) []httpcheck.Check {
	out := make([]httpcheck.Check, 0, len(checks))
	for _, c := range checks {
		switch strings.ToLower(c.Type) {
		case "", "http", "https":
			c.Type = "http"
			out = append(out, c)
		case "tcp", "ping", "dns":
			if a.Net != nil {
				c.Type = strings.ToLower(c.Type)
				out = append(out, c)
				continue
			}
			a.warnUnsupported(c.Type)
		default:
			a.warnUnsupported(c.Type)
		}
	}
	return out
}

// warnUnsupported logs once per type that checks of that type are skipped.
func (a *Agent) warnUnsupported(checkType string) {
	a.mu.Lock()
	if a.warnedTypes == nil {
		a.warnedTypes = map[string]bool{}
	}
	first := !a.warnedTypes[checkType]
	a.warnedTypes[checkType] = true
	a.mu.Unlock()
	if first {
		a.logf("this agent version cannot run %q checks yet; they are skipped (upgrade the agent)", checkType)
	}
}

// execute runs one check with the runner for its type.
func (a *Agent) execute(ctx context.Context, check httpcheck.Check) httpcheck.Outcome {
	if a.Net != nil && netcheck.Supports(check.Type) {
		return a.Net.Run(ctx, check)
	}
	return a.Runner.Run(ctx, check)
}

// pollWait is the interval to the next poll. Callers hold a.mu.
func (a *Agent) pollWait() time.Duration {
	d := a.pollInterval
	if a.PollEvery > 0 {
		d = a.PollEvery
	}
	if d <= 0 {
		d = defaultPoll
	}
	if a.PollEvery <= 0 {
		if d < minPoll {
			d = minPoll
		}
		if d > maxPoll {
			d = maxPoll
		}
	}
	return d
}

// renewLease extends the lease after a successful poll. Callers hold a.mu.
func (a *Agent) renewLease(seconds int, strict bool) {
	a.leaseSeconds, a.strictLease = seconds, strict
	if seconds > 0 {
		a.leaseUntil = a.now().Add(time.Duration(seconds) * time.Second)
	} else {
		a.leaseUntil = time.Time{}
	}
}

// leaseLapsed reports whether the last successful poll is older than the lease: group failover checks stop then,
// since another member of the group has taken their monitors over.
func (a *Agent) leaseLapsed(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.leaseUntil.IsZero() && now.After(a.leaseUntil)
}

// startConfirmJobs runs each confirm job once, in the background, and queues its answer with the job's token. A job
// past its deadline, or of a type this agent can't run, is skipped. Jobs take check slots like scheduled checks, so
// a burst of them never runs more than Concurrency checks at once; one still waiting for a slot at its deadline is
// dropped (Observe has decided without it).
func (a *Agent) startConfirmJobs(ctx context.Context, jobs []ConfirmJob, now time.Time) {
	for _, job := range jobs {
		if job.Token == "" || (job.Deadline > 0 && now.Unix() >= job.Deadline) {
			continue
		}
		check := job.Check
		if check.MonitorID == "" {
			check.MonitorID = job.MonitorID
		}
		runnable := a.runnable([]httpcheck.Check{check})
		if len(runnable) == 0 {
			continue
		}
		check = runnable[0]
		a.confirmJobs.Add(1)
		deadline := job.Deadline
		go func() {
			defer a.confirmJobs.Done()
			if !a.acquireSlot(ctx) {
				return
			}
			defer a.releaseSlot()
			if deadline > 0 && a.now().Unix() >= deadline {
				return
			}
			a.runConfirmJob(ctx, check, job.Token)
		}()
	}
}

// runConfirmJob runs a sibling's check once (the sibling already re-checked it) and queues the answer.
func (a *Agent) runConfirmJob(ctx context.Context, check httpcheck.Check, token string) {
	checkedAt := a.now()
	defer func() {
		if recovered := recover(); recovered != nil {
			a.logf("confirm check %s crashed: %v", check.MonitorID, recovered)
		}
	}()
	out := a.execute(ctx, check)
	if ctx.Err() != nil {
		return
	}
	result := NewResult(check, out, checkedAt)
	result.ConfirmToken = token
	a.Sender.Enqueue(result)
}

// leaseExpired reports whether Observe has been out of reach for longer than a strict lease allows. Without a
// strict lease the agent keeps checking while Observe is away: the results are buffered and replayed.
func (a *Agent) leaseExpired(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.strictLease && !a.leaseUntil.IsZero() && now.After(a.leaseUntil)
}

func (a *Agent) recovered() {
	a.mu.Lock()
	was := a.failing
	a.failing = ""
	a.mu.Unlock()
	if was != "" {
		a.logf("Observe is reachable again")
	}
}

// pollFailed decides what a failed poll means.
func (a *Agent) pollFailed(ctx context.Context, err error) (time.Duration, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if isRevoked(err) {
		return 0, fmt.Errorf("%w (%v)", ErrRevoked, err)
	}
	var api *APIError
	if errors.As(err, &api) {
		switch {
		case api.Status == http.StatusUnauthorized:
			return a.signingRefused(api), nil
		case api.Status == http.StatusForbidden:
			// Suspended, or the plan no longer includes private agents: stop checking, keep the credential, look
			// again later.
			if api.Code != "plan_limit" { // past the plan's agent limit the checks keep running and their results are kept
				a.Sched.Clear()
				a.mu.Lock()
				a.etag = ""
				a.mu.Unlock()
			}
			a.logFailure(fmt.Sprintf("Observe refuses this agent (%s); checking paused, trying again in %s: %v", api.Code, a.planBackoff().Round(time.Minute), err))
			return a.planBackoff(), nil
		case api.Status == http.StatusTooManyRequests || api.Status == http.StatusServiceUnavailable || api.Status == http.StatusNotFound:
			// 404 is the feature switched off on the server: keep the state and ask again later.
			wait := orDefault(api.RetryAfter, transport.DefaultRetryAfter)
			a.logFailure(fmt.Sprintf("Observe asked the agent to wait (%v); polling again in %s", err, wait.Round(time.Second)))
			return wait, nil
		}
	}
	a.logFailure(fmt.Sprintf("could not fetch assignments, keeping the current ones: %v", err))
	return failedPollRetry, nil
}

// signingRefused is the wait after a 401 that is not "unauthorized": the request was refused, the credential was not.
func (a *Agent) signingRefused(api *APIError) time.Duration {
	switch api.Code {
	case "timestamp":
		a.logFailure("this machine's clock is more than five minutes off Observe's: sync it (NTP); trying again soon")
		return failedPollRetry
	case "replay":
		a.logFailure("Observe saw a request nonce twice; trying again")
		return minPoll
	case "signature", "signature_missing":
		a.logFailure(fmt.Sprintf("Observe cannot verify this agent's signatures (%s). If the key in %s is not the one Observe has, use Reset enrollment and start the agent with the new enroll token", api.Code, a.State.Dir))
		return signatureRetry
	}
	a.logFailure(fmt.Sprintf("Observe refused the request: %v", api))
	return signatureRetry
}

func (a *Agent) planBackoff() time.Duration {
	if a.PlanBackoff > 0 {
		return a.PlanBackoff
	}
	return planBackoff
}

// logFailure logs the first of a run of failures; recovered() ends the run.
func (a *Agent) logFailure(message string) {
	a.mu.Lock()
	first := a.failing != message
	a.failing = message
	a.mu.Unlock()
	if first {
		a.logf("%s", message)
	}
}

// maybeRotate swaps the credential when Observe asks (rotate: true) or it is older than RotateEvery. A failure is
// retried later (the old credential keeps working, and asking again after a lost answer is allowed); only a
// credential Observe no longer knows is an error that ends the agent.
func (a *Agent) maybeRotate(ctx context.Context, asked bool) error {
	every := a.RotateEvery
	if every <= 0 {
		every = defaultRotateAge
	}
	// An asked-for rotation that failed stays due: a 304 poll does not repeat the request.
	asked = asked || a.rotatePending
	if !asked && a.now().Sub(a.cred.IssuedAt) < every {
		return nil
	}
	if a.now().Before(a.rotateHold) {
		return nil
	}
	resp, err := a.Client.Rotate(ctx)
	if err != nil {
		if isRevoked(err) {
			return fmt.Errorf("%w (%v)", ErrRevoked, err)
		}
		a.rotatePending = asked
		if ctx.Err() == nil {
			hold := orDefault(a.RotateRetryEvery, rotateRetry)
			if wait := retryAfterOf(err); wait > hold {
				hold = wait
			}
			a.rotateHold = a.now().Add(hold)
			a.logf("could not rotate the credential, trying again in %s: %v", hold.Round(time.Second), err)
		}
		return nil
	}
	next := Credential{AgentID: a.cred.AgentID, Credential: resp.Credential, IssuedAt: a.now().UTC()}
	if err := a.State.SaveCredential(next); err != nil {
		// The new credential is live on the server: use it for this run even if it cannot be kept.
		a.logf("rotated the credential but could not save it (a restart will need a new enrollment): %v", err)
	}
	key, _ := a.Client.identity()
	a.Client.SetIdentity(key, next.Credential)
	a.cred = &next
	a.rotateHold, a.rotatePending = time.Time{}, false
	a.logf("credential rotated (now %s…)", credentialPrefix(next.Credential))
	return nil
}

// credentialPrefix is the first 12 characters of a credential, which Observe shows too: enough to match a log line
// to an agent, not enough to use it.
func credentialPrefix(credential string) string {
	if len(credential) > 12 {
		return credential[:12]
	}
	return credential
}

// checkRunner is the scheduler's driver: it hands due checks to goroutines, a bounded number at a time (the agent's
// check slots, shared with confirm jobs).
type checkRunner struct {
	agent *Agent
	wg    sync.WaitGroup
}

func (r *checkRunner) wait() { r.wg.Wait() }

func (r *checkRunner) loop(ctx context.Context) {
	a := r.agent
	tick := a.TickEvery
	if tick <= 0 {
		tick = defaultTick
	}
	slots := a.checkSlots()
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := a.now()
		if a.leaseExpired(now) && a.Sched.Len() > 0 {
			a.Sched.Clear()
			a.mu.Lock()
			a.etag = ""
			a.mu.Unlock()
			a.logf("the lease from Observe ran out and Observe is out of reach: checks paused until it answers")
			continue
		}
		if a.leaseLapsed(now) {
			if n := a.Sched.Drop(func(check httpcheck.Check) bool { return check.GroupFailover }); n > 0 {
				a.mu.Lock()
				a.etag = ""
				a.mu.Unlock()
				a.logf("the lease from Observe ran out: %d group check(s) handed back to the group's other agents until Observe answers", n)
			}
		}
		free := cap(slots) - len(slots)
		if free <= 0 {
			continue
		}
		for _, check := range a.Sched.Due(now, free) {
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				if !a.acquireSlot(ctx) {
					a.Sched.Done(check.MonitorID, a.now())
					return
				}
				defer a.releaseSlot()
				a.runCheck(ctx, check)
				a.Sched.Done(check.MonitorID, a.now())
			}()
		}
	}
}

// runCheck runs one check and queues its result. A failure is checked once more after Observe's confirm delay,
// from this same place, so a blip does not become an incident; the later verdict is the one reported.
func (a *Agent) runCheck(ctx context.Context, check httpcheck.Check) {
	checkedAt := a.now()
	// A check the agent cannot run (a bug, a hostile response) must not take the agent down with it: report it as
	// failed, so it is seen, and carry on.
	defer func() {
		if recovered := recover(); recovered != nil {
			a.logf("check %s crashed and was reported as failed: %v", check.MonitorID, recovered)
			message := "The agent could not run this check (internal error)"
			a.Sender.Enqueue(NewResult(check, httpcheck.Outcome{ErrorMessage: message, FailureReason: "error"}, checkedAt))
		}
	}()
	out := a.execute(ctx, check)
	if ctx.Err() != nil {
		return
	}
	a.mu.Lock()
	confirm := a.confirm
	a.mu.Unlock()
	wantsConfirm := check.ConfirmOnFailure == nil || *check.ConfirmOnFailure
	if !out.Up && !out.Blocked && out.ErrorState == "" && confirm.Enabled && wantsConfirm {
		if !sleep(ctx, time.Duration(confirm.DelayMs)*time.Millisecond) {
			return
		}
		checkedAt = a.now()
		out = a.execute(ctx, check)
		if ctx.Err() != nil {
			return
		}
	}
	a.Sender.Enqueue(NewResult(check, out, checkedAt))
}
