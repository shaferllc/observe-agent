package privateagent

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func TestConfigRequiresHTTPSExceptForLoopback(t *testing.T) {
	cases := map[string]bool{
		"https://observe.example.com":   true,
		"http://localhost:8080":         true,
		"http://127.0.0.1:9000":         true,
		"http://[::1]:9000":             true,
		"http://observe.example.com":    false,
		"http://10.0.0.5":               false,
		"http://localhost.example.com":  false,
		"ftp://observe.example.com":     false,
		"observe.example.com":           false,
		"https://":                      false,
		"http://127.0.0.1.nip.example/": false,
	}
	for url, ok := range cases {
		_, problems := LoadConfig(env(map[string]string{"OBSERVE_URL": url}))
		if ok && len(problems) > 0 {
			t.Errorf("%s: unexpected problems %v", url, problems)
		}
		if !ok && len(problems) == 0 {
			t.Errorf("%s: should have been refused", url)
		}
	}
}

func TestConfigRefusesATokenThatIsNotAnEnrollToken(t *testing.T) {
	_, problems := LoadConfig(env(map[string]string{"OBSERVE_ENROLL_TOKEN": "oba_a_credential"}))
	if len(problems) != 1 || !strings.Contains(problems[0].Error(), "obe_enroll_") {
		t.Fatalf("got %v", problems)
	}
}

func TestConfigNeverPrintsTheEnrollToken(t *testing.T) {
	cfg, problems := LoadConfig(env(map[string]string{"OBSERVE_ENROLL_TOKEN": "obe_enroll_secretvalue"}))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	for _, shown := range []string{cfg.Redacted(), strings.Join(errorStrings(LoadConfigProblems("obe_enroll_secretvalue", "http://example.com")), " ")} {
		if strings.Contains(shown, "secretvalue") {
			t.Fatalf("token leaked: %s", shown)
		}
	}
	if !strings.Contains(cfg.Redacted(), "enroll_token=set") {
		t.Fatalf("got %s", cfg.Redacted())
	}
}

// LoadConfigProblems is the problems LoadConfig reports for a token and a URL.
func LoadConfigProblems(token, url string) []error {
	_, problems := LoadConfig(env(map[string]string{"OBSERVE_ENROLL_TOKEN": token, "OBSERVE_URL": url}))
	return problems
}

func errorStrings(errs []error) []string {
	out := make([]string, 0, len(errs))
	for _, err := range errs {
		out = append(out, err.Error())
	}
	return out
}

func TestConfigReadsTheEnrollTokenFromAFileWhenTheVariableIsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("obe_enroll_fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, problems := LoadConfig(env(map[string]string{"OBSERVE_ENROLL_TOKEN_FILE": path}))
	if len(problems) != 0 || cfg.EnrollToken != "obe_enroll_fromfile" || cfg.EnrollTokenFile != path {
		t.Fatalf("%+v %v", cfg, problems)
	}
	cfg, _ = LoadConfig(env(map[string]string{"OBSERVE_ENROLL_TOKEN": "obe_enroll_env", "OBSERVE_ENROLL_TOKEN_FILE": path}))
	if cfg.EnrollToken != "obe_enroll_env" {
		t.Fatalf("the variable wins: %q", cfg.EnrollToken)
	}
	cfg, problems = LoadConfig(env(map[string]string{"OBSERVE_ENROLL_TOKEN_FILE": filepath.Join(t.TempDir(), "gone")}))
	if len(problems) != 0 || cfg.EnrollToken != "" {
		t.Fatalf("a missing token file is not a problem once the agent has enrolled: %+v %v", cfg, problems)
	}
}

func TestAPIClientRefusesRedirects(t *testing.T) {
	var followed bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer elsewhere.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer api.Close()

	client, err := NewAPIClient(Config{})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, api.URL, nil)
	req.Header.Set("Authorization", "Bearer oba_secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || followed {
		t.Fatalf("status %d, followed=%v: the credential must never follow a redirect", resp.StatusCode, followed)
	}
}
