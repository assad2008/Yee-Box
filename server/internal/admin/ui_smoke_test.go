package admin

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestUIAuthenticatedSmoke drives the embedded SPA in real headless Chrome
// through CDP using a session cookie obtained via the API. Enable with
// YEEBOX_UI_SMOKE=1 (requires node and Chrome/Chromium).
func TestUIAuthenticatedSmoke(t *testing.T) {
	if os.Getenv("YEEBOX_UI_SMOKE") != "1" {
		t.Skip("set YEEBOX_UI_SMOKE=1 to run authenticated UI smoke test")
	}
	chrome := os.Getenv("CHROME_PATH")
	if chrome == "" {
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	}
	if _, err := os.Stat(chrome); err != nil {
		t.Skipf("chrome not found: %v", err)
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skipf("node not found: %v", err)
	}
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	u := mustParseURL(t, env.baseURL)
	cookies := env.httpClient.Jar.Cookies(u)
	cookieValue := ""
	for _, c := range cookies {
		if c.Name == CookieName {
			cookieValue = c.Value
		}
	}
	if cookieValue == "" {
		t.Fatal("session cookie missing after login")
	}
	routes := []string{
		"/overview", "/devices", "/devices/new", "/devices/box-01", "/groups", "/templates",
		"/entries", "/rules", "/ports", "/port-pools", "/access", "/blocks",
		"/sessions", "/history", "/traffic", "/limits", "/events", "/diagnostics",
		"/alerts", "/notifications", "/maintenance", "/operations", "/node", "/certificates",
		"/changes", "/backups", "/accounts", "/audit", "/me", "/preferences",
	}
	routesJSON, _ := json.Marshal(routes)
	script := filepath.Join("testdata", "ui_smoke.mjs")
	cmd := exec.Command("node", script, env.baseURL, cookieValue, chrome, string(routesJSON))
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ui smoke failed: %v\n%s", err, string(out))
	}
	t.Logf("ui smoke output:\n%s", string(out))
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "{") {
			var rec struct {
				Route  string   `json:"route"`
				OK     bool     `json:"ok"`
				Title  string   `json:"title"`
				Errors []string `json:"errors"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil {
				if !rec.OK || len(rec.Errors) > 0 {
					t.Fatalf("route %s failed: %+v", rec.Route, rec)
				}
				if rec.Title == "" {
					t.Fatalf("route %s rendered no page title", rec.Route)
				}
			}
		}
	}
	if strings.Contains(string(out), "TOTAL_ERRORS ") && !strings.Contains(string(out), "TOTAL_ERRORS 0") {
		t.Fatalf("ui smoke reported errors:\n%s", string(out))
	}
}
