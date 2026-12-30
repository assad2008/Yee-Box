package admin

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestChromeLoginSmoke is an optional real-browser smoke test. Set
// YEEBOX_CHROME_SMOKE=1 and CHROME_PATH (or rely on the default Windows path)
// to run it; it verifies the embedded SPA boots under the strict CSP and
// renders the login form without inline scripts.
func TestChromeLoginSmoke(t *testing.T) {
	if os.Getenv("YEEBOX_CHROME_SMOKE") != "1" {
		t.Skip("set YEEBOX_CHROME_SMOKE=1 to run real browser smoke test")
	}
	chrome := os.Getenv("CHROME_PATH")
	if chrome == "" {
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	}
	if _, err := os.Stat(chrome); err != nil {
		t.Skipf("chrome not found: %v", err)
	}
	env := newTestEnv(t)
	url := fmt.Sprintf("https://127.0.0.1:%d/boss/", env.adminPort)
	cmd := exec.Command(chrome,
		"--headless=new", "--disable-gpu", "--no-sandbox", "--disable-extensions",
		"--ignore-certificate-errors", "--virtual-time-budget=4000", "--dump-dom", url)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("chrome failed: %v\n%s", err, string(out))
	}
	html := string(out)
	if !strings.Contains(html, "YeeBox 节点管理") || !strings.Contains(html, "登录管理端") {
		t.Fatalf("login page did not render; output:\n%s", truncateForLog(html, 4000))
	}
	if !strings.Contains(html, "个人密码") {
		t.Fatalf("login form missing; output:\n%s", truncateForLog(html, 4000))
	}
}

func truncateForLog(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
