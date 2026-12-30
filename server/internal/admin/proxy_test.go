package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBossAPIPrefixPasswordOnlyLogin(t *testing.T) {
	env := newTestEnv(t)
	login := func(password string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost,
			"https://"+env.adminCfg.OriginURL.Host+"/boss/api/v1/auth/login",
			strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
		req.Host = env.adminCfg.OriginURL.Host
		req.RemoteAddr = "127.0.0.1:34567"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", env.origin)
		rec := httptest.NewRecorder()
		env.server.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Username + password only: no TLS client certificate, no proxy header.
	if rec := login(testPassword); rec.Code != http.StatusOK {
		t.Fatalf("password-only /boss/api/v1 login failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := login("wrong-password-value"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password should be rejected: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
