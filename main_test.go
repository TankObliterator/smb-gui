package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityMiddlewareCSRF(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := securityMiddleware(ok)

	cases := []struct {
		name    string
		method  string
		ctype   string
		headers map[string]string
		want    int
	}{
		{"GET always allowed", http.MethodGet, "", nil, http.StatusOK},
		{"same-origin JSON POST", http.MethodPost, "application/json", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://nas:5000"}, http.StatusOK},
		{"curl JSON POST", http.MethodPost, "application/json", nil, http.StatusOK},
		{"cross-site form POST", http.MethodPost, "text/plain", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "http://evil.example"}, http.StatusForbidden},
		{"cross-site JSON POST", http.MethodPost, "application/json", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"same-site other port", http.MethodPost, "application/json", map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"old browser foreign Origin", http.MethodPost, "application/json", map[string]string{"Origin": "http://evil.example"}, http.StatusForbidden},
		{"old browser matching Origin", http.MethodPost, "application/json", map[string]string{"Origin": "http://nas:5000"}, http.StatusOK},
		{"proxy forwarded host", http.MethodPost, "application/json", map[string]string{"Origin": "https://smb.example.com", "X-Forwarded-Host": "smb.example.com"}, http.StatusOK},
		{"text/plain without Origin", http.MethodPost, "text/plain", nil, http.StatusUnsupportedMediaType},
		{"DELETE form-encoded", http.MethodDelete, "application/x-www-form-urlencoded", nil, http.StatusUnsupportedMediaType},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, "http://nas:5000/api/service", strings.NewReader(`{"action":"stop"}`))
		if c.ctype != "" {
			req.Header.Set("Content-Type", c.ctype)
		}
		for k, v := range c.headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, rec.Code, c.want)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: missing X-Frame-Options", c.name)
		}
	}
}

func TestLoginLimiter(t *testing.T) {
	l := newLoginLimiter()
	for i := 0; i < loginMaxFailures; i++ {
		if l.blockedFor("1.2.3.4") > 0 {
			t.Fatalf("blocked too early after %d failures", i)
		}
		l.recordFailure("1.2.3.4")
	}
	if l.blockedFor("1.2.3.4") == 0 {
		t.Fatal("expected IP to be blocked")
	}
	if l.blockedFor("5.6.7.8") > 0 {
		t.Fatal("other IPs must not be blocked")
	}
	l.reset("1.2.3.4")
	if l.blockedFor("1.2.3.4") > 0 {
		t.Fatal("reset did not clear block")
	}
}

func TestPortFlagPattern(t *testing.T) {
	cases := map[string]string{
		"ExecStart=/usr/local/bin/smb-gui -port 8080":               "ExecStart=/usr/local/bin/smb-gui",
		"ExecStart=/usr/local/bin/smb-gui -host 127.0.0.1 -port 80": "ExecStart=/usr/local/bin/smb-gui -host 127.0.0.1",
		"ExecStart=/usr/local/bin/smb-gui --port=9000 -host ::1":    "ExecStart=/usr/local/bin/smb-gui -host ::1",
		"ExecStart=/usr/local/bin/smb-gui -host 10.0.0.2":           "ExecStart=/usr/local/bin/smb-gui -host 10.0.0.2",
	}
	for in, want := range cases {
		if got := portFlagPattern.ReplaceAllString(in, ""); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}
