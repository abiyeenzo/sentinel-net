package web

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGuardRejectsForeignSites(t *testing.T) {
	srv, err := Start("127.0.0.1:0", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())
	addr := srv.Addr()

	tests := []struct {
		name, method, path, host, origin, site, ctype string
		want                                          int
	}{
		{"index", "GET", "/", addr, "", "", "", 200},
		{"localhost", "GET", "/api/health", "localhost:3000", "", "", "", 200},
		{"ipv6 literal", "GET", "/api/health", "[::1]:3000", "", "", "", 200},
		{"dns rebinding", "GET", "/api/interfaces", "evil.example:3000", "", "", "", 403},
		{"cli client", "POST", "/api/scan", addr, "", "", "application/json", 400},
		{"own page", "POST", "/api/scan", addr, "http://" + addr, "same-origin", "application/json; charset=utf-8", 400},
		{"csrf origin", "POST", "/api/scan", addr, "https://evil.example", "", "application/json", 403},
		{"csrf null origin", "POST", "/api/scan", addr, "null", "", "application/json", 403},
		{"csrf other local port", "POST", "/api/scan", addr, "http://127.0.0.1:1", "same-site", "application/json", 403},
		{"simple request", "POST", "/api/scan", addr, "", "", "text/plain", 415},
		{"csrf shutdown", "POST", "/api/window-closed", addr, "https://evil.example", "cross-site", "", 403},
		{"beacon", "POST", "/api/window-closed", addr, "http://" + addr, "same-origin", "text/plain", 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, "http://"+addr+tc.path, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tc.host
			for k, v := range map[string]string{"Origin": tc.origin, "Sec-Fetch-Site": tc.site, "Content-Type": tc.ctype} {
				if v != "" {
					req.Header.Set(k, v)
				}
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("got %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
		})
	}
}

func TestExportAcceptsLargeReports(t *testing.T) {
	srv, err := Start("127.0.0.1:0", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())
	body := `{"format":"json","report":{"target":"` + strings.Repeat("a", 3<<20) + `"}}`
	resp, err := http.Post("http://"+srv.Addr()+"/api/export", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}
}
