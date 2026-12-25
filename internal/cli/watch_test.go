package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestWatchAlertsOnNewPort(t *testing.T) {
	var alerts []string
	status := http.StatusInternalServerError
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		alerts = append(alerts, string(body))
		w.WriteHeader(status)
	}))
	defer hook.Close()
	t.Setenv("SENTINEL_WEBHOOK_URL", hook.URL)

	listen := func(addr string) net.Listener {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	always, later := listen("127.0.0.1:0"), listen("127.0.0.1:0")
	defer always.Close()
	port := later.Addr().(*net.TCPAddr).Port
	later.Close()

	dir := t.TempDir()
	ports := strconv.Itoa(always.Addr().(*net.TCPAddr).Port) + "," + strconv.Itoa(port)
	cycle := func() (int, string) {
		var stderr bytes.Buffer
		code := Run(context.Background(), []string{"watch", "127.0.0.1", "-p", ports, "-y", "--once", "--state", dir}, IO{Stdout: io.Discard, Stderr: &stderr})
		return code, stderr.String()
	}

	for range 2 {
		if code, out := cycle(); code != 0 || len(alerts) != 0 {
			t.Fatalf("quiet cycle: code %d, alerts %v\n%s", code, alerts, out)
		}
	}

	reopened := listen("127.0.0.1:" + strconv.Itoa(port))
	defer reopened.Close()
	if code, _ := cycle(); code != 2 || len(alerts) != 1 {
		t.Fatalf("failed alert must be reported: code %d, %d alerts", code, len(alerts))
	}
	status = http.StatusOK
	if code, out := cycle(); code != 0 || len(alerts) != 2 || !strings.Contains(alerts[1], strconv.Itoa(port)) {
		t.Fatalf("alert not retried: code %d, alerts %v\n%s", code, alerts, out)
	}
	if code, _ := cycle(); code != 0 || len(alerts) != 2 {
		t.Fatalf("same change alerted twice")
	}

	if reports, _ := filepath.Glob(filepath.Join(dir, "rapport-*.html")); len(reports) == 0 {
		t.Fatal("no executive report")
	}
	if info, err := os.Stat(filepath.Join(dir, "dernier.json")); err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("state file: %v %v", info, err)
	}
}

func TestWatchRejectsBadOptions(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"127.0.0.1", "--every", "1s"},
		{"127.0.0.1", "--every"},
		{"127.0.0.1", "-o", "x"},
		{"127.0.0.1", "--alert-email", "a@example.com"},
	} {
		if _, err := newWatcher(append(args, "--state", t.TempDir()), IO{Stderr: io.Discard}); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
