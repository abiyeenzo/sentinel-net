package vuln

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abiyeenzo/sentinel-net/internal/inspector"
	"github.com/abiyeenzo/sentinel-net/internal/services"
)

// Tests must not depend on the embedded data, which changes with every refresh.
func TestMain(m *testing.M) {
	UseDB(&Database{Format: dbFormat})
	os.Exit(m.Run())
}

func TestEmbeddedDatabase(t *testing.T) {
	db, err := decodeDB(bytes.NewReader(embeddedDB))
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Exploited) < 1000 || db.Count() < 3000 {
		t.Fatalf("embedded database looks truncated: %d exploited, %d CVEs", len(db.Exploited), db.Count())
	}
	for _, cpe := range trackedCPEs {
		if len(db.Products[cpe.product]) == 0 {
			t.Errorf("no CVE for %s", cpe.product)
		}
	}
}

func TestUnfixedConditionalCVEStaysToVerify(t *testing.T) {
	previous := ActiveDB()
	t.Cleanup(func() { UseDB(previous) })
	UseDB(&Database{
		Format: dbFormat,
		Products: map[string][]Record{"openssh": {
			{ID: "CVE-2099-0003", Severity: "high", Ranges: []Range{{Before: "10.6", Conditional: true}}},
			{ID: "CVE-2099-0004", Severity: "high", Ranges: []Range{{Before: "10.6"}}},
		}},
		Distros: map[string]map[string]string{"Debian:12/openssh": {"CVE-2099-0003": "", "CVE-2099-0004": ""}},
	})
	got := MatchPort("192.0.2.1", 22, services.ServiceInfo{ID: "ssh"}, &inspector.Result{Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7"})
	if m := find(got, "CVE-2099-0003"); m == nil || m.Confidence != "distro-backport-possible" {
		t.Errorf("platform-specific CVE: %+v", m)
	}
	if m := find(got, "CVE-2099-0004"); m == nil || m.Confidence != confidencePackage {
		t.Errorf("unfixed CVE: %+v", m)
	}
}

func TestCompareDpkg(t *testing.T) {
	// Expected order taken from dpkg --compare-versions.
	ordered := []string{
		"1:9.2p1-2~bpo11+1", "1:9.2p1-2", "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u10",
		"1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.10", "2:1.0-1",
	}
	for i := range ordered {
		for j := range ordered {
			if got := compareDpkg(ordered[i], ordered[j]); got != sign(i-j) {
				t.Errorf("compareDpkg(%q, %q) = %d", ordered[i], ordered[j], got)
			}
		}
	}
}

func TestParseDistroPackage(t *testing.T) {
	tests := []struct{ product, text, want string }{
		{"openssh", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "Debian:12 openssh 1:9.2p1-2+deb12u3"},
		{"openssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "Ubuntu:24.04:LTS openssh 1:9.6p1-3ubuntu13.5"},
		{"php", "PHP/8.1.2-1ubuntu2.14", "Ubuntu:22.04:LTS php8.1 8.1.2-1ubuntu2.14"},
		{"openssh", "SSH-2.0-OpenSSH_9.9", ""},
		{"openssh", "SSH-2.0-OpenSSH_9.9p1 Ubuntu-3ubuntu1", ""},
	}
	for _, tc := range tests {
		got := ""
		if p := parseDistroPackage(tc.product, tc.text); p != nil {
			got = p.Release + " " + p.Name + " " + p.Version
		}
		if got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.text, got, tc.want)
		}
	}
}

func sourcesStub(t *testing.T) Sources {
	mux := http.NewServeMux()
	mux.HandleFunc("/kev", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2099-0001","dateAdded":"2099-01-02","knownRansomwareCampaignUse":"Known"}]}`))
	})
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Query().Get("virtualMatchString"), ":openssh") {
			_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":2,"vulnerabilities":[
			{"cve":{"id":"CVE-2099-0001","descriptions":[{"lang":"en","value":"Remote bug"}],
			 "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
			 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionStartIncluding":"9.0","versionEndExcluding":"9.8"}]}]}]}},
			{"cve":{"id":"CVE-2099-0002","descriptions":[],"metrics":{},
			 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"}]}]}]}}]}`))
	})
	mux.HandleFunc("/osv", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulns":[{"id":"DEBIAN-CVE-2099-0001","affected":[{"package":{"name":"openssh","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1:9.2p1-2+deb12u3"}]}]}]}]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return Sources{KEV: srv.URL + "/kev", NVD: srv.URL + "/nvd", OSV: srv.URL + "/osv"}
}

func find(list []AdvisoryMatch, id string) *AdvisoryMatch {
	for i := range list {
		if list[i].CVE == id {
			return &list[i]
		}
	}
	return nil
}

func TestDatabaseEndToEnd(t *testing.T) {
	previous := ActiveDB()
	t.Cleanup(func() { UseDB(previous) })

	built, err := Update(context.Background(), sourcesStub(t))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cve.json.gz")
	if err := built.Write(path); err != nil {
		t.Fatal(err)
	}
	db, err := ReadDB(path)
	if err != nil {
		t.Fatal(err)
	}
	UseDB(db)

	match := func(banner string) []AdvisoryMatch {
		return MatchPort("192.0.2.1", 22, services.ServiceInfo{ID: "ssh"}, &inspector.Result{Banner: banner})
	}

	old := match("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2")
	if m := find(old, "CVE-2099-0001"); m == nil || m.Confidence != confidencePackage || !m.KnownExploited || !m.Ransomware || old[0].CVE != m.CVE {
		t.Fatalf("vulnerable package: %+v", m)
	}
	if m := find(old, "CVE-2099-0002"); m == nil || m.Confidence != "distro-backport-possible" {
		t.Fatalf("CVE unknown to the distribution: %+v", m)
	}
	if m := find(match("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"), "CVE-2099-0001"); m != nil {
		t.Fatalf("patched package still reported: %+v", m)
	}
	if m := find(match("SSH-2.0-OpenSSH_9.2p1"), "CVE-2099-0001"); m == nil || m.Confidence != "banner-version" {
		t.Fatalf("upstream build: %+v", m)
	}
	if m := find(match("SSH-2.0-OpenSSH_9.8p1"), "CVE-2099-0001"); m != nil {
		t.Fatalf("fixed upstream version reported: %+v", m)
	}
}

func TestUpdateFailsAsAWhole(t *testing.T) {
	src := sourcesStub(t)
	src.OSV += "/missing"
	if _, err := Update(context.Background(), src); err == nil {
		t.Fatal("expected an error")
	}
}

func TestCatalogCVEHonoursPlatform(t *testing.T) {
	previous := ActiveDB()
	t.Cleanup(func() { UseDB(previous) })
	php := func() *AdvisoryMatch {
		return find(MatchPort("192.0.2.1", 80, services.ServiceInfo{ID: "http"}, &inspector.Result{
			HTTP: &inspector.HTTPInfo{PoweredBy: "PHP/8.1.2"},
		}), "CVE-2024-4577")
	}
	if m := php(); m == nil || m.Confidence != "banner-version" {
		t.Fatalf("without database: %+v", m)
	}
	UseDB(&Database{Format: dbFormat, Products: map[string][]Record{"php": {
		{ID: "CVE-2024-4577", Severity: "critical", Ranges: []Range{{From: "8.1.0", Before: "8.1.29", Conditional: true}}},
	}}})
	if m := php(); m == nil || m.Confidence != "distro-backport-possible" {
		t.Fatalf("Windows-only CVE: %+v", m)
	}
}
