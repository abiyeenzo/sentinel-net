package followup

import (
	"strings"
	"testing"

	"github.com/abiyeenzo/sentinel-net/internal/risk"
	"github.com/abiyeenzo/sentinel-net/internal/scanner"
	"github.com/abiyeenzo/sentinel-net/internal/vuln"
)

func reportWith(level string, vulns ...vuln.AdvisoryMatch) *scanner.Report {
	rep := &scanner.Report{Vulnerabilities: vulns}
	rep.Configuration.Ports = []int{22, 80}
	h := scanner.HostReport{Target: "192.0.2.1"}
	h.Risk.Coverage = risk.Coverage{Level: level, Inspected: true}
	if level != risk.CoverageNone {
		h.Observations = []scanner.Observation{{Port: 22, State: "open"}}
	}
	rep.Hosts = []scanner.HostReport{h}
	return rep
}

func ssh(cve, severity, confidence string, exploited bool) vuln.AdvisoryMatch {
	return vuln.AdvisoryMatch{CVE: cve, Product: "OpenSSH", DetectedVersion: "9.2p1", FixedVersion: "9.8", Severity: severity,
		Confidence: confidence, KnownExploited: exploited, Host: "192.0.2.1", Port: 22}
}

func TestActionsMergeCVEsOfOneProduct(t *testing.T) {
	got := Actions(reportWith(risk.CoverageFull,
		ssh("CVE-1", "medium", "banner-version", false),
		ssh("CVE-2", "critical", "distro-backport-possible", true),
	))
	if len(got) != 1 || !got[0].Confirmed || got[0].Severity != "medium" || got[0].Exploited || len(got[0].CVEs) != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestCompare(t *testing.T) {
	bad := ssh("CVE-1", "high", "banner-version", false)
	full, none := risk.CoverageFull, risk.CoverageNone

	if d := Compare(reportWith(full, bad), reportWith(full)); len(d.Gone) != 1 || d.Worse() {
		t.Errorf("fixed: %+v", d)
	}
	if d := Compare(reportWith(full, bad), reportWith(none)); len(d.Gone) != 0 || len(d.Unknown) != 1 || len(d.Lost) != 1 {
		t.Errorf("a silent host must not count as fixed: %+v", d)
	}
	if d := Compare(reportWith(full), reportWith(full, bad)); len(d.New) != 1 || !d.Worse() || !strings.Contains(d.Summary(), "OpenSSH") {
		t.Errorf("new problem: %+v", d)
	}
	if d := Compare(reportWith(full, bad), reportWith(full, bad)); d.Worse() || len(d.Remains) != 1 {
		t.Errorf("no change: %+v", d)
	}
	if d := Compare(reportWith(full, bad), reportWith(full, bad, ssh("CVE-3", "critical", "banner-version", true))); !d.Worse() || !d.New[0].Exploited {
		t.Errorf("new CVE on a known product: %+v", d)
	}
	if d := Compare(reportWith(full), reportWith(full, ssh("CVE-1", "critical", "distro-backport-possible", true))); d.Worse() {
		t.Errorf("unconfirmed CVE must not alert: %+v", d)
	}
	if d := Compare(reportWith(none), reportWith(full)); len(d.NewPorts) != 1 {
		t.Errorf("new port: %+v", d)
	}
}
