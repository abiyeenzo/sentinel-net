package report

import (
	"strings"
	"testing"

	"github.com/abiyeenzo/sentinel-net/internal/risk"
	"github.com/abiyeenzo/sentinel-net/internal/scanner"
	"github.com/abiyeenzo/sentinel-net/internal/vuln"
)

func executiveSample(vulns ...vuln.AdvisoryMatch) *scanner.Report {
	rep := &scanner.Report{StartedAt: "2026-12-25T10:00:00Z", Vulnerabilities: vulns}
	rep.Configuration.Ports = []int{22}
	rep.Risk.Grade, rep.Risk.Score = "B", 80
	h := scanner.HostReport{Target: "192.0.2.1"}
	h.Risk.Coverage = risk.Coverage{Level: risk.CoverageLimited, Inspected: true}
	rep.Hosts = []scanner.HostReport{h}
	return rep
}

func TestExecutiveReport(t *testing.T) {
	bad := vuln.AdvisoryMatch{CVE: "CVE-1", Product: "<script>x</script>", DetectedVersion: "1", Severity: "critical", Confidence: "banner-version", Host: "192.0.2.1", Port: 22}
	before := FormatExecutive(executiveSample(bad), nil)
	if strings.Contains(before, "<script>") || !strings.Contains(before, "1 problème(s) à corriger rapidement") || strings.Contains(before, "Depuis le contrôle") {
		t.Fatalf("unexpected report:\n%s", before)
	}
	if after := FormatExecutive(executiveSample(), executiveSample(bad)); !strings.Contains(after, "Plus détecté") || !strings.Contains(after, "25 décembre 2026") {
		t.Fatalf("progress missing:\n%s", after)
	}
	silent := executiveSample()
	silent.Risk.Grade = risk.GradeNone
	if got := FormatExecutive(silent, nil); !strings.Contains(got, "Aucune machine n'a répondu") && !strings.Contains(got, "Aucune machine n&#39;a répondu") {
		t.Fatal("silent network must not look healthy")
	}
}
