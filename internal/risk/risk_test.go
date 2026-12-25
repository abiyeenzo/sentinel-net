package risk

import "testing"

func host(tested int, inspected bool, advisories ...Advisory) HostInput {
	return HostInput{
		Target: "192.0.2.1", PortsTested: tested, Inspected: inspected,
		Observations: []PortInput{{Port: 65000, State: "open", Advisories: advisories}},
	}
}

func TestScoreReflectsCoverage(t *testing.T) {
	tests := []struct {
		name      string
		in        HostInput
		wantGrade string
		wantScore int
		wantLevel string
	}{
		{"one port", host(1, true), "B", 87, "minimal"},
		{"not inspected", host(65535, false), "B", 87, "minimal"},
		{"top 100", host(100, true), "A", 94, "minimal"},
		{"every port", host(65535, true), "A+", 100, "minimal"},
		{"no answer", HostInput{PortsTested: 65535, Inspected: true, Observations: []PortInput{{Port: 1, State: "unknown"}}}, GradeNone, 0, "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateHost(tc.in)
			if got.Grade != tc.wantGrade || got.Score != tc.wantScore || got.Level != tc.wantLevel {
				t.Fatalf("got %s %d %s", got.Grade, got.Score, got.Level)
			}
		})
	}
}

func TestScoreCountsCVEs(t *testing.T) {
	crit := Advisory{Product: "OpenSSH", Severity: "critical"}
	got := EvaluateHost(host(65535, true, crit))
	if got.Score != 65 || got.Level != "critical" {
		t.Fatalf("confirmed: got %d %s", got.Score, got.Level)
	}
	crit.Unconfirmed = true
	if got := EvaluateHost(host(65535, true, crit)); got.Score != 83 || got.Level == "critical" {
		t.Fatalf("unconfirmed: got %d %s", got.Score, got.Level)
	}
	if got := EvaluateHost(host(65535, true, Advisory{Product: "x", Severity: "medium", Exploited: true})); got.Score != 65 {
		t.Fatalf("exploited: got %d", got.Score)
	}
}

func TestSilentHostsDoNotRaiseTheGlobalScore(t *testing.T) {
	bad := host(65535, true, Advisory{Product: "x", Severity: "critical"})
	silent := HostInput{Target: "192.0.2.2", PortsTested: 65535, Inspected: true}
	if got := EvaluateScan([]HostInput{silent, bad, silent}); got.Score != 65 || got.Coverage.Level != CoverageFull {
		t.Fatalf("got %d %s", got.Score, got.Coverage.Level)
	}
	if got := EvaluateScan([]HostInput{silent}); got.Grade != GradeNone {
		t.Fatalf("got %s", got.Grade)
	}
}
