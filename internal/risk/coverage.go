package risk

import (
	"fmt"
	"strings"
)

// GradeNone replaces the letter grade when no port answered.
const GradeNone = "N/D"

// Coverage levels, from no usable answer to every TCP port tested and inspected.
const (
	CoverageNone    = "none"
	CoverageLimited = "limited"
	CoveragePartial = "partial"
	CoverageFull    = "full"
)

const (
	allPorts          = 65535
	partialMinPorts   = 100
	partialScoreCap   = 94 // A
	limitedScoreCap   = 87 // B
	maxExtraCVEWeight = 10
)

// Coverage states what the score is based on. A scan cannot vouch for ports it
// did not test, so partial coverage caps the score.
type Coverage struct {
	Level         string   `json:"level"`
	PortsTested   int      `json:"portsTested"`
	PortsAnswered int      `json:"portsAnswered"`
	Inspected     bool     `json:"inspected"`
	Limits        []string `json:"limits,omitempty"`
}

func newCoverage(tested, answered int, inspected bool) Coverage {
	c := Coverage{PortsTested: tested, PortsAnswered: answered, Inspected: inspected}
	if answered == 0 {
		c.Level = CoverageNone
		c.Limits = []string{"Aucun port n'a répondu : hôte absent ou filtré, aucune note attribuée."}
		return c
	}
	switch {
	case tested >= allPorts && inspected:
		c.Level = CoverageFull
	case tested >= partialMinPorts && inspected:
		c.Level = CoveragePartial
	default:
		c.Level = CoverageLimited
	}
	if tested < allPorts {
		c.Limits = append(c.Limits, fmt.Sprintf("%d port(s) testé(s) sur %d : un service peut écouter ailleurs (option -p-).", tested, allPorts))
	}
	if !inspected {
		c.Limits = append(c.Limits, "Services non inspectés : versions, TLS et CVE inconnus (options -A --vuln).")
	}
	return c
}

func (c Coverage) apply(score int) (int, string) {
	limit := 100
	switch c.Level {
	case CoverageNone:
		return 0, GradeNone
	case CoverageLimited:
		limit = limitedScoreCap
	case CoveragePartial:
		limit = partialScoreCap
	}
	score = min(score, limit)
	return score, ComputeGrade(score)
}

// merge keeps the weakest coverage among hosts that answered.
func (c Coverage) merge(o Coverage) Coverage {
	if o.Level == CoverageNone && c.Level != CoverageNone {
		return c
	}
	if c.Level == CoverageNone || coverageOrder(o.Level) < coverageOrder(c.Level) {
		c.Level, c.PortsTested, c.Inspected, c.Limits = o.Level, o.PortsTested, o.Inspected, o.Limits
	}
	c.PortsAnswered += o.PortsAnswered
	return c
}

func coverageOrder(level string) int {
	return strings.Index("none limited partial full", level)
}

func levelOrder(level string) int {
	return strings.Index("unknown minimal low medium high critical", level)
}

// FormatScore renders a grade and score, or the grade alone when nothing was assessed.
func FormatScore(grade string, score int) string {
	if grade == GradeNone {
		return grade
	}
	return fmt.Sprintf("%s (%d/100)", grade, score)
}

func advisoryWeight(a Advisory) int {
	w := map[string]int{"critical": 35, "high": 20, "medium": 8, "low": 3}[strings.ToLower(a.Severity)]
	if a.Exploited {
		w = max(w, 35)
	}
	if a.Unconfirmed {
		w /= 2
	}
	return w
}

// advisoryPenalty counts the worst CVE of each product on each port in full and
// the others lightly: one update usually fixes them all.
func advisoryPenalty(observations []PortInput) (int, string) {
	total, worst := 0, ""
	for _, o := range observations {
		top, count := map[string]int{}, map[string]int{}
		for _, a := range o.Advisories {
			top[a.Product] = max(top[a.Product], advisoryWeight(a))
			count[a.Product]++
			if !a.Unconfirmed && severityOrder(strings.ToLower(a.Severity)) < severityOrder(worst) {
				worst = strings.ToLower(a.Severity)
			}
		}
		for product, w := range top {
			total += w + min(count[product]-1, maxExtraCVEWeight)
		}
	}
	return total, worst
}
