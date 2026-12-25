// Package followup turns scan reports into a ranked list of actions and tracks
// them from one scan to the next.
package followup

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/abiyeenzo/sentinel-net/internal/risk"
	"github.com/abiyeenzo/sentinel-net/internal/scanner"
	"github.com/abiyeenzo/sentinel-net/internal/vuln"
)

// Action is one thing to fix on one service.
type Action struct {
	Key       string   `json:"key"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Title     string   `json:"title"`
	Why       string   `json:"why,omitempty"`
	Fix       string   `json:"fix"`
	Severity  string   `json:"severity"`
	Exploited bool     `json:"exploited,omitempty"`
	Confirmed bool     `json:"confirmed"`
	CVEs      []string `json:"cves,omitempty"`
}

// Delta is what changed between two scans of the same scope.
type Delta struct {
	New      []Action `json:"new"`
	Gone     []Action `json:"gone"`
	Remains  []Action `json:"remains"`
	Unknown  []Action `json:"unknown"` // could not be checked again
	NewPorts []string `json:"newPorts"`
	Lost     []string `json:"lost"` // hosts that stopped answering
}

// Worse reports whether the change deserves an alert.
func (d Delta) Worse() bool {
	if len(d.NewPorts) > 0 || len(d.Lost) > 0 {
		return true
	}
	return slices.ContainsFunc(d.New, func(a Action) bool {
		return a.Confirmed && (a.Exploited || rank(a.Severity) >= rank("medium"))
	})
}

func rank(severity string) int {
	return slices.Index([]string{"info", "low", "medium", "high", "critical"}, severity)
}

// Actions lists what to fix, most urgent first.
func Actions(rep *scanner.Report) []Action {
	var out []Action
	for _, f := range rep.Risk.Findings {
		if rank(f.Severity) < rank("low") {
			continue
		}
		out = append(out, Action{
			Key:  fmt.Sprintf("%s:%d:%s", f.Host, f.Port, f.RuleID),
			Host: f.Host, Port: f.Port, Title: f.Title, Why: f.Rationale, Fix: f.Remediation,
			Severity: f.Severity, Confirmed: true,
		})
	}

	groups := map[string][]vuln.AdvisoryMatch{}
	for _, v := range rep.Vulnerabilities {
		key := fmt.Sprintf("%s:%d:%s", v.Host, v.Port, v.Product)
		groups[key] = append(groups[key], v)
	}
	for key, list := range groups {
		out = append(out, updateAction(key, list))
	}

	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Confirmed != b.Confirmed {
			return a.Confirmed
		}
		if a.Exploited != b.Exploited {
			return a.Exploited
		}
		if a.Severity != b.Severity {
			return rank(a.Severity) > rank(b.Severity)
		}
		return a.Key < b.Key
	})
	return out
}

// updateAction merges the CVEs of a product: one update fixes them together.
func updateAction(key string, list []vuln.AdvisoryMatch) Action {
	first := list[0]
	a := Action{Key: key, Host: first.Host, Port: first.Port, Severity: "low"}
	for _, v := range list {
		if v.Confidence != "distro-backport-possible" {
			a.Confirmed = true
		}
	}
	target, exploited, packaged := "", 0, false
	for _, v := range list {
		a.CVEs = append(a.CVEs, v.CVE)
		if a.Confirmed && v.Confidence == "distro-backport-possible" {
			continue
		}
		packaged = packaged || v.Confidence == "package-verified"
		if rank(v.Severity) > rank(a.Severity) {
			a.Severity = v.Severity
		}
		if v.KnownExploited {
			exploited++
		}
		if v.FixedVersion != "" && (target == "" || vuln.CompareVersion(v.FixedVersion, target) > 0) {
			target = v.FixedVersion
		}
	}
	sort.Strings(a.CVEs)
	a.Exploited = exploited > 0
	a.Title = fmt.Sprintf("Mettre à jour %s %s", first.Product, first.DetectedVersion)
	a.Why = fmt.Sprintf("%d faille(s) connue(s) pour cette version", len(list))
	if exploited > 0 {
		a.Why += fmt.Sprintf(", dont %d utilisée(s) dans des attaques réelles", exploited)
	}
	a.Why += "."
	switch {
	case packaged:
		a.Fix = "Installer les mises à jour de sécurité de la distribution (apt update puis apt upgrade)."
	case target != "":
		a.Fix = fmt.Sprintf("Installer %s %s ou une version plus récente.", first.Product, target)
	default:
		a.Fix = fmt.Sprintf("Installer la dernière version de %s.", first.Product)
	}
	if !a.Confirmed {
		a.Title = fmt.Sprintf("Vérifier la version de %s", first.Product)
		a.Fix = "Contrôler sur le serveur que les correctifs de sécurité sont installés."
	}
	return a
}

// Compare tracks actions between two scans. An action is only reported as gone
// when the second scan was able to check it.
func Compare(prev, curr *scanner.Report) Delta {
	var d Delta
	before, after := Actions(prev), Actions(curr)
	was := map[string]Action{}
	for _, a := range before {
		was[a.Key] = a
	}
	is := map[string]bool{}
	for _, a := range after {
		is[a.Key] = true
		old, known := was[a.Key]
		if !known {
			d.New = append(d.New, a)
			continue
		}
		d.Remains = append(d.Remains, a)
		if fresh := subtract(a.CVEs, old.CVEs); len(fresh) > 0 {
			if n := freshAction(curr, a, fresh); n.Confirmed {
				d.New = append(d.New, n)
			}
		}
	}

	answered := map[string]risk.Coverage{}
	for _, h := range curr.Hosts {
		answered[h.Target] = h.Risk.Coverage
	}
	for _, a := range before {
		if is[a.Key] {
			continue
		}
		cov, scanned := answered[a.Host]
		if scanned && cov.Level != risk.CoverageNone && cov.Inspected && slices.Contains(curr.Configuration.Ports, a.Port) {
			d.Gone = append(d.Gone, a)
		} else {
			d.Unknown = append(d.Unknown, a)
		}
	}

	wasOpen, wasTested := openPorts(prev), map[string]bool{}
	for _, h := range prev.Hosts {
		wasTested[h.Target] = true
		cov, scanned := answered[h.Target]
		if h.Risk.Coverage.Level != risk.CoverageNone && scanned && cov.Level == risk.CoverageNone {
			d.Lost = append(d.Lost, h.Target)
		}
	}
	for _, h := range curr.Hosts {
		for _, o := range h.Observations {
			id := fmt.Sprintf("%s:%d", h.Target, o.Port)
			if o.State == "open" && !wasOpen[id] && wasTested[h.Target] && slices.Contains(prev.Configuration.Ports, o.Port) {
				d.NewPorts = append(d.NewPorts, id+" ("+o.Service.Label+")")
			}
		}
	}
	return d
}

func freshAction(rep *scanner.Report, a Action, fresh []string) Action {
	var list []vuln.AdvisoryMatch
	for _, v := range rep.Vulnerabilities {
		if v.Host == a.Host && v.Port == a.Port && slices.Contains(fresh, v.CVE) && strings.HasSuffix(a.Key, ":"+v.Product) {
			list = append(list, v)
		}
	}
	if len(list) == 0 {
		return Action{}
	}
	return updateAction(a.Key, list)
}

func subtract(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func openPorts(rep *scanner.Report) map[string]bool {
	m := map[string]bool{}
	for _, h := range rep.Hosts {
		for _, o := range h.Observations {
			if o.State == "open" {
				m[fmt.Sprintf("%s:%d", h.Target, o.Port)] = true
			}
		}
	}
	return m
}

// Summary renders the delta as plain text for alerts.
func (d Delta) Summary() string {
	var b strings.Builder
	section := func(title string, lines []string) {
		if len(lines) == 0 {
			return
		}
		fmt.Fprintf(&b, "%s :\n", title)
		for i, l := range lines {
			if i == 10 {
				fmt.Fprintf(&b, "- et %d autre(s)\n", len(lines)-i)
				break
			}
			fmt.Fprintf(&b, "- %s\n", l)
		}
		b.WriteString("\n")
	}
	describe := func(list []Action, fix bool) []string {
		var out []string
		for _, a := range list {
			line := fmt.Sprintf("%s:%d, %s", a.Host, a.Port, a.Title)
			if a.Exploited {
				line += " (exploitée activement)"
			}
			if fix {
				line += ". " + a.Fix
			}
			out = append(out, line)
		}
		return out
	}
	section("Nouveaux problèmes", describe(d.New, true))
	section("Nouveaux ports ouverts", d.NewPorts)
	section("Machines qui ne répondent plus", d.Lost)
	section("Plus détectés", describe(d.Gone, false))
	return strings.TrimSpace(b.String())
}
