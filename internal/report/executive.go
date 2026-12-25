package report

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/abiyeenzo/sentinel-net/internal/followup"
	"github.com/abiyeenzo/sentinel-net/internal/risk"
	"github.com/abiyeenzo/sentinel-net/internal/scanner"
)

const maxPriorities = 3

// FormatExecutive renders a one-page French summary for a non-technical reader.
// With a previous report it also shows, item by item, what is no longer detected.
func FormatExecutive(rep, previous *scanner.Report) string {
	actions := followup.Actions(rep)
	confirmed := 0
	urgent := 0
	for _, a := range actions {
		if a.Confirmed {
			confirmed++
			if a.Exploited || a.Severity == "critical" || a.Severity == "high" {
				urgent++
			}
		}
	}

	var b strings.Builder
	esc := html.EscapeString
	b.WriteString(executiveHead)
	fmt.Fprintf(&b, "<header><p class=\"brand\">Sentinel Net</p><h1>Sécurité du réseau</h1><p>Contrôle du %s, %d machine(s) analysée(s)</p></header>\n",
		esc(frenchDate(rep.StartedAt)), rep.Summary.HostsScanned)

	fmt.Fprintf(&b, "<section class=\"verdict %s\"><div class=\"grade\">%s</div><div><h2>%s</h2><p>%s</p></div></section>\n",
		verdictClass(rep, urgent), esc(rep.Risk.Grade), esc(verdict(rep, urgent, confirmed)), esc(scoreLine(rep)))

	b.WriteString("<section><h2>À faire en priorité</h2>\n")
	if confirmed == 0 {
		b.WriteString("<p>Aucun problème confirmé sur ce qui a été contrôlé.</p>\n")
	}
	b.WriteString("<ol>\n")
	for i, a := range actions {
		if i == maxPriorities || !a.Confirmed {
			break
		}
		fmt.Fprintf(&b, "<li><h3>%s</h3><p class=\"where\">%s, port %d, %s</p><p>%s</p><p><strong>Correction :</strong> %s</p></li>\n",
			esc(a.Title), esc(a.Host), a.Port, esc(severityLabel(a)), esc(a.Why), esc(a.Fix))
	}
	b.WriteString("</ol>\n")
	if rest := len(actions) - min(confirmed, maxPriorities); rest > 0 {
		fmt.Fprintf(&b, "<p>%d autre(s) point(s) à traiter ou à vérifier figurent dans le rapport technique.</p>\n", rest)
	}
	b.WriteString("</section>\n")

	if previous != nil {
		writeProgress(&b, rep, previous)
	}

	b.WriteString("<section><h2>Ce que ce contrôle couvre</h2><ul>\n")
	fmt.Fprintf(&b, "<li>%d port(s) testé(s) par machine, %d service(s) ouvert(s) trouvé(s).</li>\n", len(rep.Configuration.Ports), rep.Summary.OpenPorts)
	for _, l := range rep.Risk.Coverage.Limits {
		fmt.Fprintf(&b, "<li>%s</li>\n", esc(l))
	}
	b.WriteString("<li>Le contrôle voit le réseau de l'extérieur des machines : il ne remplace ni un antivirus, ni des sauvegardes, ni un audit complet.</li>\n</ul></section>\n")
	fmt.Fprintf(&b, "<footer>Sentinel Net %s</footer></main></body></html>\n", esc(rep.Tool.Version))
	return b.String()
}

func writeProgress(b *strings.Builder, rep, previous *scanner.Report) {
	esc := html.EscapeString
	d := followup.Compare(previous, rep)
	fmt.Fprintf(b, "<section><h2>Depuis le contrôle du %s</h2>\n<p>Note : %s avant, %s maintenant.</p>\n",
		esc(frenchDate(previous.StartedAt)),
		esc(risk.FormatScore(previous.Risk.Grade, previous.Risk.Score)), esc(risk.FormatScore(rep.Risk.Grade, rep.Risk.Score)))
	b.WriteString("<table><thead><tr><th>Point</th><th>Machine</th><th>Avant</th><th>Maintenant</th></tr></thead><tbody>\n")
	rows := 0
	add := func(list []followup.Action, before, now string) {
		for _, a := range list {
			rows++
			fmt.Fprintf(b, "<tr><td>%s</td><td>%s, port %d</td><td>%s</td><td>%s</td></tr>\n", esc(a.Title), esc(a.Host), a.Port, before, now)
		}
	}
	add(d.Gone, "Présent", "<strong class=\"ok\">Plus détecté</strong>")
	add(d.New, "Absent", "<strong class=\"bad\">Nouveau</strong>")
	add(d.Remains, "Présent", "Toujours présent")
	add(d.Unknown, "Présent", "Non contrôlé cette fois")
	if rows == 0 {
		b.WriteString("<tr><td colspan=\"4\">Aucun point relevé lors des deux contrôles.</td></tr>\n")
	}
	b.WriteString("</tbody></table>\n")
	for _, p := range d.NewPorts {
		fmt.Fprintf(b, "<p>Nouveau port ouvert : %s</p>\n", esc(p))
	}
	b.WriteString("</section>\n")
}

func verdict(rep *scanner.Report, urgent, confirmed int) string {
	switch {
	case rep.Risk.Grade == risk.GradeNone:
		return "Aucune machine n'a répondu"
	case urgent > 0:
		return fmt.Sprintf("%d problème(s) à corriger rapidement", urgent)
	case confirmed > 0:
		return "Pas d'urgence, quelques points à améliorer"
	case rep.Risk.Coverage.Level != risk.CoverageFull:
		return "Rien de grave trouvé, contrôle partiel"
	default:
		return "Rien de grave trouvé"
	}
}

func verdictClass(rep *scanner.Report, urgent int) string {
	switch {
	case rep.Risk.Grade == risk.GradeNone:
		return "none"
	case urgent > 0:
		return "bad"
	default:
		return "ok"
	}
}

func scoreLine(rep *scanner.Report) string {
	if rep.Risk.Grade == risk.GradeNone {
		return "Impossible de donner une note : vérifiez l'adresse et que les machines sont allumées."
	}
	return fmt.Sprintf("Note de %d sur 100. Elle ne vaut que pour ce qui a été contrôlé.", rep.Risk.Score)
}

func severityLabel(a followup.Action) string {
	label := map[string]string{"critical": "risque critique", "high": "risque élevé", "medium": "risque moyen", "low": "risque faible"}[a.Severity]
	if a.Exploited {
		label += ", faille utilisée par des attaquants"
	}
	return label
}

func frenchDate(iso string) string {
	t, err := time.Parse(time.RFC3339Nano, iso)
	if err != nil {
		return iso
	}
	months := [...]string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}
	t = t.Local()
	return fmt.Sprintf("%d %s %d à %02d h %02d", t.Day(), months[t.Month()-1], t.Year(), t.Hour(), t.Minute())
}

const executiveHead = `<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Sécurité du réseau</title><style>
body{margin:0;background:#fff;color:#1b2430;font:16px/1.55 system-ui,sans-serif}
main{max-width:46rem;margin:0 auto;padding:2.5rem 1.25rem}
h1{font-size:2rem;margin:.2rem 0}h2{font-size:1.25rem;margin:0 0 .6rem}h3{font-size:1.05rem;margin:0}
p{margin:.35rem 0}section{margin:2rem 0}.brand{color:#0b7285;font-weight:700}
.verdict{display:flex;gap:1.25rem;align-items:center;padding:1.25rem;border-radius:.6rem;background:#eef2f5}
.verdict h2{margin:0}.grade{font-size:2.6rem;font-weight:800;min-width:4.5rem;text-align:center}
.verdict.bad{background:#fdecea}.verdict.bad .grade,.bad{color:#b42318}
.verdict.ok{background:#e8f6ee}.verdict.ok .grade,.ok{color:#18794e}
.verdict,.verdict p,.verdict h2{color:#1b2430}
ol{padding-left:1.4rem}li{margin:0 0 1rem}ul li{margin:0 0 .4rem}.where,footer{color:#52606d;font-size:.92rem}
table{width:100%;border-collapse:collapse;font-size:.94rem}th,td{text-align:left;padding:.5rem .6rem .5rem 0;border-bottom:1px solid #d5dce3;vertical-align:top;overflow-wrap:break-word}td:nth-child(n+3),th:nth-child(n+3){white-space:nowrap}
@media print{main{padding:0}section{break-inside:avoid}.verdict{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
</style></head><body><main>
`
