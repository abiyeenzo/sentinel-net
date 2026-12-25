package vuln

import (
	"fmt"
	"sort"

	"github.com/abiyeenzo/sentinel-net/internal/services"
)

const (
	confidencePackage = "package-verified"
	platformNote      = "Ne concerne que certaines plateformes ou configurations : voir la fiche NVD."
)

type pkgStatus int

const (
	statusUnknown pkgStatus = iota
	statusPatched
	statusVulnerable
	statusUnfixed // listed by the distribution, no fix published
)

// packageStatus checks a CVE against the distribution's own fix data.
func packageStatus(comp Component, cve string) (pkgStatus, string) {
	if comp.PackageVersion == "" {
		return statusUnknown, ""
	}
	fixed, listed := ActiveDB().Distros[comp.Release+"/"+comp.Package][cve]
	switch {
	case !listed:
		return statusUnknown, ""
	case fixed == "" || fixed == "0":
		return statusUnfixed, fmt.Sprintf("Paquet %s %s (%s) : aucun correctif publié par la distribution.", comp.Package, comp.PackageVersion, comp.Release)
	case compareDpkg(comp.PackageVersion, fixed) >= 0:
		return statusPatched, ""
	default:
		return statusVulnerable, fmt.Sprintf("Paquet %s %s (%s) : corrigé à partir de %s.", comp.Package, comp.PackageVersion, comp.Release, fixed)
	}
}

// platformSpecific reports whether the NVD ties a CVE to a given platform for this version.
func platformSpecific(comp Component, cve string) bool {
	for _, rec := range ActiveDB().Products[comp.Product] {
		if rec.ID == cve {
			r, ok := rec.match(comp.Version)
			return ok && r.Conditional
		}
	}
	return false
}

func patchedCVEs(comp Component) []string {
	if comp.PackageVersion == "" {
		return nil
	}
	ids := map[string]bool{}
	for _, entry := range catalog {
		if entry.productKey == productCatalogKey(comp.Product) && matchesRanges(comp.Version, entry.ranges) {
			ids[entry.cve] = true
		}
	}
	for _, rec := range ActiveDB().Products[comp.Product] {
		if _, ok := rec.match(comp.Version); ok {
			ids[rec.ID] = true
		}
	}
	var out []string
	for id := range ids {
		if st, _ := packageStatus(comp, id); st == statusPatched {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func appendDBMatches(out []AdvisoryMatch, seen map[string]struct{}, comp Component, host string, port int, svc services.ServiceInfo) []AdvisoryMatch {
	for _, rec := range ActiveDB().Products[comp.Product] {
		if _, dup := seen[rec.ID]; dup {
			continue
		}
		r, ok := rec.match(comp.Version)
		if !ok {
			continue
		}
		status, note := packageStatus(comp, rec.ID)
		if status == statusPatched {
			continue
		}
		seen[rec.ID] = struct{}{}

		confidence := "banner-version"
		switch {
		case status == statusVulnerable, status == statusUnfixed && !r.Conditional:
			confidence = confidencePackage
		case r.Conditional:
			confidence = "distro-backport-possible"
			note = platformNote
		case comp.DistroHint != "":
			confidence = "distro-backport-possible"
			note = fmt.Sprintf("Bannière %s : le correctif a pu être rétroporté sans changer le numéro de version.", comp.DistroHint)
		}
		severity := rec.Severity
		if sevRank(severity) == 0 {
			severity = "medium"
		}
		fix := ""
		if r.Before != "" {
			fix = r.Before
		}
		out = append(out, AdvisoryMatch{
			CVE:             rec.ID,
			Title:           fmt.Sprintf("%s : %s", comp.Display, rec.ID),
			Product:         comp.Display,
			DetectedVersion: comp.Version,
			CPE:             comp.CPE,
			AffectedScope:   fmt.Sprintf("%s %s", comp.Display, r),
			FixedVersion:    fix,
			Severity:        severity,
			CVSS:            rec.Score,
			CVSSVector:      rec.Vector,
			CWE:             rec.CWE,
			Confidence:      confidence,
			BackportCaveat:  note,
			Host:            host,
			Port:            port,
			Service:         svc.ID,
			Evidence:        fmt.Sprintf("%s %s (source: %s)", comp.Display, comp.Version, comp.Source),
			Summary:         rec.Summary,
			Remediation:     fmt.Sprintf("Mettre à jour %s vers une version corrigée.", comp.Display),
			NVDURL:          nvdLink(rec.ID),
			CVEOrgURL:       cveOrgLink(rec.ID),
			References:      buildRefs(rec.ID, comp.Display, ""),
		})
	}
	return out
}

func markExploited(list []AdvisoryMatch) {
	exploited := ActiveDB().Exploited
	for i := range list {
		if e, ok := exploited[list[i].CVE]; ok {
			list[i].KnownExploited, list[i].ExploitedSince, list[i].Ransomware = true, e.Added, e.Ransomware
		}
	}
}
