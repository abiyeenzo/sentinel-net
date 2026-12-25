package vuln

import (
	"regexp"
	"strings"
)

var (
	reSSHPackage = regexp.MustCompile(`OpenSSH_([0-9]+\.[0-9]+p[0-9]+) (Debian|Ubuntu)-([0-9][0-9A-Za-z.+~]*)`)
	rePHPPackage = regexp.MustCompile(`PHP/([0-9]+\.[0-9]+)(\.[0-9]+)-([0-9][0-9A-Za-z.+~]*(?:ubuntu|deb)[0-9A-Za-z.+~]*)`)
	reDebRelease = regexp.MustCompile(`deb([0-9]+)u`)
)

// Upstream versions frozen by each release, used when the package revision does
// not name the release itself.
var releaseByUpstream = map[string]string{
	"Debian/openssh/8.4p1":  "Debian:11",
	"Debian/openssh/9.2p1":  "Debian:12",
	"Debian/openssh/10.0p1": "Debian:13",
	"Ubuntu/openssh/8.2p1":  "Ubuntu:20.04:LTS",
	"Ubuntu/openssh/8.9p1":  "Ubuntu:22.04:LTS",
	"Ubuntu/openssh/9.6p1":  "Ubuntu:24.04:LTS",
	"Ubuntu/php/7.4":        "Ubuntu:20.04:LTS",
	"Ubuntu/php/8.1":        "Ubuntu:22.04:LTS",
	"Ubuntu/php/8.3":        "Ubuntu:24.04:LTS",
	"Debian/php/7.4":        "Debian:11",
	"Debian/php/8.2":        "Debian:12",
	"Debian/php/8.4":        "Debian:13",
}

// distroPackage identifies the exact package behind a banner.
type distroPackage struct {
	Release string // OSV ecosystem, e.g. Debian:12
	Name    string
	Version string
}

func parseDistroPackage(product, text string) *distroPackage {
	var distro, key, name, version, revision string
	switch product {
	case "openssh":
		m := reSSHPackage.FindStringSubmatch(text)
		if m == nil {
			return nil
		}
		distro, revision = m[2], m[3]
		key, name, version = "openssh/"+m[1], "openssh", "1:"+m[1]+"-"+revision
	case "php":
		m := rePHPPackage.FindStringSubmatch(text)
		if m == nil {
			return nil
		}
		distro, revision = "Debian", m[3]
		if strings.Contains(revision, "ubuntu") {
			distro = "Ubuntu"
		}
		key, name, version = "php/"+m[1], "php"+m[1], m[1]+m[2]+"-"+revision
	default:
		return nil
	}
	release := releaseByUpstream[distro+"/"+key]
	if distro == "Debian" {
		if m := reDebRelease.FindStringSubmatch(revision); m != nil {
			release = "Debian:" + m[1]
		}
	}
	if release == "" {
		return nil
	}
	return &distroPackage{Release: release, Name: name, Version: version}
}

// compareDpkg orders Debian package versions as dpkg --compare-versions does.
func compareDpkg(a, b string) int {
	ea, ua, ra := splitDpkg(a)
	eb, ub, rb := splitDpkg(b)
	if c := compareDpkgPart(ea, eb); c != 0 {
		return c
	}
	if c := compareDpkgPart(ua, ub); c != 0 {
		return c
	}
	return compareDpkgPart(ra, rb)
}

func splitDpkg(v string) (epoch, upstream, revision string) {
	epoch, upstream = "0", v
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, upstream = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(upstream, '-'); i >= 0 {
		upstream, revision = upstream[:i], upstream[i+1:]
	}
	return epoch, upstream, revision
}

func dpkgOrder(s string, i int) int {
	if i >= len(s) || isDigit(s[i]) {
		return 0
	}
	c := s[i]
	switch {
	case c == '~':
		return -1
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func compareDpkgPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if d := dpkgOrder(a, i) - dpkgOrder(b, j); d != 0 {
				return sign(d)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		si, sj := i, j
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if d := (i - si) - (j - sj); d != 0 {
			return sign(d)
		}
		if c := strings.Compare(a[si:i], b[sj:j]); c != 0 {
			return c
		}
	}
	return 0
}

func sign(n int) int {
	if n < 0 {
		return -1
	}
	if n > 0 {
		return 1
	}
	return 0
}
