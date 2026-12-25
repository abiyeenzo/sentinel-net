package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Sources holds the endpoints used by Update. The zero value means the official ones.
type Sources struct {
	KEV, NVD, OSV string
	NVDKey        string
	NVDPause      time.Duration
	SkipDistros   bool
	Client        *http.Client
	Log           func(format string, args ...any)
}

type cpeName struct{ product, vendor, name string }

var trackedCPEs = []cpeName{
	{"openssh", "openbsd", "openssh"},
	{"dropbear_ssh", "dropbear_ssh_project", "dropbear_ssh"},
	{"http_server", "apache", "http_server"},
	{"nginx", "f5", "nginx"},
	{"nginx", "f5", "nginx_open_source"},
	{"openssl", "openssl", "openssl"},
	{"php", "php", "php"},
	{"internet_information_services", "microsoft", "internet_information_services"},
	{"tomcat", "apache", "tomcat"},
	{"jetty", "eclipse", "jetty"},
	{"jenkins", "jenkins", "jenkins"},
	{"vsftpd", "vsftpd_project", "vsftpd"},
	{"proftpd", "proftpd", "proftpd"},
	{"exim", "exim", "exim"},
	{"redis", "redis", "redis"},
	{"mariadb", "mariadb", "mariadb"},
	{"mysql", "oracle", "mysql"},
	{"postgresql", "postgresql", "postgresql"},
}

func trackedPackages() []distroPackage {
	seen := map[distroPackage]bool{}
	var out []distroPackage
	for key, release := range releaseByUpstream {
		parts := strings.Split(key, "/")
		p := distroPackage{Release: release, Name: parts[1]}
		if p.Name == "php" {
			p.Name += parts[2]
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b distroPackage) int {
		return strings.Compare(a.Release+a.Name, b.Release+b.Name)
	})
	return out
}

// Update builds a fresh database from CISA KEV, NIST NVD and OSV. Any failed
// source aborts the update so that a partial database never replaces a good one.
func Update(ctx context.Context, src Sources) (*Database, error) {
	if src.KEV == "" {
		src.KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	}
	if src.NVD == "" {
		src.NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if src.OSV == "" {
		src.OSV = "https://api.osv.dev/v1/query"
	}
	if src.Client == nil {
		src.Client = &http.Client{Timeout: 90 * time.Second}
	}
	if src.Log == nil {
		src.Log = func(string, ...any) {}
	}
	db := &Database{
		Format:    dbFormat,
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
		Exploited: map[string]Exploited{},
		Products:  map[string][]Record{},
	}
	if err := src.fetchKEV(ctx, db); err != nil {
		return nil, fmt.Errorf("CISA KEV: %w", err)
	}
	src.Log("CISA KEV : %d failles exploitées", len(db.Exploited))
	for i, cpe := range trackedCPEs {
		if i > 0 {
			if err := pause(ctx, src.NVDPause); err != nil {
				return nil, err
			}
		}
		n, err := src.fetchNVD(ctx, db, cpe)
		if err != nil {
			return nil, fmt.Errorf("NVD %s: %w", cpe.name, err)
		}
		src.Log("NVD %d/%d : %s, %d CVE", i+1, len(trackedCPEs), cpe.name, n)
	}
	if src.SkipDistros {
		return db, nil
	}
	db.Distros = map[string]map[string]string{}
	for _, p := range trackedPackages() {
		if err := src.fetchOSV(ctx, db, p); err != nil {
			return nil, fmt.Errorf("OSV %s %s: %w", p.Release, p.Name, err)
		}
		src.Log("OSV : %s %s, %d CVE", p.Release, p.Name, len(db.Distros[p.Release+"/"+p.Name]))
	}
	return db, nil
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (src Sources) getJSON(ctx context.Context, method, u string, body []byte, dst any) error {
	var last error
	for attempt := range 4 {
		if attempt > 0 {
			if err := pause(ctx, max(src.NVDPause, 10*time.Millisecond)*time.Duration(attempt)*2); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "sentinel-net")
		if src.NVDKey != "" && strings.HasPrefix(u, src.NVD) {
			req.Header.Set("apiKey", src.NVDKey)
		}
		resp, err := src.Client.Do(req)
		if err != nil {
			last = err
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
		resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode == http.StatusOK {
			return json.Unmarshal(raw, dst)
		}
		last = errors.New(resp.Status)
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
			break
		}
	}
	return last
}

func (src Sources) fetchKEV(ctx context.Context, db *Database) error {
	var doc struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Added      string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := src.getJSON(ctx, http.MethodGet, src.KEV, nil, &doc); err != nil {
		return err
	}
	if len(doc.Vulnerabilities) == 0 {
		return errors.New("empty catalog")
	}
	for _, v := range doc.Vulnerabilities {
		db.Exploited[v.CVE] = Exploited{Added: v.Added, Ransomware: v.Ransomware == "Known"}
	}
	return nil
}

type nvdMetric struct {
	Type         string `json:"type"`
	BaseSeverity string `json:"baseSeverity"`
	Data         struct {
		Score    float64 `json:"baseScore"`
		Severity string  `json:"baseSeverity"`
		Vector   string  `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdPage struct {
	Total           int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct{ Lang, Value string }
			Metrics      struct {
				V31 []nvdMetric `json:"cvssMetricV31"`
				V30 []nvdMetric `json:"cvssMetricV30"`
				V40 []nvdMetric `json:"cvssMetricV40"`
				V2  []nvdMetric `json:"cvssMetricV2"`
			}
			Weaknesses []struct {
				Description []struct{ Value string }
			}
			Configurations []struct {
				Operator string
				Nodes    []struct {
					CPEMatch []struct {
						Vulnerable bool
						Criteria   string
						StartIncl  string `json:"versionStartIncluding"`
						StartExcl  string `json:"versionStartExcluding"`
						EndIncl    string `json:"versionEndIncluding"`
						EndExcl    string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				}
			}
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func (src Sources) fetchNVD(ctx context.Context, db *Database, cpe cpeName) (int, error) {
	prefix := "cpe:2.3:a:" + cpe.vendor + ":" + cpe.name + ":"
	known := map[string]bool{}
	for _, rec := range db.Products[cpe.product] {
		known[rec.ID] = true
	}
	added, start := 0, 0
	for {
		var page nvdPage
		u := fmt.Sprintf("%s?virtualMatchString=%s&noRejected&resultsPerPage=2000&startIndex=%d",
			src.NVD, url.QueryEscape(strings.TrimSuffix(prefix, ":")), start)
		if err := src.getJSON(ctx, http.MethodGet, u, nil, &page); err != nil {
			return added, err
		}
		for _, item := range page.Vulnerabilities {
			c := item.CVE
			rec := Record{ID: c.ID}
			for _, conf := range c.Configurations {
				for _, node := range conf.Nodes {
					for _, m := range node.CPEMatch {
						if !m.Vulnerable || !strings.HasPrefix(m.Criteria, prefix) {
							continue
						}
						r := Range{From: m.StartIncl, After: m.StartExcl, Before: m.EndExcl, UpTo: m.EndIncl, Conditional: conf.Operator == "AND"}
						if r == (Range{Conditional: r.Conditional}) {
							f := strings.Split(m.Criteria, ":")
							if len(f) < 7 || f[5] == "*" || f[5] == "-" {
								continue
							}
							r.Exact = f[5]
							if f[6] != "*" && f[6] != "-" {
								r.Exact += f[6]
							}
						}
						if !slices.Contains(rec.Ranges, r) {
							rec.Ranges = append(rec.Ranges, r)
						}
					}
				}
			}
			if len(rec.Ranges) == 0 || known[rec.ID] {
				continue
			}
			known[rec.ID] = true
			for _, d := range c.Descriptions {
				if d.Lang == "en" {
					rec.Summary = shorten(d.Value, 280)
				}
			}
			for _, list := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V30, c.Metrics.V40, c.Metrics.V2} {
				if len(list) == 0 {
					continue
				}
				m := list[0]
				for _, x := range list {
					if x.Type == "Primary" {
						m = x
						break
					}
				}
				rec.Score, rec.Vector = m.Data.Score, m.Data.Vector
				rec.Severity = strings.ToLower(m.Data.Severity + m.BaseSeverity)
				break
			}
			if len(c.Weaknesses) > 0 && len(c.Weaknesses[0].Description) > 0 && strings.HasPrefix(c.Weaknesses[0].Description[0].Value, "CWE-") {
				rec.CWE = c.Weaknesses[0].Description[0].Value
			}
			db.Products[cpe.product] = append(db.Products[cpe.product], rec)
			added++
		}
		start += len(page.Vulnerabilities)
		if start >= page.Total || len(page.Vulnerabilities) == 0 {
			return added, nil
		}
		if err := pause(ctx, src.NVDPause); err != nil {
			return added, err
		}
	}
}

func shorten(s string, limit int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) <= limit {
		return string(r)
	}
	return string(r[:limit-3]) + "..."
}

func (src Sources) fetchOSV(ctx context.Context, db *Database, p distroPackage) error {
	key := p.Release + "/" + p.Name
	fixes := map[string]string{}
	token := ""
	for {
		query, err := json.Marshal(map[string]any{
			"package":    map[string]string{"name": p.Name, "ecosystem": p.Release},
			"page_token": token,
		})
		if err != nil {
			return err
		}
		var page struct {
			Next  string `json:"next_page_token"`
			Vulns []struct {
				ID       string
				Upstream []string
				Affected []struct {
					Package struct{ Name, Ecosystem string }
					Ranges  []struct {
						Events []struct{ Introduced, Fixed string }
					}
				}
			}
		}
		if err := src.getJSON(ctx, http.MethodPost, src.OSV, query, &page); err != nil {
			return err
		}
		for _, v := range page.Vulns {
			// Bulletins (DSA, USN) repeat what the per-CVE records say.
			i := strings.Index(v.ID, "CVE-")
			if i < 0 {
				continue
			}
			for _, a := range v.Affected {
				if a.Package.Name != p.Name || a.Package.Ecosystem != p.Release {
					continue
				}
				fixed := ""
				for _, r := range a.Ranges {
					for _, e := range r.Events {
						if e.Fixed != "" {
							fixed = e.Fixed
						}
					}
				}
				fixes[v.ID[i:]] = fixed
			}
		}
		if page.Next == "" {
			break
		}
		token = page.Next
	}
	if len(fixes) > 0 {
		db.Distros[key] = fixes
	}
	return nil
}
