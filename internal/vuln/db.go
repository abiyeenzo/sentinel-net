package vuln

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	dbFormat     = 1
	maxDBBytes   = 256 << 20
	StaleDBAfter = 30 * 24 * time.Hour
)

// Database is an offline copy of the official CVE sources, limited to the
// products Sentinel Net can fingerprint.
type Database struct {
	Format    int                          `json:"format"`
	UpdatedAt time.Time                    `json:"updatedAt"`
	Exploited map[string]Exploited         `json:"exploited"`
	Products  map[string][]Record          `json:"products"`
	Distros   map[string]map[string]string `json:"distros,omitempty"` // "Debian:12/openssh" -> CVE -> fixed version, empty when unfixed
}

// Exploited is an entry of the CISA Known Exploited Vulnerabilities catalog.
type Exploited struct {
	Added      string `json:"added"`
	Ransomware bool   `json:"ransomware,omitempty"`
}

// Record is one CVE with the version ranges published by the NVD.
type Record struct {
	ID       string  `json:"id"`
	Score    float64 `json:"score,omitempty"`
	Severity string  `json:"severity,omitempty"`
	Vector   string  `json:"vector,omitempty"`
	CWE      string  `json:"cwe,omitempty"`
	Summary  string  `json:"summary,omitempty"`
	Ranges   []Range `json:"ranges"`
}

// Range is a set of affected versions. Conditional ranges only apply on some platforms.
type Range struct {
	Exact       string `json:"exact,omitempty"`
	From        string `json:"from,omitempty"`
	After       string `json:"after,omitempty"`
	Before      string `json:"before,omitempty"`
	UpTo        string `json:"upTo,omitempty"`
	Conditional bool   `json:"conditional,omitempty"`
}

func (r Range) contains(v string) bool {
	if r.Exact != "" {
		return CompareVersion(v, r.Exact) == 0
	}
	return (r.From == "" || CompareVersion(v, r.From) >= 0) &&
		(r.After == "" || CompareVersion(v, r.After) > 0) &&
		(r.Before == "" || CompareVersion(v, r.Before) < 0) &&
		(r.UpTo == "" || CompareVersion(v, r.UpTo) <= 0)
}

func (r Range) String() string {
	if r.Exact != "" {
		return r.Exact
	}
	var parts []byte
	add := func(op, v string) {
		if v != "" {
			if len(parts) > 0 {
				parts = append(parts, ", "...)
			}
			parts = append(parts, op+" "+v...)
		}
	}
	add(">=", r.From)
	add(">", r.After)
	add("<", r.Before)
	add("<=", r.UpTo)
	return string(parts)
}

// match returns the first range containing v, preferring unconditional ones.
func (rec Record) match(v string) (Range, bool) {
	var found Range
	ok := false
	for _, r := range rec.Ranges {
		if r.contains(v) {
			if !r.Conditional {
				return r, true
			}
			found, ok = r, true
		}
	}
	return found, ok
}

//go:embed data/cve.json.gz
var embeddedDB []byte

var (
	dbMu     sync.Mutex
	activeDB *Database
)

// DefaultDBPath is where update-db stores the refreshed database.
func DefaultDBPath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sentinel-net", "cve.json.gz"), nil
}

// ActiveDB returns the loaded database: the most recent of the embedded copy
// and the one written by update-db.
func ActiveDB() *Database {
	dbMu.Lock()
	defer dbMu.Unlock()
	if activeDB != nil {
		return activeDB
	}
	db, err := decodeDB(bytes.NewReader(embeddedDB))
	if err != nil {
		db = &Database{Format: dbFormat}
	}
	if path, err := DefaultDBPath(); err == nil {
		if local, err := ReadDB(path); err == nil && local.UpdatedAt.After(db.UpdatedAt) {
			db = local
		}
	}
	activeDB = db
	return db
}

// UseDB makes db the active database.
func UseDB(db *Database) {
	dbMu.Lock()
	activeDB = db
	dbMu.Unlock()
}

// ReadDB loads a database file.
func ReadDB(path string) (*Database, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	db, err := decodeDB(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return db, nil
}

func decodeDB(r io.Reader) (*Database, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("invalid CVE database: %w", err)
	}
	var db Database
	if err := json.NewDecoder(io.LimitReader(zr, maxDBBytes)).Decode(&db); err != nil {
		return nil, fmt.Errorf("invalid CVE database: %w", err)
	}
	if db.Format != dbFormat {
		return nil, errors.New("unsupported CVE database format")
	}
	return &db, nil
}

// Write stores the database atomically.
func (db *Database) Write(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cve-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw, _ := gzip.NewWriterLevel(tmp, gzip.BestCompression)
	if err := errors.Join(json.NewEncoder(zw).Encode(db), zw.Close(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Count returns the number of CVE records.
func (db *Database) Count() int {
	n := 0
	for _, recs := range db.Products {
		n += len(recs)
	}
	return n
}
