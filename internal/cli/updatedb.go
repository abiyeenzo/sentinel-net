package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/abiyeenzo/sentinel-net/internal/vuln"
)

// updateDB refreshes the offline CVE database. The embedded copy leaves out
// distribution data to stay small.
func updateDB(ctx context.Context, path string, embed bool, ioCfg IO) (int, error) {
	if path == "" {
		var err error
		if path, err = vuln.DefaultDBPath(); err != nil {
			return 2, err
		}
	}
	src := vuln.Sources{
		NVDKey:      os.Getenv("NVD_API_KEY"),
		NVDPause:    6 * time.Second, // NVD allows 5 requests per 30 s without a key
		SkipDistros: embed,
		Log: func(format string, args ...any) {
			_, _ = fmt.Fprintf(ioCfg.Stderr, format+"\n", args...)
		},
	}
	if src.NVDKey != "" {
		src.NVDPause = 700 * time.Millisecond
	}
	db, err := vuln.Update(ctx, src)
	if err != nil {
		return 2, err
	}
	if err := db.Write(path); err != nil {
		return 2, err
	}
	_, _ = fmt.Fprintf(ioCfg.Stdout, "Base CVE à jour : %d CVE, %d failles exploitées, %s\n", db.Count(), len(db.Exploited), path)
	return 0, nil
}
