package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/abiyeenzo/sentinel-net/internal/alert"
	"github.com/abiyeenzo/sentinel-net/internal/baseline"
	"github.com/abiyeenzo/sentinel-net/internal/followup"
	"github.com/abiyeenzo/sentinel-net/internal/report"
	"github.com/abiyeenzo/sentinel-net/internal/scanner"
)

const minWatchInterval = 5 * time.Minute

type watcher struct {
	scanArgs []string
	every    time.Duration
	dir      string
	email    string
	webhook  string
	once     bool
	failing  bool
	io       IO
}

// Output options would fight with the files the watcher manages itself.
var watchReserved = []string{"-f", "--format", "-o", "--output", "-oN", "-oJ", "-oS", "-oM", "-oH", "-oA", "--compare", "--save-baseline", "--executive", "--fail-on-drift", "--fail-on-severity"}

func newWatcher(args []string, ioCfg IO) (*watcher, error) {
	w := &watcher{every: 24 * time.Hour, webhook: os.Getenv("SENTINEL_WEBHOOK_URL"), io: ioCfg}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--once":
			w.once = true
		case arg == "--every" || arg == "--state" || arg == "--alert-email":
			i++
			if i == len(args) {
				return nil, fmt.Errorf("%s requires a value", arg)
			}
			switch arg {
			case "--every":
				d, err := time.ParseDuration(args[i])
				if err != nil || d < minWatchInterval {
					return nil, fmt.Errorf("--every must be a duration of at least %s (e.g. 6h)", minWatchInterval)
				}
				w.every = d
			case "--state":
				w.dir = args[i]
			case "--alert-email":
				w.email = args[i]
			}
		case slices.Contains(watchReserved, arg):
			return nil, fmt.Errorf("%s cannot be used with watch: reports are written to the state directory", arg)
		default:
			w.scanArgs = append(w.scanArgs, arg)
		}
	}
	if len(w.scanArgs) == 0 {
		return nil, errors.New("watch requires a target")
	}
	if w.email != "" && (os.Getenv("SENTINEL_SMTP_ADDR") == "" || os.Getenv("SENTINEL_SMTP_FROM") == "") {
		return nil, errors.New("--alert-email requires SENTINEL_SMTP_ADDR and SENTINEL_SMTP_FROM")
	}
	if w.dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		w.dir = filepath.Join(base, "sentinel-net", "watch")
	}
	return w, os.MkdirAll(w.dir, 0o700)
}

func runWatch(parent context.Context, args []string, ioCfg IO) (int, error) {
	w, err := newWatcher(args, ioCfg)
	if err != nil {
		return 2, err
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		err := w.cycle(ctx)
		if ctx.Err() != nil {
			return 0, nil
		}
		if w.once {
			if err != nil {
				return 2, err
			}
			return 0, nil
		}
		if err != nil {
			w.log("échec : %v", err)
		}
		w.log("prochain contrôle dans %s", w.every)
		select {
		case <-ctx.Done():
			return 0, nil
		case <-time.After(w.every):
		}
	}
}

func (w *watcher) log(format string, args ...any) {
	_, _ = fmt.Fprintf(w.io.Stderr, time.Now().Format("2006-01-02 15:04:05")+" "+format+"\n", args...)
}

func (w *watcher) cycle(ctx context.Context) error {
	rep, err := w.scan(ctx)
	if err != nil {
		if ctx.Err() == nil && !w.failing {
			w.failing = true
			return errors.Join(err, w.notify(ctx, "Sentinel Net : le contrôle a échoué", "Le contrôle programmé n'a pas pu se terminer : "+err.Error()))
		}
		return err
	}
	w.failing = false

	latest := filepath.Join(w.dir, "dernier.json")
	var previous *scanner.Report
	snap, err := baseline.LoadFile(latest, true)
	switch {
	case err == nil:
		previous = &snap.Report
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("previous report unusable, move it away to start over: %w", err)
	}

	stamp := time.Now().Format("20060102-150405")
	if err := os.WriteFile(filepath.Join(w.dir, "rapport-"+stamp+".html"), []byte(report.FormatExecutive(rep, previous)), 0o600); err != nil {
		return err
	}
	if _, err := baseline.SaveFile(filepath.Join(w.dir, "controle-"+stamp+".json"), rep); err != nil {
		return err
	}

	if previous == nil {
		w.log("premier contrôle enregistré dans %s", w.dir)
	} else if d := followup.Compare(previous, rep); d.Worse() {
		w.log("changement détecté\n%s", d.Summary())
		// Keep the old reference when the alert fails, so the next cycle retries it.
		if err := w.notify(ctx, "Sentinel Net : changement sur votre réseau", d.Summary()); err != nil {
			return err
		}
	} else {
		w.log("rien de nouveau à signaler")
	}
	_, err = baseline.SaveFile(latest, rep)
	return err
}

func (w *watcher) scan(ctx context.Context) (*scanner.Report, error) {
	var out bytes.Buffer
	args := append(slices.Clone(w.scanArgs), "--format", "json")
	if _, err := runInner(ctx, args, IO{Stdout: &out, Stderr: w.io.Stderr}); err != nil {
		return nil, err
	}
	var rep scanner.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		return nil, fmt.Errorf("unexpected scan output: %w", err)
	}
	return &rep, nil
}

func (w *watcher) notify(ctx context.Context, subject, body string) error {
	var errs []error
	if w.webhook != "" {
		errs = append(errs, alert.Webhook(ctx, w.webhook, subject, body))
	}
	if w.email != "" {
		server := alert.SMTP{
			Addr:     os.Getenv("SENTINEL_SMTP_ADDR"),
			User:     os.Getenv("SENTINEL_SMTP_USER"),
			Password: os.Getenv("SENTINEL_SMTP_PASSWORD"),
			From:     os.Getenv("SENTINEL_SMTP_FROM"),
		}
		errs = append(errs, server.Send(ctx, w.email, subject, body))
	}
	return errors.Join(errs...)
}
