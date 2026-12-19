package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/check/httpjson"
	"github.com/terselogic/quietpulse-runner/internal/check/postgres"
	"github.com/terselogic/quietpulse-runner/internal/eval"
	"github.com/terselogic/quietpulse-runner/internal/model"
	"github.com/terselogic/quietpulse-runner/internal/netguard"
	"github.com/terselogic/quietpulse-runner/internal/notify"
	"github.com/terselogic/quietpulse-runner/internal/state"
)

const maxBodyBytes, maxBatchItems, batchConcurrency, maxHistoryAge = 2 << 20, 20, 4, 28 * 24 * time.Hour

type checkTarget struct {
	SourceType model.SourceType      `json:"source_type"`
	Postgres   *model.PostgresConfig `json:"postgres,omitempty"`
	HTTPJSON   *model.HTTPJSONConfig `json:"httpjson,omitempty"`
}

type batchItem struct {
	MonitorID string `json:"monitor_id"`
	checkTarget
}

type monitorConfig struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Rule       model.MonitorRule `json:"rule"`
	ChannelIDs []string          `json:"channel_ids,omitempty"`
	Enabled    *bool             `json:"enabled,omitempty"`
	checkTarget
}

type checkConfig struct {
	Monitors []monitorConfig  `json:"monitors"`
	Channels []notify.Channel `json:"channels"`
}

type checkSummary struct {
	MonitorID    string             `json:"monitor_id"`
	Status       model.Status       `json:"status"`
	Transition   model.Transition   `json:"transition"`
	ShouldNotify bool               `json:"should_notify"`
	NotifyReason model.NotifyReason `json:"notify_reason"`
	Findings     []model.Finding    `json:"findings"`
	NotifyErrors []string           `json:"notify_errors,omitempty"`
}

func main() {
	var err error
	switch {
	case len(os.Args) < 2:
		err = errors.New("usage: runner <serve|check> [flags]")
	case os.Args[1] == "serve":
		err = cmdServe(os.Args[2:])
	case os.Args[1] == "check":
		err = cmdCheck(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr, token := fs.String("addr", ":8080", "listen address"), fs.String("token", "", "runner token")
	allowPrivate := fs.Bool("allow-private-ips", false, "allow private/loopback target IPs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tok := *token
	if tok == "" {
		tok = os.Getenv("RUNNER_TOKEN")
	}
	if tok == "" {
		return errors.New("runner token is required (--token or RUNNER_TOKEN)")
	}
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "PG") {
			_ = os.Unsetenv(k)
		}
	}
	_ = os.Setenv("PGPASSFILE", os.DevNull)
	_ = os.Setenv("PGSERVICEFILE", os.DevNull)
	_ = os.Setenv("PGSSLCERTMODE", "disable")
	_ = os.Unsetenv("HOME")
	srv := &http.Server{
		Addr: *addr, Handler: newServeHandler(tok, *allowPrivate),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfgPath, statePath := fs.String("config", "", "config JSON path"), fs.String("state", "", "state JSON path")
	allowPrivate := fs.Bool("allow-private-ips", false, "allow private/loopback target IPs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" || *statePath == "" {
		return errors.New("--config and --state are required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runCheck(ctx, *cfgPath, *statePath, *allowPrivate, os.Stdout)
}

func newServeHandler(token string, allowPrivate bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	tokSum := sha256.Sum256([]byte(token))
	handle := func(pattern string, fn func(http.ResponseWriter, *http.Request)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			gotSum := sha256.Sum256([]byte(r.Header.Get("X-Runner-Token")))
			if token == "" || subtle.ConstantTimeCompare(gotSum[:], tokSum[:]) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			fn(w, r)
		})
	}
	handle("POST /v1/check/postgres", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MonitorID string               `json:"monitor_id"`
			Config    model.PostgresConfig `json:"config"`
		}
		if decodeBody(w, r, &req) {
			req.Config.AllowPrivateIPs = allowPrivate && req.Config.AllowPrivateIPs
			writeJSON(w, http.StatusOK, postgres.Check(r.Context(), req.MonitorID, req.Config))
		}
	})
	handle("POST /v1/check/httpjson", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MonitorID string               `json:"monitor_id"`
			Config    model.HTTPJSONConfig `json:"config"`
		}
		if decodeBody(w, r, &req) {
			req.Config.AllowPrivateIPs = allowPrivate && req.Config.AllowPrivateIPs
			writeJSON(w, http.StatusOK, httpjson.Check(r.Context(), req.MonitorID, req.Config))
		}
	})
	handle("POST /v1/check/batch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Items []batchItem `json:"items"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		if len(req.Items) > maxBatchItems {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many batch items"})
			return
		}
		bCtx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		results, sem := make([]model.CheckResult, len(req.Items)), make(chan struct{}, batchConcurrency)
		var wg sync.WaitGroup
		for i, item := range req.Items {
			wg.Add(1)
			go func(idx int, it batchItem) {
				defer wg.Done()
				defer func() {
					if recover() != nil {
						msg := "check panicked"
						results[idx] = model.CheckResult{MonitorID: it.MonitorID, SourceType: it.SourceType, CheckedAt: time.Now().UTC(), Schema: []model.SchemaField{}, Error: &msg}
					}
				}()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
					results[idx] = execCheck(bCtx, it.MonitorID, it.checkTarget, allowPrivate)
				case <-bCtx.Done():
					msg := "batch timeout"
					results[idx] = model.CheckResult{MonitorID: it.MonitorID, SourceType: it.SourceType, CheckedAt: time.Now().UTC(), Schema: []model.SchemaField{}, Error: &msg}
				}
			}(i, item)
		}
		wg.Wait()
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	})
	handle("POST /v1/notify/email", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Channel notify.Channel `json:"channel"`
			Payload notify.Payload `json:"payload"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		req.Channel.Kind = notify.ChannelEmail
		req.Channel.AllowPrivateIPs = allowPrivate && req.Channel.AllowPrivateIPs
		if _, err := notify.Send(r.Context(), req.Channel, req.Payload); err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, netguard.ErrBlockedAddress) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	return mux
}

func runCheck(ctx context.Context, cfgPath, statePath string, allowPrivate bool, stdout io.Writer) error {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg checkConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	unlock, err := state.Lock(statePath)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := state.Load(statePath)
	if err != nil {
		return err
	}
	summaries := make([]checkSummary, 0, len(cfg.Monitors))
	for _, m := range cfg.Monitors {
		if ctx.Err() != nil {
			break
		}
		if m.Enabled != nil && !*m.Enabled {
			continue
		}
		res := execCheck(ctx, m.ID, m.checkTarget, allowPrivate)
		if ctx.Err() != nil {
			break
		}
		evalNow := res.CheckedAt.UTC()
		dec := eval.Evaluate(evalNow, m.Rule, st.States[m.ID], st.History[m.ID], res)
		st.States[m.ID] = dec.NextState
		st.RecordHistory(m.ID, model.HistorySample{CheckedAt: res.CheckedAt, RowCount: res.RowCount}, maxHistoryAge, evalNow)
		var notifyErrs []string
		if dec.ShouldNotify {
			name := m.Name
			if name == "" {
				name = m.ID
			}
			payload := notify.Payload{
				MonitorID: m.ID, MonitorName: name, Reason: dec.NotifyReason, Status: dec.NextState.Status,
				Findings: dec.Findings, CheckedAt: res.CheckedAt, RowCount: res.RowCount, FreshnessAt: res.FreshnessAt, Error: res.Error,
			}
			for _, ch := range cfg.Channels {
				if m.ChannelIDs != nil && !slices.Contains(m.ChannelIDs, ch.ID) {
					continue
				}
				ch.AllowPrivateIPs = allowPrivate && ch.AllowPrivateIPs
				if _, err := notify.Send(ctx, ch, payload); err != nil {
					notifyErrs = append(notifyErrs, fmt.Sprintf("%s: %v", ch.ID, err))
				}
			}
		}
		summaries = append(summaries, checkSummary{
			MonitorID: m.ID, Status: dec.NextState.Status, Transition: dec.Transition,
			ShouldNotify: dec.ShouldNotify, NotifyReason: dec.NotifyReason, Findings: dec.Findings, NotifyErrors: notifyErrs,
		})
	}
	if err := st.Save(statePath); err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(summaries); err != nil {
		return err
	}
	for _, s := range summaries {
		if len(s.NotifyErrors) > 0 {
			return fmt.Errorf("notification failed for monitor %s", s.MonitorID)
		}
	}
	return nil
}

func execCheck(ctx context.Context, id string, t checkTarget, allowPrivate bool) model.CheckResult {
	switch t.SourceType {
	case model.SourcePostgres:
		if t.Postgres != nil {
			c := *t.Postgres
			c.AllowPrivateIPs = allowPrivate && c.AllowPrivateIPs
			return postgres.Check(ctx, id, c)
		}
	case model.SourceHTTPJSON:
		if t.HTTPJSON != nil {
			c := *t.HTTPJSON
			c.AllowPrivateIPs = allowPrivate && c.AllowPrivateIPs
			return httpjson.Check(ctx, id, c)
		}
	}
	msg := "invalid monitor check configuration"
	return model.CheckResult{MonitorID: id, SourceType: t.SourceType, CheckedAt: time.Now().UTC(), Schema: []model.SchemaField{}, Error: &msg}
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		status, msg := http.StatusBadRequest, "invalid request body"
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			status, msg = http.StatusRequestEntityTooLarge, "request body too large"
		}
		writeJSON(w, status, map[string]string{"error": msg})
		return false
	}
	if err := json.Unmarshal(body, dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		status, data = http.StatusInternalServerError, []byte(`{"error":"encode failed"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}
