package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
	"github.com/terselogic/quietpulse-runner/internal/notify"
	"github.com/terselogic/quietpulse-runner/internal/state"
)

func TestServeHandler(t *testing.T) {
	const token = "test-secret-token"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":1},{"id":2}],"updated_at":"2026-12-19T12:00:00Z"}`))
	}))
	defer upstream.Close()

	hAllow := newServeHandler(token, true)
	hDeny := newServeHandler(token, false)

	t.Run("healthz_unauthenticated", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		hDeny.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
			t.Fatalf("healthz = %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("auth_401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/check/httpjson", strings.NewReader(`{}`))
		req.Header.Set("X-Runner-Token", "wrong")
		rec := httptest.NewRecorder()
		hAllow.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("httpjson_allow_private", func(t *testing.T) {
		body := `{"monitor_id":"m1","config":{"url":"` + upstream.URL + `","count_path":"items","freshness_path":"updated_at","allow_private_ips":true}}`
		req := httptest.NewRequest(http.MethodPost, "/v1/check/httpjson", strings.NewReader(body))
		req.Header.Set("X-Runner-Token", token)
		rec := httptest.NewRecorder()
		hAllow.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
		var res model.CheckResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !res.Reachable || res.RowCount == nil || *res.RowCount != 2 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("ssrf_cap_denies_client_allow_private_ips", func(t *testing.T) {
		body := `{"monitor_id":"m1","config":{"url":"` + upstream.URL + `","allow_private_ips":true}}`
		req := httptest.NewRequest(http.MethodPost, "/v1/check/httpjson", strings.NewReader(body))
		req.Header.Set("X-Runner-Token", token)
		rec := httptest.NewRecorder()
		hDeny.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		var res model.CheckResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if res.Reachable || res.Error == nil || *res.Error != "blocked address" {
			t.Fatalf("expected blocked address when server allowPrivate=false, got %+v", res)
		}
	})

	t.Run("batch_check", func(t *testing.T) {
		body := `{"items":[
			{"monitor_id":"a","source_type":"httpjson","httpjson":{"url":"` + upstream.URL + `","count_path":"items","allow_private_ips":true}},
			{"monitor_id":"b","source_type":"httpjson","httpjson":{"url":"` + upstream.URL + `","count_path":"items","allow_private_ips":true}}
		]}`
		req := httptest.NewRequest(http.MethodPost, "/v1/check/batch", strings.NewReader(body))
		req.Header.Set("X-Runner-Token", token)
		rec := httptest.NewRecorder()
		hAllow.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("batch status = %d body=%s", rec.Code, rec.Body.String())
		}
		var out struct {
			Results []model.CheckResult `json:"results"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Results) != 2 {
			t.Fatalf("unexpected batch response: %v %s", err, rec.Body.String())
		}
		if out.Results[0].MonitorID != "a" || out.Results[1].MonitorID != "b" || !out.Results[0].Reachable || !out.Results[1].Reachable {
			t.Fatalf("unexpected batch results: %+v", out.Results)
		}
	})

	t.Run("max_body_413", func(t *testing.T) {
		oversize := `{"monitor_id":"` + strings.Repeat("a", (2<<20)+1024) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/check/httpjson", strings.NewReader(oversize))
		req.Header.Set("X-Runner-Token", token)
		rec := httptest.NewRecorder()
		hAllow.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d", rec.Code)
		}
	})
}

func TestCheckCLIFlowN2AndAtomicState(t *testing.T) {
	var webhookHits atomic.Int32
	var lastPayload notify.Payload
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		_ = json.NewDecoder(r.Body).Decode(&lastPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	// Target returns stale timestamp so every run produces a "stale" alert finding.
	staleTime := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":1}],"updated_at":"` + staleTime + `"}`))
	}))
	defer targetSrv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	statePath := filepath.Join(dir, "state.json")

	maxAge := int64(60)
	cfg := checkConfig{
		Monitors: []monitorConfig{{
			ID:          "m1",
			Name:        "Orders API",
			checkTarget: checkTarget{SourceType: model.SourceHTTPJSON, HTTPJSON: &model.HTTPJSONConfig{URL: targetSrv.URL, CountPath: "items", FreshnessPath: "updated_at", AllowPrivateIPs: true}},
			Rule:        model.MonitorRule{MaxAgeSec: &maxAge, ConsecutiveFailures: 2, CooldownSec: 3600},
			ChannelIDs:  []string{"wh1"},
		}},
		Channels: []notify.Channel{{
			ID:              "wh1",
			Name:            "Ops Webhook",
			Kind:            notify.ChannelWebhook,
			WebhookURL:      webhookSrv.URL,
			AllowPrivateIPs: true,
		}},
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	// Run 1: 1st failure -> no notification, consecutive_failures=1, status=ok.
	var out1 bytes.Buffer
	if err := runCheck(context.Background(), cfgPath, statePath, true, &out1); err != nil {
		t.Fatalf("run 1 failed: %v", err)
	}
	if webhookHits.Load() != 0 {
		t.Fatalf("expected 0 webhook hits on run 1, got %d", webhookHits.Load())
	}
	st1, err := state.Load(statePath)
	if err != nil {
		t.Fatalf("load state 1: %v", err)
	}
	if st1.States["m1"].Status != model.StatusOK || st1.States["m1"].ConsecutiveFailures != 1 {
		t.Fatalf("unexpected state after run 1: %+v", st1.States["m1"])
	}

	// Run 2: 2nd failure (N=2) -> opens alert and fires webhook notification!
	var out2 bytes.Buffer
	if err := runCheck(context.Background(), cfgPath, statePath, true, &out2); err != nil {
		t.Fatalf("run 2 failed: %v", err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 1 webhook hit on run 2, got %d", webhookHits.Load())
	}
	if lastPayload.MonitorID != "m1" || lastPayload.Reason != model.NotifyOpened || lastPayload.Status != model.StatusAlert {
		t.Fatalf("unexpected webhook payload: %+v", lastPayload)
	}
	st2, err := state.Load(statePath)
	if err != nil {
		t.Fatalf("load state 2: %v", err)
	}
	if st2.States["m1"].Status != model.StatusAlert || st2.States["m1"].ConsecutiveFailures != 2 || len(st2.History["m1"]) != 2 {
		t.Fatalf("unexpected state after run 2: %+v history=%d", st2.States["m1"], len(st2.History["m1"]))
	}

	var summaries []checkSummary
	if err := json.Unmarshal(out2.Bytes(), &summaries); err != nil || len(summaries) != 1 || !summaries[0].ShouldNotify {
		t.Fatalf("unexpected summary stdout: err=%v body=%s", err, out2.String())
	}
}
