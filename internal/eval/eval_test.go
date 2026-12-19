package eval_test

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/eval"
	"github.com/terselogic/quietpulse-runner/internal/model"
)

type evalVector struct {
	Name    string                `json:"name"`
	Now     time.Time             `json:"now"`
	Rule    model.MonitorRule     `json:"rule"`
	State   model.MonitorState    `json:"state"`
	History []model.HistorySample `json:"history"`
	Result  model.CheckResult     `json:"result"`
	Expect  struct {
		Status              model.Status       `json:"status"`
		ConsecutiveFailures int                `json:"consecutive_failures"`
		Transition          model.Transition   `json:"transition"`
		ShouldNotify        bool               `json:"should_notify"`
		NotifyReason        model.NotifyReason `json:"notify_reason"`
		AlertCodes          []string           `json:"alert_codes"`
		InfoCodes           []string           `json:"info_codes"`
		LastSchemaPaths     []string           `json:"last_schema_paths"`
	} `json:"expect"`
}

func TestEvalVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "eval_vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors []evalVector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if len(vectors) != 11 {
		t.Fatalf("expected 11 vectors, got %d", len(vectors))
	}

	for _, tc := range vectors {
		t.Run(tc.Name, func(t *testing.T) {
			d := eval.Evaluate(tc.Now, tc.Rule, tc.State, tc.History, tc.Result)
			if d.NextState.Status != tc.Expect.Status {
				t.Fatalf("status = %s, want %s", d.NextState.Status, tc.Expect.Status)
			}
			if d.NextState.ConsecutiveFailures != tc.Expect.ConsecutiveFailures {
				t.Fatalf("consecutive_failures = %d, want %d", d.NextState.ConsecutiveFailures, tc.Expect.ConsecutiveFailures)
			}
			if d.Transition != tc.Expect.Transition {
				t.Fatalf("transition = %s, want %s", d.Transition, tc.Expect.Transition)
			}
			if d.ShouldNotify != tc.Expect.ShouldNotify {
				t.Fatalf("should_notify = %t, want %t", d.ShouldNotify, tc.Expect.ShouldNotify)
			}
			if d.NotifyReason != tc.Expect.NotifyReason {
				t.Fatalf("notify_reason = %s, want %s", d.NotifyReason, tc.Expect.NotifyReason)
			}

			alertCodes := []string{}
			infoCodes := []string{}
			for _, f := range d.Findings {
				switch f.Severity {
				case model.SeverityAlert:
					alertCodes = append(alertCodes, f.Code)
				case model.SeverityInfo:
					infoCodes = append(infoCodes, f.Code)
				}
			}
			slices.Sort(alertCodes)
			slices.Sort(infoCodes)
			wantAlerts := slices.Clone(tc.Expect.AlertCodes)
			wantInfos := slices.Clone(tc.Expect.InfoCodes)
			slices.Sort(wantAlerts)
			slices.Sort(wantInfos)
			if !slices.Equal(alertCodes, wantAlerts) {
				t.Fatalf("alert_codes = %v, want %v", alertCodes, wantAlerts)
			}
			if !slices.Equal(infoCodes, wantInfos) {
				t.Fatalf("info_codes = %v, want %v", infoCodes, wantInfos)
			}

			schemaPaths := make([]string, 0, len(d.NextState.LastSchema))
			for _, sf := range d.NextState.LastSchema {
				schemaPaths = append(schemaPaths, sf.Path)
			}
			slices.Sort(schemaPaths)
			wantPaths := slices.Clone(tc.Expect.LastSchemaPaths)
			slices.Sort(wantPaths)
			if !slices.Equal(schemaPaths, wantPaths) {
				t.Fatalf("last_schema_paths = %v, want %v", schemaPaths, wantPaths)
			}
		})
	}
}

func TestEvaluateEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ptr64 := func(v int64) *int64 { return &v }
	ptrF := func(v float64) *float64 { return &v }

	t.Run("median_zero_skips_pct_checks", func(t *testing.T) {
		history := make([]model.HistorySample, 5)
		for i := range history {
			history[i] = model.HistorySample{CheckedAt: now.Add(-time.Duration(i+1) * time.Hour), RowCount: ptr64(0)}
		}
		rule := model.MonitorRule{DropPctThreshold: ptrF(50), SpikePctThreshold: ptrF(50)}
		res := model.CheckResult{Reachable: true, RowCount: ptr64(100), Schema: []model.SchemaField{}}
		d := eval.Evaluate(now, rule, model.MonitorState{}, history, res)
		if len(d.Findings) != 0 {
			t.Fatalf("expected 0 findings when median==0, got %+v", d.Findings)
		}
	})

	t.Run("odd_median_and_defaults", func(t *testing.T) {
		// Window clamped to 7 days; default BaselineMinSamples=5; default ConsecutiveFailures=2.
		history := []model.HistorySample{
			{CheckedAt: now.Add(-8 * 24 * time.Hour), RowCount: ptr64(9999)}, // excluded by clamped 7d window
			{CheckedAt: now.Add(-1 * time.Hour), RowCount: ptr64(10)},
			{CheckedAt: now.Add(-2 * time.Hour), RowCount: ptr64(20)},
			{CheckedAt: now.Add(-3 * time.Hour), RowCount: ptr64(100)},
			{CheckedAt: now.Add(-4 * time.Hour), RowCount: ptr64(200)},
			{CheckedAt: now.Add(-5 * time.Hour), RowCount: ptr64(300)},
			{CheckedAt: now, RowCount: ptr64(9999)}, // excluded: CheckedAt == now is not Before(now)
		}
		rule := model.MonitorRule{BaselineWindowDays: 2, DropPctThreshold: ptrF(50)}
		// Odd sorted samples inside 7d: [10, 20, 100, 200, 300] -> median = 100. row_count=40 -> 60% drop.
		res := model.CheckResult{Reachable: true, RowCount: ptr64(40), Schema: []model.SchemaField{}}
		d := eval.Evaluate(now, rule, model.MonitorState{}, history, res)
		if len(d.Findings) != 1 || d.Findings[0].Code != "volume_drop" {
			t.Fatalf("expected volume_drop, got %+v", d.Findings)
		}
		if d.NextState.Status != model.StatusOK || d.NextState.ConsecutiveFailures != 1 {
			t.Fatalf("expected default N=2 first failure to remain ok with failures=1, got %+v", d.NextState)
		}
	})

	t.Run("schema_alert_second_failure_opens_and_immutability", func(t *testing.T) {
		origSchema := []model.SchemaField{
			{Path: "z_col", Type: "text", Nullable: false},
			{Path: "a_col", Type: "integer", Nullable: false},
		}
		origAlertAt := now.Add(-2 * time.Hour)
		state := model.MonitorState{
			Status:              model.StatusOK,
			ConsecutiveFailures: 0,
			LastAlertAt:         &origAlertAt,
			LastSchema:          origSchema,
		}
		rule := model.MonitorRule{ConsecutiveFailures: 2, CooldownSec: -5}
		drifted := model.CheckResult{
			Reachable: true,
			Schema:    []model.SchemaField{{Path: "a_col", Type: "bigint", Nullable: false}},
		}

		d1 := eval.Evaluate(now, rule, state, nil, drifted)
		if d1.ShouldNotify || d1.NextState.Status != model.StatusOK || d1.NextState.ConsecutiveFailures != 1 {
			t.Fatalf("unexpected d1: %+v", d1)
		}
		// Verify caller state.LastSchema order and values were not mutated.
		if state.LastSchema[0].Path != "z_col" || state.LastSchema[1].Path != "a_col" {
			t.Fatalf("caller state.LastSchema was mutated: %+v", state.LastSchema)
		}

		d2 := eval.Evaluate(now.Add(time.Minute), rule, d1.NextState, nil, drifted)
		if !d2.ShouldNotify || d2.NotifyReason != model.NotifyOpened || d2.NextState.Status != model.StatusAlert || d2.NextState.ConsecutiveFailures != 2 {
			t.Fatalf("unexpected d2: %+v", d2)
		}
		if state.LastAlertAt.Equal(*d2.NextState.LastAlertAt) {
			t.Fatalf("caller state.LastAlertAt should remain unchanged")
		}
	})

	t.Run("unreachable_and_missing_freshness", func(t *testing.T) {
		maxAge := int64(60)
		d1 := eval.Evaluate(now, model.MonitorRule{ConsecutiveFailures: 1}, model.MonitorState{}, nil, model.CheckResult{Reachable: false})
		if len(d1.Findings) != 1 || d1.Findings[0].Code != "unreachable" {
			t.Fatalf("expected unreachable, got %+v", d1.Findings)
		}
		d2 := eval.Evaluate(now, model.MonitorRule{MaxAgeSec: &maxAge, ConsecutiveFailures: 1}, model.MonitorState{}, nil, model.CheckResult{Reachable: true})
		if len(d2.Findings) != 1 || d2.Findings[0].Code != "missing_freshness" {
			t.Fatalf("expected missing_freshness, got %+v", d2.Findings)
		}
	})

	t.Run("no_duration_or_median_overflow", func(t *testing.T) {
		huge := int64(math.MaxInt64)
		fresh := now.Add(-10 * time.Second)
		d1 := eval.Evaluate(now, model.MonitorRule{MaxAgeSec: &huge, ConsecutiveFailures: 1}, model.MonitorState{}, nil, model.CheckResult{Reachable: true, FreshnessAt: &fresh})
		if len(d1.Findings) != 0 {
			t.Fatalf("huge max_age_sec should not falsely trigger stale: %+v", d1.Findings)
		}
		lastAlert := now.Add(-10 * time.Second)
		d2 := eval.Evaluate(now, model.MonitorRule{CooldownSec: huge, ConsecutiveFailures: 1}, model.MonitorState{Status: model.StatusAlert, ConsecutiveFailures: 1, LastAlertAt: &lastAlert}, nil, model.CheckResult{Reachable: false})
		if d2.ShouldNotify {
			t.Fatalf("huge cooldown_sec should suppress repeat notification: %+v", d2)
		}
		a, b := int64(math.MaxInt64-10), int64(math.MaxInt64-2)
		hist := []model.HistorySample{{CheckedAt: now.Add(-time.Hour), RowCount: &a}, {CheckedAt: now.Add(-2 * time.Hour), RowCount: &b}}
		d3 := eval.Evaluate(now, model.MonitorRule{BaselineMinSamples: 2, DropPctThreshold: ptrF(50), ConsecutiveFailures: 1}, model.MonitorState{}, hist, model.CheckResult{Reachable: true, RowCount: ptr64(10)})
		if len(d3.Findings) != 1 || d3.Findings[0].Code != "volume_drop" {
			t.Fatalf("large int64 even median should detect volume_drop without wrap: %+v", d3.Findings)
		}
		// >292.3 years saturation check (year 0001 vs 2026) and SchemaTruncated skip check.
		ancient := time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
		huge1000y := int64(1000 * 365 * 86400)
		d4 := eval.Evaluate(now, model.MonitorRule{MaxAgeSec: &huge1000y, ConsecutiveFailures: 1}, model.MonitorState{}, nil, model.CheckResult{Reachable: true, FreshnessAt: &ancient})
		if len(d4.Findings) != 1 || d4.Findings[0].Code != "stale" {
			t.Fatalf("ancient freshness should exceed 1000y max_age_sec: %+v", d4.Findings)
		}
		prevSchema := []model.SchemaField{{Path: "id", Type: "number"}}
		d5 := eval.Evaluate(now, model.MonitorRule{ConsecutiveFailures: 1}, model.MonitorState{Status: model.StatusOK, LastSchema: prevSchema}, nil, model.CheckResult{Reachable: true, SchemaTruncated: true, Schema: []model.SchemaField{{Path: "a", Type: "string"}}})
		if len(d5.Findings) != 1 || d5.Findings[0].Severity != model.SeverityInfo || d5.Findings[0].Code != "schema_truncated" || len(d5.NextState.LastSchema) != 1 || d5.NextState.LastSchema[0].Path != "id" {
			t.Fatalf("truncated schema should emit info schema_truncated and keep baseline: %+v", d5)
		}
		// While already in alert, SchemaTruncated must NOT falsely recover to ok.
		d6 := eval.Evaluate(now, model.MonitorRule{ConsecutiveFailures: 1}, model.MonitorState{Status: model.StatusAlert, ConsecutiveFailures: 2, LastSchema: prevSchema}, nil, model.CheckResult{Reachable: true, SchemaTruncated: true, Schema: []model.SchemaField{{Path: "a", Type: "string"}}})
		if d6.NextState.Status != model.StatusAlert || d6.ShouldNotify || d6.Transition != model.TransitionNone {
			t.Fatalf("truncated schema during alert must not auto-recover: %+v", d6)
		}
	})
}
