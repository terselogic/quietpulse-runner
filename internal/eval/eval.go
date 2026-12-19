package eval

import (
	"fmt"
	"slices"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
)

func elapsedSec(now, t time.Time) (int64, bool) {
	sec := now.Unix() - t.Unix()
	if now.Nanosecond() < t.Nanosecond() {
		sec--
	}
	return sec, sec > 0
}

// Evaluate deterministically assesses a CheckResult against rule, prior state, and history.
func Evaluate(now time.Time, rule model.MonitorRule, state model.MonitorState, history []model.HistorySample, result model.CheckResult) model.EvalDecision {
	now = now.UTC()
	windowDays, minSamples, failThresh, cooldownSec := normalizeRule(rule)
	prevStatus := state.Status
	if prevStatus == "" {
		prevStatus = model.StatusOK
	}

	findings := make([]model.Finding, 0)
	add := func(sig model.SignalKind, sev model.Severity, code, msg string) {
		findings = append(findings, model.Finding{Signal: sig, Severity: sev, Code: code, Message: msg})
	}
	if !result.Reachable {
		if result.HTTPStatus >= 400 {
			add(model.SignalFreshness, model.SeverityAlert, "http_error", fmt.Sprintf("endpoint returned HTTP %d", result.HTTPStatus))
		} else {
			add(model.SignalFreshness, model.SeverityAlert, "unreachable", "target is unreachable")
		}
	} else {
		if rule.MaxAgeSec != nil && *rule.MaxAgeSec > 0 {
			if result.FreshnessAt == nil {
				add(model.SignalFreshness, model.SeverityAlert, "missing_freshness", "freshness timestamp is missing")
			} else if ageSec, _ := elapsedSec(now, *result.FreshnessAt); ageSec > *rule.MaxAgeSec {
				add(model.SignalFreshness, model.SeverityAlert, "stale", fmt.Sprintf("data age %ds exceeds max_age_sec %ds", ageSec, *rule.MaxAgeSec))
			}
		}
		if result.RowCount != nil {
			findings = append(findings, evalVolume(now, rule, history, *result.RowCount, windowDays, minSamples)...)
		}
		if result.SchemaTruncated {
			add(model.SignalSchemaDrift, model.SeverityInfo, "schema_truncated", "schema exceeded max fields; drift check skipped")
		} else if len(result.Schema) > 0 && len(state.LastSchema) > 0 {
			findings = append(findings, evalSchemaDrift(state.LastSchema, result.Schema)...)
		}
	}

	hasAlert, hasSchemaAlert := false, false
	for _, f := range findings {
		if f.Severity == model.SeverityAlert {
			hasAlert = true
			hasSchemaAlert = hasSchemaAlert || f.Signal == model.SignalSchemaDrift
		}
	}

	nextSchema := []model.SchemaField{}
	if result.Reachable && !result.SchemaTruncated && len(result.Schema) > 0 && !hasSchemaAlert {
		nextSchema = slices.Clone(result.Schema)
	} else if len(state.LastSchema) > 0 {
		nextSchema = slices.Clone(state.LastSchema)
	}
	model.SortSchema(nextSchema)

	var lastAlertAt *time.Time
	if state.LastAlertAt != nil {
		t := state.LastAlertAt.UTC()
		lastAlertAt = &t
	}

	nextState := model.MonitorState{Status: prevStatus, LastAlertAt: lastAlertAt, LastSchema: nextSchema}
	transition, shouldNotify, reason := model.TransitionNone, false, model.NotifyNone
	if hasAlert {
		nextState.ConsecutiveFailures = state.ConsecutiveFailures + 1
		if prevStatus == model.StatusOK && nextState.ConsecutiveFailures >= failThresh {
			nextState.Status, transition, shouldNotify, reason = model.StatusAlert, model.TransitionOKToAlert, true, model.NotifyOpened
			t := now
			nextState.LastAlertAt = &t
		} else if prevStatus == model.StatusAlert && cooldownSec > 0 && (lastAlertAt == nil || func() bool { s, _ := elapsedSec(now, *lastAlertAt); return s >= cooldownSec }()) {
			transition, shouldNotify, reason = model.TransitionAlertRepeat, true, model.NotifyCooldown
			t := now
			nextState.LastAlertAt = &t
		}
	} else if prevStatus == model.StatusAlert && result.SchemaTruncated {
		nextState.Status = model.StatusAlert
		nextState.ConsecutiveFailures = state.ConsecutiveFailures
	} else {
		nextState.Status = model.StatusOK
		if prevStatus == model.StatusAlert {
			transition, shouldNotify, reason = model.TransitionAlertToOK, true, model.NotifyRecovered
		}
	}
	return model.EvalDecision{NextState: nextState, Findings: findings, Transition: transition, ShouldNotify: shouldNotify, NotifyReason: reason}
}

func normalizeRule(r model.MonitorRule) (int, int, int, int64) {
	w, m, f := r.BaselineWindowDays, r.BaselineMinSamples, r.ConsecutiveFailures
	if w <= 0 {
		w = 14
	}
	if m <= 0 {
		m = 5
	}
	if f < 1 {
		f = 2
	}
	return min(max(w, 7), 28), m, f, max(r.CooldownSec, 0)
}

func evalVolume(now time.Time, rule model.MonitorRule, history []model.HistorySample, rowCount int64, windowDays, minSamples int) []model.Finding {
	var out []model.Finding
	if rule.MinRows != nil && rowCount < *rule.MinRows {
		out = append(out, model.Finding{Signal: model.SignalVolume, Severity: model.SeverityAlert, Code: "below_min_rows", Message: fmt.Sprintf("row_count %d < min_rows %d", rowCount, *rule.MinRows)})
	}
	windowStart := now.Add(-time.Duration(windowDays) * 24 * time.Hour)
	var samples []int64
	for _, s := range history {
		if s.RowCount != nil && !s.CheckedAt.Before(windowStart) && s.CheckedAt.Before(now) {
			samples = append(samples, *s.RowCount)
		}
	}
	if len(samples) < minSamples {
		return out
	}
	slices.Sort(samples)
	n := len(samples)
	median := float64(samples[n/2])
	if n%2 == 0 {
		median = (float64(samples[n/2-1]) + float64(samples[n/2])) / 2.0
	}
	if median <= 0 {
		return out
	}
	if rule.DropPctThreshold != nil && *rule.DropPctThreshold > 0 && (median-float64(rowCount))/median*100 >= *rule.DropPctThreshold {
		out = append(out, model.Finding{Signal: model.SignalVolume, Severity: model.SeverityAlert, Code: "volume_drop", Message: fmt.Sprintf("row_count %d dropped below median %.1f", rowCount, median)})
	}
	if rule.SpikePctThreshold != nil && *rule.SpikePctThreshold > 0 && (float64(rowCount)-median)/median*100 >= *rule.SpikePctThreshold {
		out = append(out, model.Finding{Signal: model.SignalVolume, Severity: model.SeverityAlert, Code: "volume_spike", Message: fmt.Sprintf("row_count %d spiked above median %.1f", rowCount, median)})
	}
	return out
}

func evalSchemaDrift(prev, curr []model.SchemaField) []model.Finding {
	prevMap, currMap := make(map[string]model.SchemaField, len(prev)), make(map[string]model.SchemaField, len(curr))
	paths := make([]string, 0, len(prev)+len(curr))
	for _, f := range prev {
		prevMap[f.Path], paths = f, append(paths, f.Path)
	}
	for _, f := range curr {
		currMap[f.Path], paths = f, append(paths, f.Path)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)

	var out []model.Finding
	add := func(sev model.Severity, code, msg string) {
		out = append(out, model.Finding{Signal: model.SignalSchemaDrift, Severity: sev, Code: code, Message: msg})
	}
	for _, p := range paths {
		pf, hasP := prevMap[p]
		cf, hasC := currMap[p]
		switch {
		case hasP && !hasC:
			add(model.SeverityAlert, "field_removed", fmt.Sprintf("field %q removed", p))
		case !hasP && hasC:
			add(model.SeverityInfo, "field_added", fmt.Sprintf("field %q added", p))
		default:
			if pf.Type != cf.Type {
				add(model.SeverityAlert, "type_changed", fmt.Sprintf("field %q type changed %s -> %s", p, pf.Type, cf.Type))
			}
			if pf.Nullable != cf.Nullable {
				add(model.SeverityAlert, "nullability_changed", fmt.Sprintf("field %q nullable changed %t -> %t", p, pf.Nullable, cf.Nullable))
			}
		}
	}
	return out
}
