package model

import (
	"slices"
	"strings"
	"time"
)

// SourceType identifies the monitor check backend.
type SourceType string

const (
	SourcePostgres SourceType = "postgres"
	SourceHTTPJSON SourceType = "httpjson"
)

// SignalKind classifies a monitoring evaluation signal.
type SignalKind string

const (
	SignalFreshness   SignalKind = "freshness"
	SignalVolume      SignalKind = "volume"
	SignalSchemaDrift SignalKind = "schema_drift"
)

// Severity indicates the urgency of a Finding.
type Severity string

const (
	SeverityAlert Severity = "alert"
	SeverityInfo  Severity = "info"
)

// Status represents the monitor's current health state.
type Status string

const (
	StatusOK    Status = "ok"
	StatusAlert Status = "alert"
)

// Transition describes the state change produced by an evaluation.
type Transition string

const (
	TransitionNone        Transition = "none"
	TransitionOKToAlert   Transition = "ok_to_alert"
	TransitionAlertToOK   Transition = "alert_to_ok"
	TransitionAlertRepeat Transition = "alert_repeat"
)

// NotifyReason explains why a notification should or should not be sent.
type NotifyReason string

const (
	NotifyNone      NotifyReason = "none"
	NotifyOpened    NotifyReason = "opened"
	NotifyRecovered NotifyReason = "recovered"
	NotifyCooldown  NotifyReason = "cooldown_elapsed"
)

// SchemaField describes a column or JSON field path observed during a check.
type SchemaField struct {
	Path     string `json:"path"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
}

// CheckResult is the normalized output of a postgres or httpjson check.
type CheckResult struct {
	MonitorID       string        `json:"monitor_id"`
	SourceType      SourceType    `json:"source_type"`
	CheckedAt       time.Time     `json:"checked_at"`
	DurationMs      int64         `json:"duration_ms"`
	Reachable       bool          `json:"reachable"`
	HTTPStatus      int           `json:"http_status,omitempty"`
	RowCount        *int64        `json:"row_count"`
	RowCountExact   bool          `json:"row_count_exact"`
	FreshnessAt     *time.Time    `json:"freshness_at"`
	Schema          []SchemaField `json:"schema"`
	SchemaTruncated bool          `json:"schema_truncated,omitempty"`
	Error           *string       `json:"error"`
}

// HistorySample represents a historical row count sample for baseline computation.
type HistorySample struct {
	CheckedAt time.Time `json:"checked_at"`
	RowCount  *int64    `json:"row_count"`
}

// MonitorRule configures evaluation thresholds and alert behavior.
type MonitorRule struct {
	MaxAgeSec           *int64   `json:"max_age_sec"`
	MinRows             *int64   `json:"min_rows"`
	BaselineWindowDays  int      `json:"baseline_window_days"`
	BaselineMinSamples  int      `json:"baseline_min_samples"`
	DropPctThreshold    *float64 `json:"drop_pct_threshold"`
	SpikePctThreshold   *float64 `json:"spike_pct_threshold"`
	ConsecutiveFailures int      `json:"consecutive_failures"`
	CooldownSec         int64    `json:"cooldown_sec"`
}

// Finding records a single signal violation or informational schema change.
type Finding struct {
	Signal   SignalKind `json:"signal"`
	Severity Severity   `json:"severity"`
	Code     string     `json:"code"`
	Message  string     `json:"message"`
}

// MonitorState tracks persisted monitor health across check runs.
type MonitorState struct {
	Status              Status        `json:"status"`
	ConsecutiveFailures int           `json:"consecutive_failures"`
	LastAlertAt         *time.Time    `json:"last_alert_at"`
	LastSchema          []SchemaField `json:"last_schema"`
}

// EvalDecision is the deterministic result of evaluating a CheckResult.
type EvalDecision struct {
	NextState    MonitorState `json:"next_state"`
	Findings     []Finding    `json:"findings"`
	Transition   Transition   `json:"transition"`
	ShouldNotify bool         `json:"should_notify"`
	NotifyReason NotifyReason `json:"notify_reason"`
}

// PostgresConfig configures a read-only PostgreSQL table health check.
type PostgresConfig struct {
	DSN             string `json:"dsn"`
	Schema          string `json:"schema"`
	Table           string `json:"table"`
	TimestampCol    string `json:"timestamp_col"`
	ExactCount      bool   `json:"exact_count"`
	TimeoutSec      int    `json:"timeout_sec"`
	AllowPrivateIPs bool   `json:"allow_private_ips"`
}

// HTTPJSONConfig configures an HTTP JSON endpoint health check.
type HTTPJSONConfig struct {
	URL             string            `json:"url"`
	Headers         map[string]string `json:"headers,omitempty"`
	BearerToken     string            `json:"bearer_token,omitempty"`
	CountPath       string            `json:"count_path"`
	FreshnessPath   string            `json:"freshness_path"`
	MaxDepth        int               `json:"max_depth"`
	TimeoutSec      int               `json:"timeout_sec"`
	MaxBytes        int64             `json:"max_bytes"`
	AllowPrivateIPs bool              `json:"allow_private_ips"`
}

// SortSchema sorts fields deterministically in ASCII ascending order by Path.
func SortSchema(fields []SchemaField) {
	slices.SortStableFunc(fields, func(a, b SchemaField) int {
		return strings.Compare(a.Path, b.Path)
	})
}

// ReadonlyRoleSQL returns a PostgreSQL SQL template creating a least-privilege read-only role.
func ReadonlyRoleSQL(role, password, schema string) string {
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
	}
	identOr := func(v, def string) string {
		v = clean(strings.TrimSpace(v))
		if v == "" || len(v) > 63 {
			v = def
		}
		return `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
	}
	qr, qs := identOr(role, "quietpulse_ro"), identOr(schema, "public")
	pw := strings.ReplaceAll(clean(password), "'", "''")
	note := "-- Run as database owner/superuser; replace <database> before executing."
	if pw == "" {
		pw = "<STRONG_PASSWORD>"
		note = "-- Run as database owner/superuser; replace <STRONG_PASSWORD> and <database> before executing."
	}
	return note + "\n" +
		"CREATE ROLE " + qr + " WITH LOGIN PASSWORD '" + pw + "';\n" +
		`GRANT CONNECT ON DATABASE "<database>" TO ` + qr + ";\n" +
		"GRANT USAGE ON SCHEMA " + qs + " TO " + qr + ";\n" +
		"GRANT SELECT ON ALL TABLES IN SCHEMA " + qs + " TO " + qr + ";\n" +
		"ALTER DEFAULT PRIVILEGES IN SCHEMA " + qs + " GRANT SELECT ON TABLES TO " + qr + ";"
}
