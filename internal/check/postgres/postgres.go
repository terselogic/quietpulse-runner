package postgres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/terselogic/quietpulse-runner/internal/model"
	"github.com/terselogic/quietpulse-runner/internal/netguard"
)

const defaultTimeoutSec, maxTimeoutSec, maxProtocolMsgBytes = 10, 10, 1 << 20

var allowedDSNKeys = []string{
	"host", "port", "user", "password", "dbname", "sslmode",
	"connect_timeout", "application_name", "target_session_attrs", "channel_binding",
}

// Check runs a read-only PostgreSQL table check for schema, row count, and freshness.
func Check(ctx context.Context, monitorID string, cfg model.PostgresConfig) model.CheckResult {
	start := time.Now()
	schemaName := cfg.Schema
	if schemaName == "" {
		schemaName = "public"
	}
	timeoutSec := cfg.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeoutSec
	}
	timeout := time.Duration(min(timeoutSec, maxTimeoutSec)) * time.Second

	res := model.CheckResult{
		MonitorID: monitorID, SourceType: model.SourcePostgres,
		CheckedAt: start.UTC(), Schema: []model.SchemaField{},
	}
	fail := func(msg string) model.CheckResult {
		res.DurationMs = time.Since(start).Milliseconds()
		res.Error = &msg
		return res
	}

	for _, id := range []struct {
		name, val string
		optional  bool
	}{{"schema", schemaName, false}, {"table", cfg.Table, false}, {"timestamp_col", cfg.TimestampCol, true}} {
		if err := validateIdent(id.val, id.optional); err != nil {
			return fail("invalid postgres identifier: " + id.name)
		}
	}

	pgCfg, err := buildConnConfig(cfg, timeout)
	if err != nil {
		if errors.Is(err, netguard.ErrBlockedAddress) {
			return fail("blocked postgres address")
		}
		return fail("invalid postgres dsn")
	}

	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := pgx.ConnectConfig(qCtx, pgCfg)
	if err != nil {
		return fail(classifyErr("postgres connect", err))
	}
	defer func() {
		c, cf := context.WithTimeout(context.Background(), 2*time.Second)
		defer cf()
		_ = conn.Close(c)
	}()

	schema, err := querySchema(qCtx, conn, schemaName, cfg.Table)
	if err != nil {
		return fail(classifyErr("schema query", err))
	}
	if len(schema) == 0 {
		return fail("table not found")
	}
	rowCount, exact, err := queryRowCount(qCtx, conn, schemaName, cfg.Table, cfg.ExactCount)
	if err != nil {
		return fail(classifyErr("row count query", err))
	}
	var freshnessAt *time.Time
	if cfg.TimestampCol != "" {
		if freshnessAt, err = queryFreshness(qCtx, conn, schemaName, cfg.Table, cfg.TimestampCol); err != nil {
			return fail(classifyErr("freshness query", err))
		}
	}

	res.Reachable, res.Schema = true, schema
	res.RowCount, res.RowCountExact, res.FreshnessAt = rowCount, exact, freshnessAt
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func validateIdent(s string, allowEmpty bool) error {
	if s == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("empty")
	}
	if len(s) > 63 {
		return errors.New("too long")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return errors.New("control char")
		}
	}
	return nil
}

func buildConnConfig(cfg model.PostgresConfig, timeout time.Duration) (*pgx.ConnConfig, error) {
	if strings.TrimSpace(cfg.DSN) == "" {
		return nil, errors.New("empty dsn")
	}
	pgCfg, err := pgx.ParseConfigWithOptions(cfg.DSN, pgx.ParseConfigOptions{
		ParseConfigOptions: pgconn.ParseConfigOptions{ConnStringAllowedKeys: allowedDSNKeys},
	})
	if err != nil {
		return nil, errors.New("invalid dsn")
	}
	opts := netguard.Options{AllowPrivateIPs: cfg.AllowPrivateIPs}
	if !cfg.AllowPrivateIPs {
		if err := validateHostEntry(pgCfg.Host); err != nil {
			return nil, err
		}
		for _, fb := range pgCfg.Fallbacks {
			if err := validateHostEntry(fb.Host); err != nil {
				return nil, err
			}
		}
		pgCfg.LookupFunc = guardedLookup
	}
	cleanParams := map[string]string{
		"default_transaction_read_only": "on",
		"statement_timeout":             "9000",
		"lock_timeout":                  "2000",
		"TimeZone":                      "UTC",
	}
	if app, ok := pgCfg.RuntimeParams["application_name"]; ok {
		cleanParams["application_name"] = app
	}
	pgCfg.RuntimeParams = cleanParams
	pgCfg.MaxProtocolMessageBodyLen = maxProtocolMsgBytes
	pgCfg.ConnectTimeout = timeout
	pgCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	pgCfg.DialFunc = netguard.NewDialContext(&net.Dialer{Timeout: timeout}, opts)
	return pgCfg, nil
}

func guardedLookup(ctx context.Context, host string) ([]string, error) {
	if netguard.IsBlockedHost(host) {
		return nil, fmt.Errorf("%w: blocked host", netguard.ErrBlockedAddress)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no resolved addresses", netguard.ErrBlockedAddress)
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if netguard.IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: resolved to blocked ip", netguard.ErrBlockedAddress)
		}
		out = append(out, ip.String())
	}
	return out, nil
}

func validateHostEntry(host string) error {
	if host == "" || strings.HasPrefix(host, "/") || netguard.IsBlockedHost(host) {
		return fmt.Errorf("%w: blocked host", netguard.ErrBlockedAddress)
	}
	if ip, err := netip.ParseAddr(host); err == nil && netguard.IsBlockedIP(ip) {
		return fmt.Errorf("%w: blocked ip", netguard.ErrBlockedAddress)
	}
	return nil
}

func querySchema(ctx context.Context, conn *pgx.Conn, schemaName, table string) ([]model.SchemaField, error) {
	rows, err := conn.Query(ctx,
		`SELECT column_name, lower(data_type), is_nullable FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 ORDER BY column_name LIMIT 2001`,
		schemaName, table,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	schema := []model.SchemaField{}
	for rows.Next() {
		var colName, dataType, isNullable string
		if err := rows.Scan(&colName, &dataType, &isNullable); err != nil {
			return nil, err
		}
		schema = append(schema, model.SchemaField{Path: colName, Type: dataType, Nullable: strings.EqualFold(isNullable, "YES")})
		if len(schema) > 2000 {
			return nil, errors.New("too many columns")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	model.SortSchema(schema)
	return schema, nil
}

func queryRowCount(ctx context.Context, conn *pgx.Conn, schemaName, table string, exact bool) (*int64, bool, error) {
	var count int64
	if !exact {
		var rc *int64
		err := conn.QueryRow(ctx,
			`SELECT CASE
				WHEN s.n_live_tup IS NOT NULL AND s.n_live_tup > 0 THEN s.n_live_tup::bigint
				WHEN c.relkind = 'p' THEN COALESCE((
					SELECT CASE
						WHEN COUNT(*) > 0 AND COUNT(*) FILTER (WHERE lc.reltuples < 0 OR lc.reltuples >= 9e18::real) = 0 AND SUM(lc.reltuples::numeric) < 9e18 THEN SUM(lc.reltuples::numeric)::bigint
						ELSE NULL
					END
					FROM pg_partition_tree(c.oid) pt
					JOIN pg_class lc ON lc.oid = pt.relid
					WHERE pt.isleaf
				), CASE WHEN c.reltuples >= 0 AND c.reltuples < 9e18::real THEN c.reltuples::bigint ELSE NULL END)
				WHEN c.relkind IN ('r', 'm') AND c.reltuples >= 0 AND c.reltuples < 9e18::real THEN c.reltuples::bigint
				WHEN s.n_live_tup IS NOT NULL THEN s.n_live_tup::bigint
				ELSE NULL
			END
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
			WHERE n.nspname = $1 AND c.relname = $2`,
			schemaName, table,
		).Scan(&rc)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		return rc, false, nil
	}
	tableRef := pgx.Identifier{schemaName, table}.Sanitize()
	if err := conn.QueryRow(ctx, fmt.Sprintf("SELECT count(*)::bigint FROM %s", tableRef)).Scan(&count); err != nil {
		return nil, false, err
	}
	return &count, true, nil
}

func queryFreshness(ctx context.Context, conn *pgx.Conn, schemaName, table, timestampCol string) (*time.Time, error) {
	tableRef, colRef := pgx.Identifier{schemaName, table}.Sanitize(), pgx.Identifier{timestampCol}.Sanitize()
	var ts pgtype.Timestamptz
	if err := conn.QueryRow(ctx, fmt.Sprintf("SELECT max(%s)::timestamptz FROM %s", colRef, tableRef)).Scan(&ts); err != nil {
		return nil, err
	}
	if !ts.Valid || ts.InfinityModifier != pgtype.Finite {
		return nil, nil
	}
	u := ts.Time.UTC()
	if u.Year() < 0 || u.Year() > 9999 {
		return nil, nil
	}
	return &u, nil
}

func classifyErr(op string, err error) string {
	if errors.Is(err, netguard.ErrBlockedAddress) {
		return "blocked postgres address"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return op + " timeout"
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code != "" {
		return fmt.Sprintf("%s failed (sqlstate %s)", op, pgErr.Code)
	}
	return op + " failed"
}
