package postgres

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/terselogic/quietpulse-runner/internal/model"
)

func TestDSNAllowlistAndSecurity(t *testing.T) {
	tests := []struct {
		name string
		dsn  string
		want string
	}{
		{"empty_dsn", "", "invalid postgres dsn"},
		{"servicefile", "host=8.8.8.8 dbname=db servicefile=/etc/passwd", "invalid postgres dsn"},
		{"passfile", "host=8.8.8.8 dbname=db passfile=/tmp/.pgpass", "invalid postgres dsn"},
		{"sslcert", "host=8.8.8.8 dbname=db sslcert=/tmp/cert.pem", "invalid postgres dsn"},
		{"sslkey", "host=8.8.8.8 dbname=db sslkey=/tmp/key.pem", "invalid postgres dsn"},
		{"sslrootcert", "host=8.8.8.8 dbname=db sslrootcert=/tmp/ca.pem", "invalid postgres dsn"},
		{"sslpassword", "host=8.8.8.8 dbname=db sslpassword=supersecret", "invalid postgres dsn"},
		{"unix_socket", "host=/tmp dbname=db user=u password=supersecret", "blocked postgres address"},
		{"omitted_host_defaults_socket", "dbname=db user=u password=supersecret", "blocked postgres address"},
		{"fallback_unix_socket", "host=8.8.8.8,/tmp dbname=db user=u", "blocked postgres address"},
		{"private_ip_blocked", "postgres://u:supersecret@127.0.0.1:5432/db", "blocked postgres address"},
		{"localhost_blocked", "postgres://u:supersecret@localhost:5432/db", "blocked postgres address"},
		{"metadata_blocked", "postgres://u:supersecret@169.254.169.254:5432/db", "blocked postgres address"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Check(context.Background(), "m1", model.PostgresConfig{
				DSN:             tc.dsn,
				Schema:          "public",
				Table:           "events",
				AllowPrivateIPs: false,
			})
			if res.Reachable || res.Error == nil {
				t.Fatalf("expected failure, got %+v", res)
			}
			if *res.Error != tc.want {
				t.Fatalf("error = %q, want %q", *res.Error, tc.want)
			}
			if strings.Contains(*res.Error, "supersecret") || strings.Contains(*res.Error, "/etc/passwd") {
				t.Fatalf("sensitive info leaked in error: %q", *res.Error)
			}
		})
	}
}

func TestIdentifierValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  model.PostgresConfig
	}{
		{"empty_table", model.PostgresConfig{DSN: "host=8.8.8.8 dbname=db", Schema: "public", Table: ""}},
		{"long_table", model.PostgresConfig{DSN: "host=8.8.8.8 dbname=db", Schema: "public", Table: strings.Repeat("a", 64)}},
		{"nul_table", model.PostgresConfig{DSN: "host=8.8.8.8 dbname=db", Schema: "public", Table: "tbl\x00x"}},
		{"ctrl_schema", model.PostgresConfig{DSN: "host=8.8.8.8 dbname=db", Schema: "pub\nlic", Table: "tbl"}},
		{"del_ts_col", model.PostgresConfig{DSN: "host=8.8.8.8 dbname=db", Schema: "public", Table: "tbl", TimestampCol: "ts\x7f"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Check(context.Background(), "m1", tc.cfg)
			if res.Reachable || res.Error == nil || !strings.Contains(*res.Error, "invalid postgres identifier") {
				t.Fatalf("expected identifier error, got %+v", res)
			}
		})
	}
}

func TestBuildConnConfigEnforcesReadOnly(t *testing.T) {
	pgCfg, err := buildConnConfig(model.PostgresConfig{
		DSN: "host=8.8.8.8 port=5432 user=ro password=pw dbname=app sslmode=require",
	}, 10*time.Second)
	if err != nil {
		t.Fatalf("buildConnConfig: %v", err)
	}
	if pgCfg.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		t.Fatalf("DefaultQueryExecMode = %v, want SimpleProtocol", pgCfg.DefaultQueryExecMode)
	}
	wantParams := map[string]string{
		"default_transaction_read_only": "on",
		"statement_timeout":             "9000",
		"lock_timeout":                  "2000",
		"TimeZone":                      "UTC",
	}
	for k, want := range wantParams {
		if got := pgCfg.RuntimeParams[k]; got != want {
			t.Fatalf("RuntimeParams[%q] = %q, want %q", k, got, want)
		}
	}
}

func findPGBin(name string) (string, bool) {
	hb := filepath.Join("/opt/homebrew/bin", name)
	if p, err := exec.LookPath(hb); err == nil {
		return p, true
	}
	p, err := exec.LookPath(name)
	return p, err == nil
}

func TestPostgresIntegration(t *testing.T) {
	initdbBin, ok1 := findPGBin("initdb")
	pgCtlBin, ok2 := findPGBin("pg_ctl")
	psqlBin, ok3 := findPGBin("psql")
	if !ok1 || !ok2 || !ok3 {
		t.Skip("PostgreSQL binaries (initdb/pg_ctl/psql) not found")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	baseDir := t.TempDir()
	dataDir := filepath.Join(baseDir, "pgdata")
	logFile := filepath.Join(baseDir, "pg.log")

	if out, err := exec.Command(initdbBin, "-D", dataDir, "-U", "postgres", "--auth=trust", "--no-sync").CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, out)
	}

	pgOpts := fmt.Sprintf("-p %d -h 127.0.0.1 -c unix_socket_directories=", port)
	if out, err := exec.Command(pgCtlBin, "-D", dataDir, "-l", logFile, "-o", pgOpts, "start").CombinedOutput(); err != nil {
		pgLog, _ := os.ReadFile(logFile)
		t.Fatalf("pg_ctl start failed: %v\n%s\npg.log:\n%s", err, out, pgLog)
	}
	t.Cleanup(func() {
		_ = exec.Command(pgCtlBin, "-D", dataDir, "-m", "immediate", "stop").Run()
	})

	runSQL := func(sqlText string) {
		t.Helper()
		cmd := exec.Command(psqlBin, "-h", "127.0.0.1", "-p", fmt.Sprintf("%d", port), "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sqlText)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("psql failed: %v\nsql: %s\n%s", err, sqlText, out)
		}
	}

	runSQL(`CREATE TABLE public.events (
		id bigint NOT NULL,
		payload text,
		updated_at timestamptz NOT NULL
	);
	INSERT INTO public.events (id, payload, updated_at) VALUES
		(1, 'a', '2026-12-19T01:00:00Z'),
		(2, 'b', '2026-12-19T01:23:45Z'),
		(3, NULL, '2026-12-19T01:10:00Z');
	CREATE TABLE public.empty_events (
		id bigint NOT NULL,
		updated_at timestamptz
	);
	ANALYZE public.events;`)

	roleSQL := strings.ReplaceAll(model.ReadonlyRoleSQL("qp_ro", "qp_secret", "public"), `"<database>"`, `"postgres"`)
	cmd := exec.Command(psqlBin, "-h", "127.0.0.1", "-p", fmt.Sprintf("%d", port), "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1")
	cmd.Stdin = strings.NewReader(roleSQL)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apply ReadonlyRoleSQL failed: %v\n%s", err, out)
	}

	roDSN := fmt.Sprintf("host=127.0.0.1 port=%d user=qp_ro password=qp_secret dbname=postgres sslmode=disable", port)

	// Strict SSRF mode rejects localhost cluster before connecting.
	blocked := Check(context.Background(), "m-strict", model.PostgresConfig{
		DSN:             roDSN,
		Schema:          "public",
		Table:           "events",
		AllowPrivateIPs: false,
	})
	if blocked.Reachable || blocked.Error == nil || *blocked.Error != "blocked postgres address" {
		t.Fatalf("expected blocked postgres address, got %+v", blocked)
	}

	// Estimated count (n_live_tup), schema, and freshness.
	resEst := Check(context.Background(), "m-est", model.PostgresConfig{
		DSN:             roDSN,
		Schema:          "public",
		Table:           "events",
		TimestampCol:    "updated_at",
		ExactCount:      false,
		AllowPrivateIPs: true,
	})
	if !resEst.Reachable || resEst.Error != nil {
		t.Fatalf("estimated check failed: %+v", resEst)
	}
	if resEst.RowCountExact || resEst.RowCount == nil || *resEst.RowCount != 3 {
		t.Fatalf("estimated row_count = %v (exact=%v), want 3 (exact=false)", resEst.RowCount, resEst.RowCountExact)
	}
	wantFresh := time.Date(2026, 12, 19, 1, 23, 45, 0, time.UTC)
	if resEst.FreshnessAt == nil || !resEst.FreshnessAt.Equal(wantFresh) {
		t.Fatalf("freshness_at = %v, want %v", resEst.FreshnessAt, wantFresh)
	}
	wantSchema := []model.SchemaField{
		{Path: "id", Type: "bigint", Nullable: false},
		{Path: "payload", Type: "text", Nullable: true},
		{Path: "updated_at", Type: "timestamp with time zone", Nullable: false},
	}
	if !reflect.DeepEqual(resEst.Schema, wantSchema) {
		t.Fatalf("schema = %+v, want %+v", resEst.Schema, wantSchema)
	}

	// Exact count(*).
	resExact := Check(context.Background(), "m-exact", model.PostgresConfig{
		DSN:             roDSN,
		Schema:          "public",
		Table:           "events",
		TimestampCol:    "updated_at",
		ExactCount:      true,
		AllowPrivateIPs: true,
	})
	if !resExact.Reachable || !resExact.RowCountExact || resExact.RowCount == nil || *resExact.RowCount != 3 {
		t.Fatalf("exact check = %+v, want exact count 3", resExact)
	}

	// Empty table -> FreshnessAt nil, count 0.
	resEmpty := Check(context.Background(), "m-empty", model.PostgresConfig{
		DSN:             roDSN,
		Schema:          "public",
		Table:           "empty_events",
		TimestampCol:    "updated_at",
		ExactCount:      true,
		AllowPrivateIPs: true,
	})
	if !resEmpty.Reachable || resEmpty.FreshnessAt != nil || resEmpty.RowCount == nil || *resEmpty.RowCount != 0 {
		t.Fatalf("empty table check = %+v", resEmpty)
	}

	// Missing table.
	resMissing := Check(context.Background(), "m-missing", model.PostgresConfig{
		DSN:             roDSN,
		Schema:          "public",
		Table:           "does_not_exist",
		AllowPrivateIPs: true,
	})
	if resMissing.Reachable || resMissing.Error == nil || *resMissing.Error != "table not found" {
		t.Fatalf("missing table check = %+v", resMissing)
	}

	// Verify read-only session enforcement blocks writes even if user were superuser.
	suDSN := fmt.Sprintf("host=127.0.0.1 port=%d user=postgres dbname=postgres sslmode=disable", port)
	pgCfg, err := buildConnConfig(model.PostgresConfig{DSN: suDSN, AllowPrivateIPs: true}, 5*time.Second)
	if err != nil {
		t.Fatalf("buildConnConfig: %v", err)
	}
	conn, err := pgx.ConnectConfig(context.Background(), pgCfg)
	if err != nil {
		t.Fatalf("ConnectConfig: %v", err)
	}
	if _, err := conn.Exec(context.Background(), "INSERT INTO public.events (id, updated_at) VALUES (99, now())"); err == nil {
		_ = conn.Close(context.Background())
		t.Fatal("expected write query to fail under default_transaction_read_only=on")
	}
	_ = conn.Close(context.Background())

	// Schema drift detection: DROP COLUMN + ALTER COLUMN TYPE.
	runSQL(`ALTER TABLE public.events DROP COLUMN payload; ALTER TABLE public.events ALTER COLUMN id TYPE text;`)
	resDrift := Check(context.Background(), "m-drift", model.PostgresConfig{
		DSN:             roDSN,
		Schema:          "public",
		Table:           "events",
		AllowPrivateIPs: true,
	})
	if !resDrift.Reachable {
		t.Fatalf("drift check failed: %+v", resDrift)
	}
	wantDrifted := []model.SchemaField{
		{Path: "id", Type: "text", Nullable: false},
		{Path: "updated_at", Type: "timestamp with time zone", Nullable: false},
	}
	if !reflect.DeepEqual(resDrift.Schema, wantDrifted) {
		t.Fatalf("drifted schema = %+v, want %+v", resDrift.Schema, wantDrifted)
	}

	// Partitioned parent table fallback via pg_class.reltuples (not in pg_stat_user_tables) + view stays nil.
	runSQL(`CREATE TABLE public.part_events (id integer NOT NULL) PARTITION BY RANGE (id);
	CREATE TABLE public.part_events_1 PARTITION OF public.part_events FOR VALUES FROM (1) TO (100);
	INSERT INTO public.part_events VALUES (1), (2);
	ANALYZE public.part_events;
	CREATE VIEW public.events_view AS SELECT id FROM public.events;
	GRANT SELECT ON public.part_events, public.part_events_1, public.events_view TO qp_ro;`)
	resPart := Check(context.Background(), "m-part", model.PostgresConfig{DSN: roDSN, Schema: "public", Table: "part_events", AllowPrivateIPs: true})
	if !resPart.Reachable || resPart.RowCount == nil || *resPart.RowCount != 2 || resPart.RowCountExact {
		t.Fatalf("partitioned reltuples fallback failed: %+v", resPart)
	}
	resView := Check(context.Background(), "m-view", model.PostgresConfig{DSN: roDSN, Schema: "public", Table: "events_view", AllowPrivateIPs: true})
	if !resView.Reachable || resView.RowCount != nil {
		t.Fatalf("view estimated row_count should stay nil, got %+v", resView)
	}
	// Unanalyzed partitioned parent table must NOT return fake 0.
	runSQL(`CREATE TABLE public.part_unanalyzed (id integer NOT NULL) PARTITION BY RANGE (id);
	CREATE TABLE public.part_unanalyzed_1 PARTITION OF public.part_unanalyzed FOR VALUES FROM (1) TO (10);
	INSERT INTO public.part_unanalyzed VALUES (1);
	GRANT SELECT ON public.part_unanalyzed, public.part_unanalyzed_1 TO qp_ro;`)
	resUnan := Check(context.Background(), "m-part-un", model.PostgresConfig{DSN: roDSN, Schema: "public", Table: "part_unanalyzed", AllowPrivateIPs: true})
	if !resUnan.Reachable || resUnan.RowCount != nil {
		t.Fatalf("unanalyzed partitioned parent should return nil (not fake 0), got %+v", resUnan)
	}
	// Empty-analyzed partitioned parent whose child later gains rows must use pg_partition_tree sum.
	runSQL(`CREATE TABLE public.part_later (id integer NOT NULL) PARTITION BY RANGE (id);
	CREATE TABLE public.part_later_1 PARTITION OF public.part_later FOR VALUES FROM (1) TO (10);
	ANALYZE public.part_later;
	INSERT INTO public.part_later VALUES (1), (2);
	ANALYZE public.part_later_1;
	GRANT SELECT ON public.part_later, public.part_later_1 TO qp_ro;`)
	resPartLater := Check(context.Background(), "m-part-later", model.PostgresConfig{DSN: roDSN, Schema: "public", Table: "part_later", AllowPrivateIPs: true})
	if !resPartLater.Reachable || resPartLater.RowCount == nil || *resPartLater.RowCount != 2 {
		t.Fatalf("partitioned parent with stale 0 reltuples should sum leaf partitions (=2), got %+v", resPartLater)
	}
	// DELETE wipe: exact_count=true sees 0 immediately; after ANALYZE, estimated also sees 0.
	runSQL(`CREATE TABLE public.wipe_tbl (id integer NOT NULL);
	INSERT INTO public.wipe_tbl SELECT generate_series(1, 50);
	ANALYZE public.wipe_tbl;
	DELETE FROM public.wipe_tbl;
	GRANT SELECT ON public.wipe_tbl TO qp_ro;`)
	resWipeExact := Check(context.Background(), "m-wipe-exact", model.PostgresConfig{DSN: roDSN, Schema: "public", Table: "wipe_tbl", ExactCount: true, AllowPrivateIPs: true})
	if !resWipeExact.Reachable || resWipeExact.RowCount == nil || *resWipeExact.RowCount != 0 {
		t.Fatalf("wiped table with exact_count=true should report 0, got %+v", resWipeExact)
	}
	runSQL(`ANALYZE public.wipe_tbl;`)
	resWipeEst := Check(context.Background(), "m-wipe-est", model.PostgresConfig{DSN: roDSN, Schema: "public", Table: "wipe_tbl", AllowPrivateIPs: true})
	if !resWipeEst.Reachable || resWipeEst.RowCount == nil || *resWipeEst.RowCount != 0 {
		t.Fatalf("wiped table after ANALYZE should report 0, got %+v", resWipeEst)
	}
	// After pg_stat_reset() + 1 UPDATE on a 50-row table, estimated count must stay 50 (not fake 0).
	runSQL(`CREATE TABLE public.reset_tbl (id integer NOT NULL);
	INSERT INTO public.reset_tbl SELECT generate_series(1, 50);
	ANALYZE public.reset_tbl;
	SELECT pg_stat_reset();
	UPDATE public.reset_tbl SET id = 50 WHERE id = 50;
	GRANT SELECT ON public.reset_tbl TO qp_ro;`)
	resReset := Check(context.Background(), "m-reset", model.PostgresConfig{DSN: roDSN, Schema: "public", Table: "reset_tbl", AllowPrivateIPs: true})
	if !resReset.Reachable || resReset.RowCount == nil || *resReset.RowCount != 50 {
		t.Fatalf("table after pg_stat_reset + 1 UPDATE should report 50 (not 0), got %+v", resReset)
	}
}
