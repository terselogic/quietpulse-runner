package httpjson

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
)

type httpjsonVector struct {
	Name          string `json:"name"`
	CountPath     string `json:"count_path"`
	FreshnessPath string `json:"freshness_path"`
	Payload       any    `json:"payload"`
	Expect        struct {
		RowCount    *int64              `json:"row_count"`
		FreshnessAt *time.Time          `json:"freshness_at"`
		Schema      []model.SchemaField `json:"schema"`
	} `json:"expect"`
}

func TestAnalyzeVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/httpjson_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var vectors []httpjsonVector
	if err := dec.Decode(&vectors); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(vectors) == 0 {
		t.Fatal("expected non-empty test vectors")
	}

	for _, vec := range vectors {
		t.Run(vec.Name, func(t *testing.T) {
			rowCount, freshnessAt, schema, err := Analyze(vec.Payload, vec.CountPath, vec.FreshnessPath, 8)
			if err != nil {
				t.Fatalf("Analyze error: %v", err)
			}
			if !reflect.DeepEqual(rowCount, vec.Expect.RowCount) {
				t.Fatalf("row_count = %v, want %v", rowCount, vec.Expect.RowCount)
			}
			if (freshnessAt == nil) != (vec.Expect.FreshnessAt == nil) {
				t.Fatalf("freshness_at = %v, want %v", freshnessAt, vec.Expect.FreshnessAt)
			}
			if freshnessAt != nil && !freshnessAt.Equal(*vec.Expect.FreshnessAt) {
				t.Fatalf("freshness_at = %v, want %v", freshnessAt, vec.Expect.FreshnessAt)
			}
			if !reflect.DeepEqual(schema, vec.Expect.Schema) {
				t.Fatalf("schema mismatch:\ngot:  %+v\nwant: %+v", schema, vec.Expect.Schema)
			}
		})
	}
}

func TestAnalyzeEdgeCases(t *testing.T) {
	var payload any
	raw := `{"tags":["a","b"],"empty_only":[null,null],"deep":{"a":{"b":{"c":1}}}}`
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		t.Fatal(err)
	}

	rc, ft, schema, err := Analyze(payload, "missing", "missing", 2)
	if err != nil {
		t.Fatal(err)
	}
	if rc != nil || ft != nil {
		t.Fatalf("expected nil rc/ft for missing paths, got rc=%v ft=%v", rc, ft)
	}
	want := []model.SchemaField{
		{Path: "deep", Type: "object", Nullable: false},
		{Path: "deep.a", Type: "object", Nullable: false},
		{Path: "deep.a.b", Type: "object", Nullable: false},
		{Path: "empty_only", Type: "array", Nullable: false},
		{Path: "empty_only[]", Type: "null", Nullable: true},
		{Path: "tags", Type: "array", Nullable: false},
		{Path: "tags[]", Type: "string", Nullable: false},
	}
	if !reflect.DeepEqual(schema, want) {
		t.Fatalf("schema mismatch:\ngot:  %+v\nwant: %+v", schema, want)
	}
}

func TestCheckHTTP(t *testing.T) {
	t.Run("200_ok_headers_and_bearer", func(t *testing.T) {
		var gotAccept, gotAuth, gotCustom string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAccept = r.Header.Get("Accept")
			gotAuth = r.Header.Get("Authorization")
			gotCustom = r.Header.Get("X-Monitor-Key")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"meta":{"ts":"2026-12-19T01:23:45Z"},"rows":[{"id":1},{"id":2}]}`))
		}))
		defer srv.Close()

		res := Check(context.Background(), "m1", model.HTTPJSONConfig{
			URL:             srv.URL,
			Headers:         map[string]string{"X-Monitor-Key": "k123"},
			BearerToken:     "tok_secret",
			CountPath:       "rows",
			FreshnessPath:   "meta.ts",
			AllowPrivateIPs: true,
		})
		if !res.Reachable || res.Error != nil {
			t.Fatalf("expected reachable without error, got reachable=%v err=%v", res.Reachable, res.Error)
		}
		if res.HTTPStatus != 200 || res.RowCount == nil || *res.RowCount != 2 || !res.RowCountExact {
			t.Fatalf("unexpected result: %+v", res)
		}
		if res.FreshnessAt == nil || !res.FreshnessAt.Equal(time.Date(2026, 12, 19, 1, 23, 45, 0, time.UTC)) {
			t.Fatalf("unexpected freshness_at: %v", res.FreshnessAt)
		}
		if gotAccept != "application/json" || gotAuth != "Bearer tok_secret" || gotCustom != "k123" {
			t.Fatalf("headers mismatch: accept=%q auth=%q custom=%q", gotAccept, gotAuth, gotCustom)
		}
	})

	t.Run("503_upstream_status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		res := Check(context.Background(), "m2", model.HTTPJSONConfig{
			URL:             srv.URL + "?secret=dontleak",
			BearerToken:     "tok_dontleak",
			AllowPrivateIPs: true,
		})
		if res.Reachable || res.HTTPStatus != 503 || res.Error == nil || *res.Error != "upstream status 503" {
			t.Fatalf("unexpected 503 result: %+v", res)
		}
	})

	t.Run("oversize_response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("a", 128) + `"}`))
		}))
		defer srv.Close()

		res := Check(context.Background(), "m3", model.HTTPJSONConfig{
			URL:             srv.URL,
			MaxBytes:        32,
			AllowPrivateIPs: true,
		})
		if res.Reachable || res.Error == nil || *res.Error != "response exceeds max size" {
			t.Fatalf("unexpected oversize result: %+v", res)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		done := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-done:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(done)
			srv.Close()
		}()

		res := Check(context.Background(), "m4", model.HTTPJSONConfig{
			URL:             srv.URL + "?token=secret_query",
			BearerToken:     "secret_bearer",
			TimeoutSec:      1,
			AllowPrivateIPs: true,
		})
		if res.Reachable || res.Error == nil || *res.Error != "request timeout" {
			t.Fatalf("unexpected timeout result: %+v", res)
		}
		if strings.Contains(*res.Error, "secret_query") || strings.Contains(*res.Error, "secret_bearer") {
			t.Fatalf("secret leaked in error: %q", *res.Error)
		}
	})

	t.Run("blocked_private_address", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		res := Check(context.Background(), "m5", model.HTTPJSONConfig{
			URL:             srv.URL + "?token=secret_query",
			BearerToken:     "secret_bearer",
			AllowPrivateIPs: false,
		})
		if res.Reachable || res.Error == nil || *res.Error != "blocked address" {
			t.Fatalf("expected blocked address error, got %+v", res)
		}
	})
}
