package httpjson

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
	"github.com/terselogic/quietpulse-runner/internal/netguard"
)

const (
	defaultTimeoutSec       = 10
	defaultMaxBytes   int64 = 5 * 1024 * 1024
	defaultMaxDepth         = 8
	maxArrayScan            = 20
	maxSchemaFields         = 1000
	maxUnixMillis           = 253402300799999.0 // 9999-12-31T23:59:59.999Z
)

// Check fetches the HTTP JSON endpoint with SSRF/size/timeout guards and analyzes the payload.
func Check(ctx context.Context, monitorID string, cfg model.HTTPJSONConfig) model.CheckResult {
	start := time.Now()
	timeoutSec := cfg.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeoutSec
	}
	timeout := time.Duration(min(timeoutSec, defaultTimeoutSec)) * time.Second
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	maxBytes = min(maxBytes, defaultMaxBytes)

	res := model.CheckResult{
		MonitorID: monitorID, SourceType: model.SourceHTTPJSON,
		CheckedAt: start.UTC(), Schema: []model.SchemaField{},
	}
	fail := func(msg string) model.CheckResult {
		res.DurationMs = time.Since(start).Milliseconds()
		res.Error = &msg
		return res
	}

	opts := netguard.Options{AllowPrivateIPs: cfg.AllowPrivateIPs}
	u, err := netguard.ValidateHTTPURL(cfg.URL, opts)
	if err != nil {
		if errors.Is(err, netguard.ErrBlockedAddress) {
			return fail("blocked address")
		}
		return fail("invalid url")
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fail("invalid request")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	}

	client := netguard.NewHTTPClient(timeout, opts, 5)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return fail(classifyRequestError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	res.HTTPStatus = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fail(fmt.Sprintf("upstream status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fail("failed to read response body")
	}
	if int64(len(body)) > maxBytes {
		return fail("response exceeds max size")
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var payload, trailing any
	if err := dec.Decode(&payload); err != nil || dec.Decode(&trailing) != io.EOF {
		return fail("invalid json payload")
	}

	rowCount, freshnessAt, schema, truncated, err := analyzeInternal(payload, cfg.CountPath, cfg.FreshnessPath, cfg.MaxDepth)
	if err != nil {
		return fail(err.Error())
	}
	res.Reachable, res.RowCount, res.RowCountExact = true, rowCount, rowCount != nil
	res.FreshnessAt, res.Schema, res.SchemaTruncated = freshnessAt, schema, truncated
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

// Analyze extracts row_count, freshness_at, and deterministically sorted SchemaFields.
func Analyze(payload any, countPath, freshnessPath string, maxDepth int) (*int64, *time.Time, []model.SchemaField, error) {
	rc, fa, sc, _, err := analyzeInternal(payload, countPath, freshnessPath, maxDepth)
	return rc, fa, sc, err
}

func analyzeInternal(payload any, countPath, freshnessPath string, maxDepth int) (*int64, *time.Time, []model.SchemaField, bool, error) {
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	maxDepth = min(maxDepth, defaultMaxDepth)
	var rowCount *int64
	if target, ok := lookupPath(payload, countPath); ok {
		if arr, ok := target.([]any); ok {
			n := int64(len(arr))
			rowCount = &n
		}
	}
	var freshnessAt *time.Time
	if freshnessPath != "" {
		if target, ok := lookupPath(payload, freshnessPath); ok {
			freshnessAt = parseFreshness(target)
		}
	}

	schema := []model.SchemaField{}
	truncated := false
	switch v := payload.(type) {
	case map[string]any:
		mergeObjects([]map[string]any{v}, "", 0, maxDepth, &schema, &truncated)
	case []any:
		inspectArray(v, "", 0, maxDepth, true, &schema, &truncated)
	}
	model.SortSchema(schema)
	return rowCount, freshnessAt, schema, truncated, nil
}

func classifyRequestError(err error) string {
	switch {
	case errors.Is(err, netguard.ErrBlockedAddress):
		return "blocked address"
	case errors.Is(err, netguard.ErrInvalidURL):
		return "invalid redirect or url"
	case errors.Is(err, context.DeadlineExceeded), os.IsTimeout(err):
		return "request timeout"
	case errors.Is(err, context.Canceled):
		return "request canceled"
	default:
		return "http request failed"
	}
}

func splitEscapedPath(path string) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(path); i++ {
		ch := path[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '.' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	parts = append(parts, cur.String())
	return parts
}

func escapeSegment(k string) string {
	r := strings.NewReplacer(`\`, `\\`, `.`, `\.`, `[`, `\[`, `]`, `\]`)
	return r.Replace(k)
}

func lookupPath(v any, path string) (any, bool) {
	if path == "" {
		return v, true
	}
	cur := v
	for _, part := range splitEscapedPath(path) {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			if part == "" || strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return nil, false
			}
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func parseFreshness(v any) *time.Time {
	var f float64
	switch val := v.(type) {
	case string:
		t, err := time.Parse(time.RFC3339Nano, val)
		if err != nil {
			return nil
		}
		u := t.UTC()
		if u.Year() < 0 || u.Year() > 9999 {
			return nil
		}
		return &u
	case json.Number:
		var err error
		if f, err = val.Float64(); err != nil {
			return nil
		}
	case float64:
		f = val
	case int64:
		f = float64(val)
	default:
		return nil
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return nil
	}
	if f >= 1e12 {
		if f > maxUnixMillis {
			return nil
		}
		u := time.UnixMilli(int64(f)).UTC()
		return &u
	}
	if f > maxUnixMillis/1000 {
		return nil
	}
	sec := int64(f)
	u := time.Unix(sec, int64((f-float64(sec))*1e9)).UTC()
	return &u
}

func mergeObjects(objs []map[string]any, prefix string, depth, maxDepth int, out *[]model.SchemaField, truncated *bool) {
	if *truncated {
		return
	}
	type fieldAcc struct {
		count   int
		types   map[string]struct{}
		subObjs []map[string]any
		subArrs [][]any
	}
	accs := make(map[string]*fieldAcc)
	for _, obj := range objs {
		for k, v := range obj {
			acc := accs[k]
			if acc == nil {
				if len(accs) > maxSchemaFields {
					*truncated = true
					return
				}
				acc = &fieldAcc{types: make(map[string]struct{})}
				accs[k] = acc
			}
			acc.count++
			acc.types[jsonType(v)] = struct{}{}
			if m, ok := v.(map[string]any); ok {
				acc.subObjs = append(acc.subObjs, m)
			} else if a, ok := v.([]any); ok {
				acc.subArrs = append(acc.subArrs, a)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(accs)) {
		if len(*out) >= maxSchemaFields {
			*truncated = true
			return
		}
		acc := accs[k]
		seg := escapeSegment(k)
		path := seg
		if prefix != "" {
			path = prefix + "." + seg
		}
		typ, nullable := mergeTypes(acc.types, acc.count < len(objs))
		*out = append(*out, model.SchemaField{Path: path, Type: typ, Nullable: nullable})
		if depth >= maxDepth {
			continue
		}
		if len(acc.subObjs) > 0 {
			mergeObjects(acc.subObjs, path, depth+1, maxDepth, out, truncated)
		}
		if len(acc.subArrs) > 0 {
			inspectArray(collectHead(acc.subArrs), path, depth+1, maxDepth, false, out, truncated)
		}
	}
}

func inspectArray(arr []any, prefix string, depth, maxDepth int, emitSelf bool, out *[]model.SchemaField, truncated *bool) {
	if len(arr) == 0 || *truncated {
		return
	}
	types := make(map[string]struct{})
	var objElems []map[string]any
	var arrElems [][]any
	for _, elem := range arr[:min(len(arr), maxArrayScan)] {
		types[jsonType(elem)] = struct{}{}
		if m, ok := elem.(map[string]any); ok {
			objElems = append(objElems, m)
		} else if a, ok := elem.([]any); ok {
			arrElems = append(arrElems, a)
		}
	}
	arrPath := prefix + "[]"
	if emitSelf || len(objElems) == 0 || len(types) > 1 {
		if len(*out) >= maxSchemaFields {
			*truncated = true
			return
		}
		typ, nullable := mergeTypes(types, false)
		*out = append(*out, model.SchemaField{Path: arrPath, Type: typ, Nullable: nullable})
	}
	if depth >= maxDepth {
		return
	}
	nextDepth := depth
	if emitSelf {
		nextDepth = depth + 1
	}
	if len(objElems) > 0 {
		mergeObjects(objElems, arrPath, nextDepth, maxDepth, out, truncated)
	}
	if len(arrElems) > 0 {
		inspectArray(collectHead(arrElems), arrPath, nextDepth+1, maxDepth, false, out, truncated)
	}
}

func collectHead(arrs [][]any) []any {
	out := make([]any, 0, maxArrayScan)
	for _, a := range arrs {
		for _, elem := range a[:min(len(a), maxArrayScan)] {
			out = append(out, elem)
			if len(out) >= maxArrayScan {
				return out
			}
		}
	}
	return out
}

func mergeTypes(types map[string]struct{}, absent bool) (string, bool) {
	_, hasNull := types["null"]
	nonNull := make([]string, 0, len(types))
	for t := range types {
		if t != "null" {
			nonNull = append(nonNull, t)
		}
	}
	slices.Sort(nonNull)
	if len(nonNull) == 0 {
		return "null", true
	}
	return strings.Join(nonNull, "|"), absent || hasNull
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number, float64, float32, int, int64:
		return "number"
	default:
		return "unknown"
	}
}
