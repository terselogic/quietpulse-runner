package state_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
	"github.com/terselogic/quietpulse-runner/internal/state"
)

func TestStoreLoadSaveAndRecordHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "state.json")

	st, err := state.Load(path)
	if err != nil {
		t.Fatalf("load missing: %v", err)
	}
	if len(st.States) != 0 || len(st.History) != 0 {
		t.Fatalf("expected empty store, got %+v", st)
	}

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	rc := func(v int64) *int64 { return &v }
	st.States["m1"] = model.MonitorState{Status: model.StatusAlert, ConsecutiveFailures: 2}
	st.RecordHistory("m1", model.HistorySample{CheckedAt: now.Add(-25 * time.Hour), RowCount: rc(1)}, 24*time.Hour, now)
	st.RecordHistory("m1", model.HistorySample{CheckedAt: now.Add(-1 * time.Hour), RowCount: rc(20)}, 24*time.Hour, now)
	st.RecordHistory("m1", model.HistorySample{CheckedAt: now.Add(-10 * time.Hour), RowCount: rc(10)}, 24*time.Hour, now)
	st.RecordHistory("m1", model.HistorySample{CheckedAt: now.Add(-2 * time.Hour), RowCount: nil}, 24*time.Hour, now)
	st.History["m1"] = append(st.History["m1"], model.HistorySample{CheckedAt: now.Add(-3 * time.Hour), RowCount: nil})
	st.RecordHistory("m1", model.HistorySample{CheckedAt: now.Add(-30 * time.Minute), RowCount: rc(30)}, 24*time.Hour, now)

	if err := st.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 mode, got %o", perm)
	}

	reloaded, err := state.Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.States["m1"].Status != model.StatusAlert || reloaded.States["m1"].ConsecutiveFailures != 2 {
		t.Fatalf("unexpected reloaded state: %+v", reloaded.States["m1"])
	}
	hist := reloaded.History["m1"]
	if len(hist) != 3 || *hist[0].RowCount != 10 || *hist[1].RowCount != 20 || *hist[2].RowCount != 30 {
		t.Fatalf("expected pruned & sorted history [10, 20, 30] without nil entries, got %+v", hist)
	}
}

func TestLockPreventsConcurrentAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	unlock1, err := state.Lock(path)
	if err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	if _, err := state.Lock(path); !errors.Is(err, state.ErrLocked) {
		unlock1()
		t.Fatalf("expected ErrLocked on second acquire, got %v", err)
	}
	unlock1()
	unlock2, err := state.Lock(path)
	if err != nil {
		t.Fatalf("re-lock after release failed: %v", err)
	}
	unlock2()
}
