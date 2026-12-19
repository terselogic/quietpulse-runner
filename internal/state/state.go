package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
)

// Store persists monitor evaluation state and historical samples in a single JSON file.
type Store struct {
	States  map[string]model.MonitorState    `json:"states"`
	History map[string][]model.HistorySample `json:"history"`
}

// Load reads a state file from path, returning an empty initialized Store if it does not exist.
func Load(path string) (*Store, error) {
	s := &Store{States: map[string]model.MonitorState{}, History: map[string][]model.HistorySample{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}
	if s.States == nil {
		s.States = map[string]model.MonitorState{}
	}
	if s.History == nil {
		s.History = map[string][]model.HistorySample{}
	}
	return s, nil
}

// Save atomically writes the Store to path using a temp file, fsync, 0600 mode, and rename.
func (s *Store) Save(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".quietpulse-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	syncDir(dir)
	tmpPath = ""
	return nil
}

// RecordHistory appends sample for monitorID, drops nil RowCount samples, prunes entries older than now-maxAge, and sorts chronologically.
func (s *Store) RecordHistory(monitorID string, sample model.HistorySample, maxAge time.Duration, now time.Time) {
	if s.History == nil {
		s.History = map[string][]model.HistorySample{}
	}
	const maxHistoryItems = 5000
	cutoff, maxFuture := now.Add(-maxAge), now.Add(5*time.Minute)
	kept := make([]model.HistorySample, 0, len(s.History[monitorID])+1)
	for _, item := range s.History[monitorID] {
		if item.RowCount != nil && (maxAge <= 0 || !item.CheckedAt.Before(cutoff)) && !item.CheckedAt.After(maxFuture) {
			kept = append(kept, item)
		}
	}
	if sample.RowCount != nil && (maxAge <= 0 || !sample.CheckedAt.Before(cutoff)) && !sample.CheckedAt.After(maxFuture) {
		kept = append(kept, sample)
	}
	slices.SortStableFunc(kept, func(a, b model.HistorySample) int { return a.CheckedAt.Compare(b.CheckedAt) })
	if len(kept) > maxHistoryItems {
		kept = kept[len(kept)-maxHistoryItems:]
	}
	s.History[monitorID] = kept
}
