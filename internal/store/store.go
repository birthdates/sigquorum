package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/birthdates/sigquorum/internal/sim"
)

// DefaultSnapshotPath returns ~/.sigquorum/snapshot.json.
func DefaultSnapshotPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "sigquorum-snapshot.json"
	}
	return filepath.Join(home, ".sigquorum", "snapshot.json")
}

// SaveSnapshot persists a simulation snapshot as formatted JSON.
func SaveSnapshot(path string, snap sim.Snapshot) error {
	if path == "" {
		path = DefaultSnapshotPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create snapshot dir: %w", err)
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal snapshot: %w", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write snapshot %s: %w", path, err)
	}
	return nil
}

// LoadSnapshot reads a previously saved simulation snapshot from disk.
func LoadSnapshot(path string) (sim.Snapshot, error) {
	if path == "" {
		path = DefaultSnapshotPath()
	}
	var snap sim.Snapshot
	data, err := os.ReadFile(path)
	if err != nil {
		return snap, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &snap); err != nil {
		return snap, fmt.Errorf("decode snapshot %s: %w", path, err)
	}
	return snap, nil
}
