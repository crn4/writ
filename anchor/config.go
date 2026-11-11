package anchor

import (
	"errors"
	"path/filepath"

	"github.com/crn4/writ/snapshot"
)

var ErrConfig = errors.New("anchor: invalid config")

type Config struct {
	Dir                string `json:"dir"`
	SnapshotOps        int    `json:"snapshot_ops"`
	SnapshotSeconds    uint64 `json:"snapshot_seconds"`
	SnapshotMinSeconds uint64 `json:"snapshot_min_seconds"`
	SnapshotKeep       int    `json:"snapshot_keep"`
	VerifyThreads      int    `json:"verify_threads"`
	TimeTolerance      int64  `json:"block_time_tolerance_seconds"`
	HaltHeight         int64  `json:"halt_height"`
}

const maxSnapshotKeep = 64

func DefaultConfig(dir string) Config {
	return Config{Dir: dir, SnapshotOps: 5000, SnapshotSeconds: 86400, SnapshotMinSeconds: 600, SnapshotKeep: 2,
		VerifyThreads: 4, TimeTolerance: 60}
}

func (c *Config) Validate() error {
	if !filepath.IsAbs(c.Dir) || c.SnapshotOps < 1 || c.SnapshotSeconds < 1 || c.SnapshotMinSeconds > c.SnapshotSeconds ||
		c.SnapshotKeep < 2 || c.SnapshotKeep > maxSnapshotKeep || c.TimeTolerance < 1 || c.HaltHeight < 0 {
		return ErrConfig
	}
	p := c.snapshotParams()
	if p.Validate() != nil {
		return ErrConfig
	}
	return nil
}

func (c *Config) snapshotParams() snapshot.Params {
	p := snapshot.DefaultParams()
	p.VerifyThreads = c.VerifyThreads
	return p
}
