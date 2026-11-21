package anchor

import (
	"errors"
	"path/filepath"

	"github.com/crn4/writ/authz"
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
	WakeBound          int64  `json:"wake_bound_seconds"`
	ClockError         uint64 `json:"clock_error_seconds"`
	GuardSeconds       int64  `json:"guard_seconds"`
	RenewalSeconds     uint64 `json:"renewal_seconds"`
	HaltHeight         int64  `json:"halt_height"`
	Retain             bool   `json:"retain"`
	RetainSeconds      uint64 `json:"retain_seconds"`
	RetainBytes        int64  `json:"retain_bytes"`
}

var retainFloor = uint64(authz.AnchorTenure)

const retainCeiling = 366 * 86400

const maxSnapshotKeep = 64

func DefaultConfig(dir string) Config {
	return Config{Dir: dir, SnapshotOps: 5000, SnapshotSeconds: 86400, SnapshotMinSeconds: 600, SnapshotKeep: 2,
		VerifyThreads: 4, TimeTolerance: 60, WakeBound: 15, ClockError: 5, GuardSeconds: 30, RenewalSeconds: 15 * 86400,
		RetainSeconds: uint64(authz.AnchorTenure)}
}

func (c *Config) Validate() error {
	if !filepath.IsAbs(c.Dir) || c.SnapshotOps < 1 || c.SnapshotSeconds < 1 || c.SnapshotMinSeconds > c.SnapshotSeconds ||
		c.SnapshotKeep < 2 || c.SnapshotKeep > maxSnapshotKeep || c.TimeTolerance < 1 || c.HaltHeight < 0 ||
		c.WakeBound < 1 || c.RenewalSeconds < 1 || c.GuardSeconds < 1 || c.GuardSeconds > 86400 || c.ClockError < 1 || c.ClockError > 3600 ||
		c.Retain && (c.RetainSeconds < retainFloor || c.RetainSeconds > retainCeiling || c.RetainSeconds < c.SnapshotSeconds) ||
		c.RetainBytes < 0 || c.RetainBytes > 0 && !c.Retain {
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
