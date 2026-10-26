package anchor

import (
	"errors"
	"path/filepath"

	"github.com/crn4/writ/snapshot"
)

var ErrConfig = errors.New("anchor: invalid config")

type Config struct {
	Dir              string `json:"dir"`
	SnapshotInterval int64  `json:"snapshot_interval"`
	SnapshotKeep     int    `json:"snapshot_keep"`
	ChunkLog         uint8  `json:"chunk_log"`
	RetainSeconds    uint64 `json:"retain_seconds"`
	ChunkBytes       int    `json:"chunk_bytes"`
	TimeTolerance    int64  `json:"block_time_tolerance_seconds"`
	HaltHeight       int64  `json:"halt_height"`
}

const maxChunkBytes = 16_000_000 - 1<<10

func DefaultConfig(dir string) Config {
	return Config{Dir: dir, SnapshotInterval: 1000, SnapshotKeep: 3, ChunkLog: 10, RetainSeconds: 30 * 86400, ChunkBytes: 15 << 20, TimeTolerance: 60}
}

func (c *Config) Validate() error {
	if !filepath.IsAbs(c.Dir) || c.SnapshotInterval < 1 || c.SnapshotKeep < 1 || c.ChunkLog > snapshot.MaxChunkLog || c.RetainSeconds < 1 ||
		c.ChunkBytes < 1<<10 || c.ChunkBytes > maxChunkBytes || c.TimeTolerance < 1 || c.HaltHeight < 0 {
		return ErrConfig
	}
	return nil
}
