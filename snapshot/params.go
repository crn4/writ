package snapshot

import (
	"crypto/sha256"
	"errors"
)

var ErrParams = errors.New("snapshot: invalid parameters")

const (
	maxChunkBytes  = 16_000_000 - 1<<10
	partHashBytes  = sha256.Size + 2
	manifestSlack  = 1 << 12
	maxThreads     = 64
	maxBatch       = 1 << 16
	minPartBytes   = 1 << 12
	maxPartBytes   = 1 << 28
	maxOpsCeiling  = 1 << 32
	maxPartsCeil   = 1 << 24
	maxListCeiling = 1 << 16
)

type Params struct {
	VerifyThreads    int   `json:"verify_threads"`
	BatchSize        int   `json:"batch_size"`
	PageBytes        int   `json:"page_bytes"`
	MaxOps           int   `json:"max_ops"`
	MaxParts         int   `json:"max_parts"`
	MaxManifestBytes int   `json:"max_manifest_bytes"`
	MaxControlBytes  int   `json:"max_control_bytes"`
	MaxControlOps    int   `json:"max_control_ops"`
	MaxRegenesis     int   `json:"max_regenesis"`
	MaxAnchors       int   `json:"max_anchors"`
	ChunkLog         uint8 `json:"chunk_log"`
	ChunkBytes       int   `json:"chunk_bytes"`
}

func DefaultParams() Params {
	return Params{
		VerifyThreads:    4,
		BatchSize:        256,
		PageBytes:        4 << 20,
		MaxOps:           1 << 21,
		MaxParts:         1 << 16,
		MaxManifestBytes: 4 << 20,
		MaxControlBytes:  16 << 20,
		MaxControlOps:    1 << 14,
		MaxRegenesis:     1 << 10,
		MaxAnchors:       1 << 10,
		ChunkLog:         10,
		ChunkBytes:       15 << 20,
	}
}

func (p *Params) Validate() error {
	switch {
	case p.VerifyThreads < 1, p.VerifyThreads > maxThreads,
		p.BatchSize < 1, p.BatchSize > maxBatch,
		p.PageBytes < 1<<16, p.PageBytes > maxPartBytes,
		p.MaxOps < 1, p.MaxOps > maxOpsCeiling,
		p.MaxParts < 3, p.MaxParts > maxPartsCeil,
		p.MaxManifestBytes < minPartBytes, p.MaxManifestBytes > maxPartBytes,
		p.MaxManifestBytes < p.MaxParts*partHashBytes+manifestSlack,
		p.MaxControlBytes < minPartBytes, p.MaxControlBytes > maxPartBytes,
		p.MaxControlOps < 0, p.MaxControlOps > maxOpsCeiling,
		p.MaxControlOps > p.MaxControlBytes/minEntryBytes,
		p.MaxRegenesis < 0, p.MaxRegenesis > maxListCeiling,
		p.MaxAnchors < 1, p.MaxAnchors > maxListCeiling,
		p.ChunkLog > MaxChunkLog,
		p.ChunkBytes < 1<<10, p.ChunkBytes > maxChunkBytes:
		return ErrParams
	}
	return nil
}
