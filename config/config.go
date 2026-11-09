package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/keyfile"
)

var ErrInvalid = errors.New("config: invalid value")

type Config struct {
	Home        string      `json:"home"`
	KDF         keyfile.KDF `json:"kdf"`
	SigCacheLog uint8       `json:"sig_cache_log"`
	RecentIssue uint64      `json:"recent_issue"`
	Invite      uint64      `json:"invite_seconds"`
}

func Default(home string) Config {
	return Config{Home: home, KDF: keyfile.DefaultKDF(), SigCacheLog: 16, RecentIssue: 7 * 86400, Invite: 240}
}

func Load(path, home string) (Config, error) {
	c := Default(home)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, c.Validate()
	}
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if _, err := d.Token(); err != io.EOF {
		return c, ErrInvalid
	}
	return c, c.Validate()
}

func (c *Config) Validate() error {
	if !filepath.IsAbs(c.Home) || c.SigCacheLog > fold.MaxCacheLog || c.RecentIssue > math.MaxUint32 || c.Invite < 10 || c.Invite > 240 {
		return ErrInvalid
	}
	return c.KDF.Validate()
}

func (c *Config) Keys() string  { return filepath.Join(c.Home, "keys") }
func (c *Config) Queue() string { return filepath.Join(c.Home, "queue") }
func (c *Config) Dev() string   { return filepath.Join(c.Home, "dev") }
func (c *Config) Chain() string { return filepath.Join(c.Home, "chain") }
