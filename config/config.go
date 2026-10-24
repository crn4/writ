package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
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
}

func Default(home string) Config {
	return Config{Home: home, KDF: keyfile.DefaultKDF(), SigCacheLog: 16}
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
	if !filepath.IsAbs(c.Home) || c.SigCacheLog > fold.MaxCacheLog {
		return ErrInvalid
	}
	return c.KDF.Validate()
}

func (c *Config) Keys() string  { return filepath.Join(c.Home, "keys") }
func (c *Config) Queue() string { return filepath.Join(c.Home, "queue") }
func (c *Config) Dev() string   { return filepath.Join(c.Home, "dev") }
