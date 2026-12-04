//go:build macstand

package qr

import (
	"bufio"
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreImageReadsEveryVersion(t *testing.T) {
	dir := t.TempDir()
	want := map[string]string{}
	var files []string
	const alphabet = "writ1:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for n := 1; n <= 412; n += 7 {
		var b strings.Builder
		for i := range n {
			b.WriteByte(alphabet[(i*31+n)%len(alphabet)])
		}
		s := b.String()
		c, err := Encode([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(dir, fmt.Sprintf("v%02d-%03d.png", c.Version, n))
		writePNG(t, c, f)
		want[f], files = s, append(files, f)
	}
	out, err := exec.Command("swift", append([]string{"testdata/decode.swift"}, files...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for sc := bufio.NewScanner(bytes.NewReader(out)); sc.Scan(); {
		f, got, _ := strings.Cut(sc.Text(), "\t")
		if got != want[f] {
			t.Errorf("%s: read %q", filepath.Base(f), got)
		}
		seen++
	}
	if seen != len(files) {
		t.Fatalf("read %d of %d", seen, len(files))
	}
}

func writePNG(t *testing.T, c *Code, path string) {
	const scale, quiet = 6, 4
	n := (c.Size + 2*quiet) * scale
	img := image.NewGray(image.Rect(0, 0, n, n))
	for y := range n {
		for x := range n {
			v := color.Gray{255}
			if c.Dark(x/scale-quiet, y/scale-quiet) {
				v = color.Gray{0}
			}
			img.SetGray(x, y, v)
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
