package join

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/invite"
)

const MaxUsed = 64

var ErrUsed = errors.New("join: this invitation was already used here; ask the owner for a new one")

func Fresh(t invite.Ticket, now time.Time) error {
	if exp := time.Unix(int64(t.Expires), 0); !exp.After(now) || exp.After(now.Add(invite.Lifetime+time.Minute)) {
		return invite.ErrExpiry
	}
	return nil
}

func MarkUsed(path string, t invite.Ticket, now time.Time) error {
	id := t.Mailbox()
	mark := hex.EncodeToString(id[:])
	var keep []string
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		m, exp, ok := strings.Cut(l, " ")
		until, perr := strconv.ParseInt(exp, 10, 64)
		if !ok || perr != nil || until <= now.Unix() {
			continue
		}
		if m == mark {
			return ErrUsed
		}
		keep = append(keep, l)
	}
	keep = append(keep[max(0, len(keep)-MaxUsed+1):], fmt.Sprintf("%s %d", mark, t.Expires))
	tmp, err := writeTemp(path, []byte(strings.Join(keep, "\n")+"\n"), 0o600)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return osfile.SyncDir(filepath.Dir(path))
}

func writeTemp(path string, b []byte, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".join-*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func WriteNew(path string, b []byte, mode os.FileMode) error {
	tmp, err := writeTemp(path, b, mode)
	if err != nil {
		return err
	}
	err = placeNew(tmp, path)
	os.Remove(tmp)
	if err != nil {
		return err
	}
	if err := osfile.SyncDir(filepath.Dir(path)); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
