package osfile

import (
	"errors"
	"os"
)

var (
	ErrShared = errors.New("file is accessible by other users")
	ErrOwner  = errors.New("file belongs to another user")
	ErrBusy   = errors.New("file is locked by another process")
)

func SyncDir(dir string) error {
	if !dirSync {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
