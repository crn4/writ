package follow

import (
	"bytes"
	"encoding/hex"
	"os"
	"strconv"

	"github.com/crn4/writ/internal/osfile"
)

func strandRecord(root Trust) []byte {
	return []byte(strconv.FormatInt(root.Height, 10) + ":" + hex.EncodeToString(root.Hash[:]) + "\n")
}

func StrandTried(path string, root Trust) bool {
	b, err := os.ReadFile(path)
	return err == nil && bytes.Equal(b, strandRecord(root))
}

func Strand(path string, root Trust, ledger string) error {
	if err := osfile.WriteAtomic(path, strandRecord(root), 0o600); err != nil {
		return err
	}
	if err := os.RemoveAll(ledger + ".old"); err != nil {
		return err
	}
	if err := os.Rename(ledger, ledger+".old"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.RemoveAll(ledger + ".old")
}

func Unstrand(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
