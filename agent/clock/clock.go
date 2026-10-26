package clock

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/crn4/writ/fresh"
)

var (
	ErrUnsupported = errors.New("clock: no continuous clock on this platform")
	ErrBoot        = errors.New("clock: malformed boot id")
)

func parseBoot(s string) (fresh.BootID, error) {
	var id fresh.BootID
	raw := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(raw) != 2*len(id) {
		return id, ErrBoot
	}
	if _, err := hex.Decode(id[:], []byte(raw)); err != nil {
		return id, ErrBoot
	}
	if id == (fresh.BootID{}) {
		return id, ErrBoot
	}
	return id, nil
}
