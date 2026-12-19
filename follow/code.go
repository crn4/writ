package follow

import (
	"errors"

	"github.com/crn4/writ/fresh"
)

func Code(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrExpired), errors.Is(err, ErrOld), errors.Is(err, fresh.ErrTrust):
		return "expired"
	case errors.Is(err, ErrRoot):
		return "root"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrUpgrade):
		return "update"
	case errors.Is(err, ErrDiverged):
		return "diverged"
	case errors.Is(err, ErrBusy):
		return "busy"
	}
	return "failed"
}

func WithUpgrade(code, msg string, upgrade bool) (string, string) {
	switch {
	case !upgrade:
		return code, msg
	case code != "" && code != "failed" && code != "busy":
		return code, msg
	case msg == "":
		msg = ErrUpgrade.Error()
	}
	return Code(ErrUpgrade), msg
}
