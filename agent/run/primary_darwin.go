package run

import "github.com/crn4/writ/agent/rtsock"

func primaries() (v4, v6 int, ok bool) {
	have, err := rtsock.Dump()
	if err != nil {
		return 0, 0, false
	}
	v4, ok4 := rtsock.Primary(have, false)
	v6, ok6 := rtsock.Primary(have, true)
	switch {
	case !ok4 && !ok6:
		return 0, 0, false
	case !ok6:
		v6 = v4
	case !ok4:
		v4 = v6
	}
	return v4, v6, true
}
