package clock

import "github.com/crn4/writ/fresh"

type System struct{}

func (System) Seconds() (uint64, error)    { return Seconds() }
func (System) Boot() (fresh.BootID, error) { return Boot() }
