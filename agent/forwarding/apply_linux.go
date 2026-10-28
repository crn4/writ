package forwarding

import (
	"time"

	"github.com/crn4/writ/agent/nft"
)

func Install(c *Config, state string, timeout time.Duration) (*Installed, error) {
	in := newInstalled(state, "/proc/sys", func(bt *nft.Batch) error {
		conn, err := nft.Dial(timeout)
		if err != nil {
			return err
		}
		defer conn.Close()
		return conn.Send(bt)
	})
	if err := in.install(c); err != nil {
		return nil, err
	}
	return in, nil
}
