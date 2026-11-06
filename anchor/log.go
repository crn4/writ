package anchor

import "github.com/cometbft/cometbft/libs/log"

type LogLevel string

const (
	LogDebug LogLevel = "debug"
	LogInfo  LogLevel = "info"
	LogError LogLevel = "error"
	LogNone  LogLevel = "none"
)

func (l LogLevel) option() (log.Option, bool) {
	switch l {
	case LogDebug:
		return log.AllowDebug(), true
	case LogInfo:
		return log.AllowInfo(), true
	case LogError:
		return log.AllowError(), true
	case LogNone:
		return log.AllowNone(), true
	}
	return nil, false
}

func (c *NodeConfig) logger(next log.Logger) log.Logger {
	opt, _ := c.LogLevel.option()
	return log.NewFilter(next, opt)
}
