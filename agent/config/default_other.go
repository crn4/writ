//go:build !darwin

package config

const (
	defaultInterface = "writ0"
	RunDir           = "/run/"
	defaultRun       = RunDir + "writ-agent/"
)
