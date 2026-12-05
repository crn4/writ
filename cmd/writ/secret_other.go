//go:build !darwin && !linux

package main

func typed(name string) ([]byte, error) { return ask(name, false, "") }
