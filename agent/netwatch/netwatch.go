package netwatch

import (
	"context"
	"errors"
	"os"
	"syscall"
)

func Watch(ctx context.Context) (<-chan struct{}, error) {
	ch, _, err := open(ctx)
	return ch, err
}

func watch(ctx context.Context, f *os.File, relevant func([]byte) bool) (<-chan struct{}, <-chan struct{}) {
	ch, done := make(chan struct{}, 1), make(chan struct{})
	signal := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	go func() {
		defer close(done)
		buf := make([]byte, 1<<16)
		for {
			n, err := f.Read(buf)
			if errors.Is(err, syscall.ENOBUFS) {
				signal()
				continue
			}
			if err != nil {
				return
			}
			if relevant(buf[:n]) {
				signal()
			}
		}
	}()
	return ch, done
}
