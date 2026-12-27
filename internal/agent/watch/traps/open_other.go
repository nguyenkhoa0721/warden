//go:build !linux

package traps

import "errors"

type openWatch struct{}

func newOpenWatch() (*openWatch, error)   { return nil, errors.ErrUnsupported }
func (*openWatch) run(func(string, int))  {}
func (*openWatch) mark(map[string]string) {}
func (*openWatch) close()                 {}
