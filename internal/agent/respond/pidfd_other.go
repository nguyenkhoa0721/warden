//go:build !linux

package respond

import "errors"

func pin(int) (Handle, error) { return nil, errors.New("pidfd needs linux") }
