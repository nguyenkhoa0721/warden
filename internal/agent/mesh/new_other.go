//go:build !linux

package mesh

import (
	"errors"
	"log/slog"
)

// New reports that the mesh needs Linux.
func New(string, *slog.Logger) (*Manager, error) {
	return nil, errors.New("mesh: only supported on linux")
}
