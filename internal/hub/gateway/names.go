package gateway

import (
	"context"
	"strings"
)

// Named writes each server ID of a comma separated list with its name, "web-1
// (id)", so that a person can read it. What is not a server's ID stays.
func (g *Gateway) Named(ctx context.Context, ids string) string {
	if ids == "" {
		return ""
	}
	parts := strings.Split(ids, ",")
	for i, id := range parts {
		if v, err := g.store.Server(ctx, id); err == nil && v.Name != "" {
			parts[i] = v.Name + " (" + id + ")"
		}
	}
	return strings.Join(parts, ",")
}
