//go:build !linux

package mesh

import "net"

func pathMTU(net.Conn) int { return 0 }
