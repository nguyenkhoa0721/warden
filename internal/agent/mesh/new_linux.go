package mesh

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// New returns a manager that keeps its key and state in stateDir, which it
// creates with mode 0700. The agent needs CAP_NET_ADMIN and CAP_NET_RAW.
func New(stateDir string, log *slog.Logger) (*Manager, error) {
	k, err := newKernel()
	if err != nil {
		return nil, err
	}
	return newManager(stateDir, log, system{
		kernel:   k,
		openWire: openRawWire,
		resolve:  resolveEndpoint,
		now:      time.Now,
		sink: func(address netip.Addr, allow func(netip.Addr) bool) (io.Closer, error) {
			l, err := net.Listen("tcp", net.JoinHostPort(address.String(), strconv.Itoa(TestPort)))
			if err != nil {
				return nil, err
			}
			return serveSink(l, allow), nil
		},
	})
}
