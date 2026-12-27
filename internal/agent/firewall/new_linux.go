package firewall

import "path/filepath"

// New returns a Manager for this machine. It needs CAP_NET_ADMIN, and root to
// start the rollback timer. It changes nothing until a method is called.
func New(opts Options) (*Manager, error) {
	if opts.StateDir == "" {
		opts.StateDir = DefaultStateDir
	}
	if opts.RollbackBinary == "" {
		opts.RollbackBinary = DefaultRollbackBinary
	}
	dir, err := filepath.Abs(opts.StateDir)
	if err != nil {
		return nil, err
	}
	opts.StateDir = dir
	return newManager(opts, linuxKernel{}, &systemdTimer{
		binary: opts.RollbackBinary, stateDir: dir, netns: opts.NetworkNamespace,
	})
}
