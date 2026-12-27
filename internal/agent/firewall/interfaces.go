package firewall

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"warden/internal/agent/firewall/plan"
)

// maxInterfaces bounds each persisted list of interface names.
const maxInterfaces = 256

var (
	dockerName    = regexp.MustCompile(`^(docker0|docker_gwbridge|br-[0-9a-f]{12})$`)
	interfaceName = regexp.MustCompile(`^[^\s/:]{1,15}$`)
)

func isDockerBridge(name string) bool { return dockerName.MatchString(name) }

func validInterface(name string) bool {
	return name != "." && name != ".." && interfaceName.MatchString(name) && !strings.ContainsRune(name, 0)
}

func sortedSet(names ...[]string) []string {
	out := slices.Concat(names...)
	slices.Sort(out)
	return slices.Compact(out)
}

// uplinks unites the interfaces with a default route now with those the agent
// last saw: at boot warden-fw runs before there is any route.
func (m *Manager) uplinks() []string {
	v4, v6, err := m.k.uplinks()
	if err != nil {
		m.log.Error("list default routes", "error", err)
	}
	return sortedSet(v4, v6, m.store.names(fileUplinks4), m.store.names(fileUplinks6))
}

// interfaces returns what is left unfiltered and what never may be. The bridges
// present now are united with those last seen, so that containers are not
// filtered between boot and the agent's start.
func (m *Manager) interfaces() (trusted, uplinks []string) {
	uplinks = m.uplinks()
	bridges, err := m.k.bridges()
	if err != nil {
		m.log.Error("list bridges", "error", err)
	}
	names := []string{"lo", "docker0", "docker_gwbridge"}
	for _, name := range slices.Concat(bridges, m.store.names(fileBridges)) {
		if isDockerBridge(name) {
			names = append(names, name)
		}
	}
	names = append(names, m.store.names(fileCustom)...)
	names = slices.DeleteFunc(names, func(n string) bool { return slices.Contains(uplinks, n) })
	return sortedSet(names, m.opts.ExtraTrusted), uplinks
}

func interfaceSets(trusted, uplinks []string) []plan.Set {
	return []plan.Set{
		{Name: plan.SetTrusted, Kind: plan.SetInterfaces, Interfaces: trusted},
		{Name: plan.SetUplink, Kind: plan.SetInterfaces, Interfaces: uplinks},
	}
}

// TrustBridges replaces the list of Docker bridges that do not follow Docker's
// naming: the values of com.docker.network.bridge.name the runtime reads from
// the Docker API. A name is accepted only if the kernel has a bridge of that
// name that carries no default route; the others are returned.
func (m *Manager) TrustBridges(ctx context.Context, names []string) (rejected []string, err error) {
	if len(names) > maxInterfaces {
		return nil, fmt.Errorf("%w: more than %d bridges", ErrInvalid, maxInterfaces)
	}
	unlock, err := m.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	bridges, err := m.k.bridges()
	if err != nil {
		return nil, fmt.Errorf("list bridges: %w", err)
	}
	uplinks := m.uplinks()
	var accepted []string
	for _, name := range names {
		if validInterface(name) && slices.Contains(bridges, name) && !slices.Contains(uplinks, name) {
			accepted = append(accepted, name)
		} else {
			rejected = append(rejected, clip(name))
		}
	}
	if err := m.store.saveNames(fileCustom, sortedSet(accepted)); err != nil {
		return rejected, err
	}
	return rejected, m.updateInterfaceSets()
}

// updateInterfaceSets brings the loaded table, if any, up to date.
func (m *Manager) updateInterfaceSets() error {
	present, _, err := m.k.mainState()
	if err != nil || !present {
		return err
	}
	if err := m.k.replaceSets(interfaceSets(m.interfaces())); err != nil {
		return fmt.Errorf("update interface sets: %w", err)
	}
	return nil
}

// refreshInterfaces persists what boot needs to know and updates the sets. A
// family that has no default route at the moment keeps its previous uplinks, so
// that a link flapping never turns an uplink into a trusted bridge.
func (m *Manager) refreshInterfaces(ctx context.Context) {
	unlock, err := m.lock(ctx)
	if err != nil {
		return
	}
	defer unlock()
	bridges, err := m.k.bridges()
	if err != nil {
		m.log.Error("list bridges", "error", err)
		return
	}
	v4, v6, err := m.k.uplinks()
	if err != nil {
		m.log.Error("list default routes", "error", err)
		return
	}
	bridges = slices.DeleteFunc(bridges, func(n string) bool { return !isDockerBridge(n) })
	changed := false
	for _, list := range []struct {
		file  string
		names []string
		keep  bool // an empty result does not replace the file
	}{{fileBridges, bridges, false}, {fileUplinks4, v4, true}, {fileUplinks6, v6, true}} {
		names := sortedSet(list.names)
		if list.keep && len(names) == 0 || slices.Equal(names, m.store.names(list.file)) {
			continue
		}
		if err := m.store.saveNames(list.file, names); err != nil {
			m.log.Error("save interfaces", "error", err)
			return
		}
		changed = true
	}
	if !changed {
		return
	}
	if err := m.updateInterfaceSets(); err != nil {
		m.log.Error("update trusted interfaces", "error", err)
	}
}
