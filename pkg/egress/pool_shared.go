package egress

import (
	"context"
	"fmt"
	"slices"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
)

// poolRuntime is constructed after Linux socket admission and is deliberately
// absent from the user configuration and JSON decoder.
type poolRuntime struct {
	geneve string
	ports  uplink.Allocation
}

func poolUses(c *Config, name string) bool {
	for _, a := range c.Areas {
		for _, p := range a.Pools {
			if p.Interface == name {
				return true
			}
		}
	}
	return false
}

func (s *sharedGateways) outside(c *Config, next *Config, i Interface, r *uplink.Relay) error {
	used := poolUses(c, i.Name)
	paused := s.paths[r.Private.Name].failure != ""
	if used && paused {
		return fmt.Errorf("shared Pool interface %s is paused", i.Name)
	}
	// An isolated exit remains in the native interface inventory. It
	// cannot allocate again, but the last Pool must be able to leave.
	if used || !r.Isolated() {
		if err := r.CheckHealth(!used && paused); err != nil {
			return err
		}
	}
	var explicit []uint16
	for _, span := range i.SNATPorts.normalized() {
		for n := int(span.first); n <= int(span.last); n++ {
			explicit = append(explicit, uint16(n))
		}
	}
	entry := poolRuntime{}
	if g := s.links[i.Name]; g != nil {
		if g.Main != r.Main || g.Addresses[0] != r.Addresses[0] || g.Private.Index == r.Private.Index {
			return fmt.Errorf("inconsistent shared bindings on %s", i.Name)
		}
		entry.geneve = g.Private.Name
	}
	if used {
		ports, err := r.ReservePool(explicit, genevePorts(c, i.Name), i.ExclusiveProtocols)
		if err != nil {
			return err
		}
		entry.ports = ports
	}
	outside := nativeInterface(r)
	next.Interfaces = append(next.Interfaces, outside)
	next.sharedPools[outside.Name] = entry
	for n := range next.Areas {
		for k := range next.Areas[n].Pools {
			p := &next.Areas[n].Pools[k]
			if p.Interface != i.Name {
				continue
			}
			p.Interface = outside.Name
			p.NextHop = privateHop(outside)
			p.Addresses = StringSet{r.Addresses[0].Addr().String()}
		}
	}
	return nil
}

func (e *Engine) stageShared(ctx context.Context, id uint32, entry poolRuntime) error {
	byProto := map[uint16]portSet{}
	for key := range entry.ports {
		byProto[key[0]] = append(byProto[key[0]], portRange{key[1], key[1]})
	}
	var protocols []uint16
	for proto := range byProto {
		protocols = append(protocols, proto)
	}
	slices.Sort(protocols)
	for _, proto := range protocols {
		for _, span := range byProto[proto].normalized() {
			if err := e.empty(ctx, fmt.Sprintf("egress-policy ports pool %d protocol %d first %d last %d", id, proto, span.first, span.last)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Query after the barrier. No worker can start using a port removed from
// the published allocation; a concurrent expiry can only delay its return.
func (s *sharedGateways) drain(ctx context.Context, e *Engine) error {
	for _, r := range s.pools {
		if !r.Draining() {
			continue
		}
		var refs struct{ Used []uplink.Resource }
		if err := e.object(ctx, "egress-policy references "+r.Addresses[0].Addr().String(), &refs); err != nil {
			return err
		}
		if refs.Used == nil {
			return fmt.Errorf("missing native port references for %s", r.Main.Name)
		}
		// Either ingress filter may collect an IP fragment before its
		// transport protocol and destination port are known.
		group := []*uplink.Relay{r}
		if transit := s.links[r.Main.Name]; transit != nil {
			group = append(group, transit)
		}
		if err := uplink.CommitFragments(group, func() (bool, error) {
			return r.TrimPool(refs.Used)
		}); err != nil {
			return fmt.Errorf("drain shared Pool on %s: %w", r.Main.Name, err)
		}
	}
	return nil
}
