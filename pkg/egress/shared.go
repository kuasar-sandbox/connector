package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
)

// Each AF_PACKET interface has its own FIB. The other end of this logical
// /31 is a static L2 adjacency; no IPv4 address is added on Linux.
func privateHop(i Interface) string {
	ip := netip.MustParsePrefix(i.Address).Addr().As4()
	ip[3] ^= 1
	return netip.AddrFrom4(ip).String()
}

type sharedGateways struct {
	wg      sync.WaitGroup
	links   map[string]*uplink.Relay
	paths   map[string]poolPath
	pools   map[string]*uplink.Relay
	all     []*uplink.Relay
	pending *uplink.Binding
	state   string
	journal *sharedJournal
	owners  uplink.FragmentOwners
}

func (s *sharedGateways) record(bindings []*uplink.Binding) error {
	if s.journal != nil {
		return s.journal.save(bindings)
	}
	// Keep the existing shared.json array readable across process restarts.
	raw, err := json.Marshal(bindings)
	if err != nil {
		return err
	}
	return writeOutput(s.state, raw)
}

func (s *sharedGateways) close() error {
	defer s.owners.Close()
	if s.journal != nil {
		for _, r := range s.all {
			r.Release()
		}
		return s.journal.cleanup()
	}
	var errs []error
	if s.pending != nil {
		if err := s.pending.Remove(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, r := range s.all {
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 && (len(s.all) != 0 || s.pending != nil) {
		if err := os.Remove(s.state); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func genevePorts(c *Config, name string) []uint16 {
	var ranges portSet
	for _, a := range c.Attachments {
		if a.Interface != name {
			continue
		}
		if a.Locator == "port" {
			ranges = append(ranges, a.GenevePorts...)
		} else {
			ranges = append(ranges, portRange{6081, 6081})
		}
	}
	var ports []uint16
	for _, r := range ranges.normalized() {
		for port := int(r.first); port <= int(r.last); port++ {
			ports = append(ports, uint16(port))
		}
	}
	return ports
}

// Called with the gateway's exclusive runtime lock held. A killed process
// leaves inert classic TC filters: delete only recorded program/device IDs.
func sharedSetup(c *Config, journal *sharedJournal) (*sharedGateways, error) {
	s := &sharedGateways{paths: map[string]poolPath{}, links: map[string]*uplink.Relay{}, pools: map[string]*uplink.Relay{}, state: filepath.Join(c.RuntimeDir, "shared.json")}
	s.journal = journal
	raw, err := os.ReadFile(s.state)
	if err == nil {
		if journal != nil {
			return nil, errors.New("unexpected runtime-only shared state, recover before deployment")
		}
		var stale []*uplink.Binding
		if err = json.Unmarshal(raw, &stale); err != nil {
			return nil, err
		}
		for _, b := range stale {
			if b == nil {
				return nil, errors.New("invalid runtime gateway binding")
			}
			current, err := uplink.InspectForCleanup(b.Main.Name)
			if err != nil {
				return nil, err
			}
			saved, err := identify(b)
			if err != nil {
				return nil, err
			}
			if owner, err := identify(current); err != nil || owner != saved {
				return nil, fmt.Errorf("runtime gateway %s identity changed", b.Main.Name)
			}
		}
		if err = cleanBindings(stale); err != nil {
			return nil, err
		}
		if err = os.Remove(s.state); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	var bindings []*uplink.Binding
	for _, i := range c.Interfaces {
		if !i.shared() {
			continue
		}
		ports := genevePorts(c, i.Name)
		// Migrating the last Pool leaves an admitted, idle exit. Match
		// reload on cold start. outside reserves sockets only for live Pools.
		usesPool := len(ports) == 0 || len(i.SNATPorts) != 0 || poolUses(c, i.Name)
		var first *uplink.Binding
		for _, pool := range []bool{false, true} {
			if (pool && !usesPool) || (!pool && len(ports) == 0) {
				continue
			}
			b, err := uplink.Inspect(i.Name, nil)
			if err != nil {
				_ = s.close()
				return nil, err
			}
			if len(b.Addresses) != 1 {
				_ = s.close()
				return nil, fmt.Errorf("ambiguous shared gateway %s: %v", i.Name, b.Addresses)
			}
			if first == nil {
				owners, err := b.ClaimFragments()
				if err != nil {
					return nil, errors.Join(err, s.close())
				}
				s.owners = append(s.owners, owners...)
				first = b
			} else if b.Main != first.Main || b.Namespace != first.Namespace || b.Addresses[0] != first.Addresses[0] {
				return nil, errors.Join(errors.New("shared interface changed between roles"), s.close())
			}
			if journal != nil && !journal.owns(b) {
				_ = s.close()
				return nil, fmt.Errorf("shared gateway %s changed before attachment", i.Name)
			}
			b.Pool = pool
			bindings = append(bindings, b)
			s.pending = b
			record := func() error { return s.record(bindings) }
			if err = b.CreateGatewayPair(record); err != nil {
				return nil, errors.Join(err, s.close())
			}
			r, err := b.OpenRecorded(ports, record)
			if err != nil {
				return nil, errors.Join(err, s.close())
			}
			s.all = append(s.all, r)
			s.pending = nil
			if pool {
				s.pools[i.Name] = r
			} else {
				s.links[i.Name] = r
			}
		}
	}
	return s, nil
}

func nativeInterface(r *uplink.Relay) Interface {
	return Interface{Name: r.Private.Name, Address: netip.PrefixFrom(r.Addresses[0].Addr(), 31).String(), MTU: uplink.ReceiveMTU}
}

// Resolve the public configuration into an independent native candidate.
// Source files and the configuration used for rollback retain public names.
func (s *sharedGateways) materialize(c *Config) (*Config, error) {
	if len(s.all) == 0 {
		for _, i := range c.Interfaces {
			if i.shared() {
				return nil, errors.New("adding a shared uplink requires restart")
			}
		}
		return c, nil
	}
	next := *c
	next.Interfaces = nil
	next.Areas = append([]Area(nil), c.Areas...)
	for i := range next.Areas {
		next.Areas[i].Pools = append([]Pool(nil), c.Areas[i].Pools...)
	}
	next.sharedPools = map[string]poolRuntime{}
	next.Attachments = append([]Attachment(nil), c.Attachments...)
	count := 0
	for _, i := range c.Interfaces {
		if !i.shared() {
			next.Interfaces = append(next.Interfaces, i)
			continue
		}
		if outside := s.pools[i.Name]; outside != nil {
			if err := s.outside(c, &next, i, outside); err != nil {
				return nil, err
			}
			count++
		} else if len(i.SNATPorts) != 0 || poolUses(c, i.Name) {
			return nil, errors.New("adding a shared Pool interface requires restart")
		}
		r := s.links[i.Name]
		if r == nil {
			if len(genevePorts(c, i.Name)) > 0 {
				return nil, errors.New("adding a shared ingress requires restart")
			}
			continue
		}
		if err := r.Check(); err != nil {
			return nil, err
		}
		count++
		private := nativeInterface(r)
		next.Interfaces = append(next.Interfaces, private)
		for k := range next.Attachments {
			a := &next.Attachments[k]
			if a.Interface != i.Name {
				continue
			}
			// Keep an explicit ceiling. An omitted MTU takes the private
			// interface limit at validation. refresh installs the live path
			// bound before publish and updates it independently on link events.
			a.Interface = private.Name
			a.NextHop = privateHop(private)
		}
	}
	if count != len(s.all) {
		return nil, errors.New("removing a shared uplink requires restart")
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	return &next, nil
}

func (s *sharedGateways) reserve(c *Config) error {
	for name, r := range s.links {
		if err := r.Reserve(genevePorts(c, name)); err != nil {
			return err
		}
	}
	return nil
}

func (s *sharedGateways) publish(c, native *Config) error {
	for _, r := range s.pools {
		if err := r.ActivatePool(native.sharedPools[r.Private.Name].ports); err != nil {
			return err
		}
	}
	for name, r := range s.links {
		if err := r.Publish(genevePorts(c, name)); err != nil {
			return err
		}
	}
	return nil
}

type fragmentFailure struct {
	relay *uplink.Relay
	err   error
}

func (s *sharedGateways) run(ctx context.Context) <-chan fragmentFailure {
	failed := make(chan fragmentFailure, len(s.all))
	for _, r := range s.all {
		s.wg.Go(func() {
			if err := r.Fragments(ctx); err != nil {
				failed <- fragmentFailure{r, err}
			}
		})
	}
	return failed
}
