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
	wg    sync.WaitGroup
	links map[string]*uplink.Relay
	state string
}

func (s *sharedGateways) close() error {
	var errs []error
	for _, r := range s.links {
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 && len(s.links) != 0 {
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
func sharedSetup(c *Config) (*sharedGateways, error) {
	s := &sharedGateways{links: map[string]*uplink.Relay{}, state: filepath.Join(c.RuntimeDir, "shared.json")}
	raw, err := os.ReadFile(s.state)
	if err == nil {
		var stale []uplink.Binding
		if err = json.Unmarshal(raw, &stale); err != nil {
			return nil, err
		}
		for _, b := range stale {
			if err = b.Remove(); err != nil {
				return nil, err
			}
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
		b, err := uplink.Inspect(i.Name, nil)
		if err != nil {
			_ = s.close()
			return nil, err
		}
		if len(b.Addresses) != 1 {
			_ = s.close()
			return nil, fmt.Errorf("ambiguous shared gateway %s: %v", i.Name, b.Addresses)
		}
		if err = b.CreatePair(nil); err != nil {
			_ = s.close()
			return nil, err
		}
		r, err := b.Open(genevePorts(c, i.Name))
		if err != nil {
			_ = b.Remove()
			_ = s.close()
			return nil, err
		}
		s.links[i.Name] = r
		bindings = append(bindings, b)
		raw, err = json.Marshal(bindings)
		if err == nil {
			err = writeOutput(s.state, raw)
		}
		if err != nil {
			_ = s.close()
			return nil, err
		}
	}
	return s, nil
}

// Resolve the public configuration into an independent native candidate.
// Source files and the configuration used for rollback retain public names.
func (s *sharedGateways) materialize(c *Config) (*Config, error) {
	if len(s.links) == 0 {
		for _, i := range c.Interfaces {
			if i.shared() {
				return nil, errors.New("adding a shared uplink requires restart")
			}
		}
		return c, nil
	}
	next := *c
	next.Interfaces = append([]Interface(nil), c.Interfaces...)
	next.Attachments = append([]Attachment(nil), c.Attachments...)
	count := 0
	for n, i := range c.Interfaces {
		if !i.shared() {
			continue
		}
		r := s.links[i.Name]
		if r == nil {
			return nil, errors.New("changing a shared uplink requires restart")
		}
		if err := r.Check(); err != nil {
			return nil, err
		}
		count++
		mtu, err := r.MTU()
		if err != nil {
			return nil, err
		}
		private := Interface{Name: r.Private.Name, Address: netip.PrefixFrom(r.Addresses[0].Addr(), 31).String(), MTU: uplink.ReceiveMTU}
		next.Interfaces[n] = private
		for k := range next.Attachments {
			a := &next.Attachments[k]
			if a.Interface != i.Name {
				continue
			}
			if a.MTU == 0 {
				a.MTU = uint32(mtu)
			}
			if a.MTU > uint32(mtu) {
				return nil, fmt.Errorf("attachment %s exceeds shared MTU %d", a.Name, mtu)
			}
			a.Interface = private.Name
			a.NextHop = privateHop(private)
		}
	}
	if count != len(s.links) {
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

func (s *sharedGateways) publish(c *Config) error {
	for name, r := range s.links {
		if err := r.Publish(genevePorts(c, name)); err != nil {
			return err
		}
	}
	return nil
}

func (s *sharedGateways) run(ctx context.Context) <-chan error {
	failed := make(chan error, len(s.links))
	for _, r := range s.links {
		s.wg.Go(func() {
			if err := r.Fragments(ctx); err != nil {
				failed <- err
			}
		})
	}
	return failed
}
