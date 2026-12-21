package vswitch

import (
	"fmt"
	"net"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
)

func transitAddress(c *Config) string {
	if c.TransitAddr == nil {
		return ""
	}
	return c.TransitAddr.String()
}
func transitNextHop(c *Config) string {
	if c.TransitNexthop == nil {
		return ""
	}
	return c.TransitNexthop.String()
}

func prepareShared(cfg *Config, ns *netns.NetNS) (*uplink.Binding, *bpf.Objects, error) {
	b, err := uplink.Inspect(cfg.TransitDev, cfg.TransitAddr)
	if err != nil {
		return nil, nil, err
	}
	b.Limit = cfg.TransitDevMTU
	mtu, err := b.MTU()
	if err != nil {
		return nil, nil, err
	}
	overhead := GeneveIPOverhead
	if cfg.GeneveEncapEth {
		overhead = GeneveEthOverhead
	}
	if cfg.GeneveLocator == GeneveLocatorTLV {
		overhead += geneveTLVLocatorWireLen
	}
	b.PortMTU = min(defaultPortMTU, mtu-overhead)
	if cfg.MTU > 0 {
		b.PortMTU = cfg.MTU
	}
	if b.PortMTU < 68 || b.PortMTU+overhead > mtu {
		return nil, nil, fmt.Errorf("shared transit MTU %d cannot carry port MTU %d plus %d", mtu, b.PortMTU, overhead)
	}
	b.NextHop = transitNextHop(cfg)
	if err = b.CreatePair(ns); err != nil {
		return nil, nil, err
	}
	l2 := [13]byte{1}
	for i, s := range []string{b.Host.MAC, b.Private.MAC} {
		mac, err := net.ParseMAC(s)
		if err != nil {
			return b, nil, err
		}
		copy(l2[1+i*6:], mac)
	}
	objects, err := bpf.LoadTransitObjects(l2, b.Peer)
	return b, objects, err
}

func transitPorts(c *Config) []uint16 {
	if c.GeneveLocator != GeneveLocatorPort {
		return []uint16{GeneveStandardPort}
	}
	ports := make([]uint16, c.NumPorts)
	for i := range ports {
		ports[i] = c.GenevePortBase + uint16(i)
	}
	return ports
}

func activateShared(cfg *Config, ns *netns.NetNS, objects *bpf.Objects, b *uplink.Binding) (string, error) {
	if err := ns.Do(func() error { return netlinkAttachTC(b.Private.Name, objects.Programs.IngressTransit, netlink.Ingress) }); err != nil {
		return "", err
	}
	ports := transitPorts(cfg)
	r, err := b.Open(ports)
	if err != nil {
		return "", err
	}
	b.Persistent = true
	if err = updateSwitchMetadataFields(objects.Maps.Metadata, func(m *SwitchMetadata) { m.Shared = b }); err != nil {
		b.Persistent = false
		r.Close()
		return "", err
	}
	if err = r.Persist(ports); err != nil {
		b.Persistent = false
		r.Close()
		return "", err
	}
	if len(b.Addresses) == 1 {
		return b.Addresses[0].Addr().String(), nil
	}
	return "", nil
}

// Resolve after claiming the slot and again for the definitive SetPortUp.
// A deferred attachment can change its gateway, source and option length.
func (s *switchContext) transitSource(id uint32, kind PortKind, gateway net.IP, options int) (uint32, error) {
	if s.meta == nil || s.meta.Shared == nil {
		if options != 0 {
			return 0, validateAttachMTUFn(s, id, kind, options)
		}
		return 0, nil
	}
	if gateway == nil {
		return 0, nil
	}
	ns, err := netnsGetByName(s.meta.SwitchNetnsName())
	if err != nil {
		return 0, err
	}
	defer ns.Close()
	name := PeerDeviceName(s.name, id)
	if kind == PortKindTap {
		name = TapDeviceName(s.name, id)
	}
	mtu, err := netlinkGetMTUInNs(ns, name)
	if err != nil {
		return 0, fmt.Errorf("shared Transit port %s MTU: %w", name, err)
	}
	overhead := GeneveIPOverhead
	if s.cfg.GeneveEncapEth != 0 {
		overhead = GeneveEthOverhead
	}
	ip, err := s.meta.Shared.Resolve(gateway, mtu+overhead+options)
	if err != nil {
		return 0, err
	}
	return bpf.IPToUint32(ip), nil
}
