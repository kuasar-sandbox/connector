package vswitch

import (
	"fmt"
	"net"

	"github.com/cilium/ebpf"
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
	// Only plan the addresses for the BPF constants. Wait for pinned
	// metadata and initialized Slots before creating either endpoint.
	b.Activating = true
	l2, err := b.PlanWorkerPair(ns)
	if err != nil {
		return nil, nil, err
	}
	if err := cfg.validatePlannedMetadata(b); err != nil {
		return nil, nil, err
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

func sharedProgramID(prog *ebpf.Program) (int, error) {
	if prog == nil {
		return 0, fmt.Errorf("missing shared ingress program")
	}
	info, err := prog.Info()
	if err != nil {
		return 0, err
	}
	id, ok := info.ID()
	if !ok || id == 0 {
		return 0, fmt.Errorf("shared ingress program ID unavailable")
	}
	return int(id), nil
}

func activateShared(cfg *Config, ns *netns.NetNS, objects *bpf.Objects, b *uplink.Binding) (string, error) {
	record := func() error {
		return updateSwitchMetadataFields(objects.Maps.Metadata, func(m *SwitchMetadata) { m.Shared = b })
	}
	if err := b.CreateWorkerPair(ns, record); err != nil {
		return "", err
	}
	id, err := sharedProgramID(objects.Programs.IngressTransit)
	if err != nil {
		return "", err
	}
	b.TransitIngress = id
	if err := ns.Do(func() error { return netlinkAttachTC(b.Private.Name, objects.Programs.IngressTransit, netlink.Ingress) }); err != nil {
		return "", err
	}
	ports := transitPorts(cfg)
	r, err := b.OpenRecorded(ports, record)
	if err != nil {
		return "", err
	}
	b.Persistent = true
	// From here on a crash may leave a guardian. Retain the TAP identity
	// until the handoff is acknowledged and the leases are published.
	if err = record(); err != nil {
		r.Release()
		return "", err
	}
	if err = r.Persist(ports); err != nil {
		r.Release()
		return "", err
	}
	b.Activating = false
	if err = record(); err != nil {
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
	ns, err := netnsGetByName(s.meta.SwitchNetnsName())
	if err != nil {
		return 0, err
	}
	defer ns.Close()
	link, err := SharedPort(s, ns, id)
	if err != nil || gateway == nil {
		return 0, err
	}
	if err := ns.Do(s.meta.Shared.CheckTransitIngress); err != nil {
		return 0, err
	}
	mtu := link.Attrs().MTU
	ip, err := s.meta.Shared.Resolve(gateway, transitRequiredMTU(s.cfg, mtu, options))
	if err != nil {
		return 0, err
	}
	return bpf.IPToUint32(ip), nil
}

func transitRequiredMTU(cfg *SwitchConfig, mtu, options int) int {
	overhead := GeneveIPOverhead
	if cfg.GeneveEncapEth != 0 {
		overhead = GeneveEthOverhead
	}
	return mtu + overhead + options
}
