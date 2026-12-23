package vswitch

import (
	"fmt"

	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
)

// Resolve each participating namespace once. A missing namespace can only
// be rebuilt by the owner after proving its recorded inode disappeared.
func (plan *managedStop) checkReplacement(old *switchContext, inventory *workerPorts) error {
	next := plan.next
	type snapshot struct {
		ns    *netns.NetNS
		links map[string]nl.Link
	}
	spaces := map[string]snapshot{}
	defer func() {
		for _, s := range spaces {
			if s.ns != nil {
				s.ns.Close()
			}
		}
	}()
	get := func(name string) (snapshot, error) {
		if name == "" {
			name = plan.owner
		}
		if s, ok := spaces[name]; ok {
			return s, nil
		}
		if plan.missing[name] != 0 {
			return snapshot{}, nil
		}
		var ns *netns.NetNS
		var err error
		if name == "" {
			ns, err = netnsGetCurrent()
		} else {
			ns, err = netnsGetByName(name)
		}
		if err != nil {
			return snapshot{}, err
		}
		if inventory != nil && name == next.SwitchNetNS {
			if !ns.Handle().Equal(inventory.ns.Handle()) {
				ns.Close()
				return snapshot{}, fmt.Errorf("switch namespace changed before repair")
			}
			s := snapshot{ns: ns, links: inventory.names}
			spaces[name] = s
			return s, nil
		}
		s := snapshot{ns: ns, links: map[string]nl.Link{}}
		spaces[name] = s
		err = ns.Do(func() error {
			links, err := netlinkLinkList()
			if err != nil {
				return err
			}
			for _, l := range links {
				s.links[l.Attrs().Name] = l
			}
			return nil
		})
		return s, err
	}
	sw, err := get(next.SwitchNetNS)
	if err != nil {
		return err
	}
	if sw.ns == nil {
		return fmt.Errorf("missing switch namespace %s", next.SwitchNetNS)
	}
	if anchor := sw.links[next.DummyDeviceName()]; anchor != nil && old == nil {
		return fmt.Errorf("switch target %s is occupied", next.DummyDeviceName())
	}
	// Recorded links were verified by releasePorts. Activation can also
	// stop after LinkAdd but before the index stamp. Apply the same removal
	// checks to those switch names and their actual management peers.
	type endpoint struct{ ns, name string }
	owned := map[endpoint]int{}
	if old != nil {
		m := old.meta
		if m.ManagedStarting {
			pending := *m
			pending.ManagedStarting = false
			if err := pending.checkWorkerLinkRange(sw.ns, next.Name, old.cfg, checkRemoval, len(m.WorkerLinks), m.MgmtCount()+1); err != nil {
				return err
			}
		}
		for i, me := range m.MgmtExtracts {
			dev := next.MgmtDeviceName(i)
			link := sw.links[dev]
			if link == nil {
				continue
			}
			if i+1 < len(m.WorkerLinks) && m.WorkerLinks[i+1].RetiredNamespace != 0 {
				continue
			}
			ns := me.NetNS
			if ns == "" {
				ns = plan.owner
			}
			owned[endpoint{next.SwitchNetNS, dev}] = link.Attrs().Index
			owned[endpoint{ns, me.Dev}] = link.Attrs().ParentIndex
		}
	}
	for i, me := range next.MgmtExtracts {
		ns := me.NetNS
		if ns == "" {
			ns = plan.owner
		}
		for _, ep := range []endpoint{{next.SwitchNetNS, next.MgmtDeviceName(i)}, {ns, me.Dev}} {
			space, err := get(ep.ns)
			if err != nil {
				return err
			}
			if l := space.links[ep.name]; l != nil && (l.Type() != "veth" || owned[ep] != l.Attrs().Index) {
				return fmt.Errorf("management target %s/%s is occupied", ep.ns, ep.name)
			}
		}
	}
	var ports snapshot
	if next.DefaultMode == PortKindVeth {
		ports, err = get(next.PortNetNS)
		if err != nil {
			return err
		}
	}
	for i := range int(next.NumPorts) {
		id := uint32(i)
		name := workerPortName(next.Name, id, next.DefaultMode)
		link := sw.links[name]
		peer := ports.links[next.PortDeviceName(i)]
		if link == nil && peer == nil {
			continue
		}
		if link == nil || old == nil || id >= old.cfg.N_ports {
			return fmt.Errorf("port target %s or %s is occupied", name, next.PortDeviceName(i))
		}
		if inventory != nil {
			// The release plan includes marked devices even when the slot
			// write was interrupted. Do not extend this to unmarked names.
			verified := inventory.markers[portMarker(old.meta.LinkOwner, id, next.DefaultMode)]
			if verified == nil || verified.Attrs().Index != link.Attrs().Index {
				return fmt.Errorf("port target %s is occupied", name)
			}
			if err := checkWorkerPort(next.Name, old.meta, old.cfg, id, next.DefaultMode, link); err != nil {
				return err
			}
		} else {
			slot := old.mmapSlots.GetSlot(id)
			if slot.Ifindex != uint32(link.Attrs().Index) || SlotPortKind(slot) != next.DefaultMode {
				return fmt.Errorf("legacy port target %s is occupied", name)
			}
			if next.DefaultMode == PortKindVeth && ports.ns == nil {
				return fmt.Errorf("cannot verify legacy peer %s without port namespace", next.PortDeviceName(i))
			}
			if err := verifyManagedReuse(old, sw.ns, ports.ns, id, next.DefaultMode, link.Attrs().Index, link); err != nil {
				return err
			}
		}
		if peer != nil {
			peerNS, err := workerPeerNSID(sw.ns, ports.ns)
			if err != nil {
				return err
			}
			if err := matchWorkerPeer(link, peer, next.PortDeviceName(i), GetPortMAC(old.cfg.SwitchMac[:], old.cfg.PortMac[:], id), peerNS, false); err != nil {
				return err
			}
		}
	}
	return nil
}
