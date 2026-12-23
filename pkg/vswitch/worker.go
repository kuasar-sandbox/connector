package vswitch

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"syscall"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The anchor comes first, followed by each management veth. Unlike ports,
// these links can be live while every Slot still has zero device fields.
type workerLink struct {
	Index     int    `json:"i"`
	Peer      int    `json:"p,omitempty"`
	Namespace uint64 `json:"n,omitempty"`
	// Same encoded width as Namespace. Only an absent managed peer can
	// transition to this state, before its owner publishes a new namespace.
	RetiredNamespace uint64 `json:"r,omitempty"`
}

func namespaceInode(ns *netns.NetNS) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(ns.Handle()), &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

func recordWorkerLink(m BPFMap, link nl.Link, peer *netns.NetNS) error {
	a := link.Attrs()
	stamp := workerLink{Index: a.Index, Peer: a.ParentIndex}
	if peer != nil {
		inode, err := namespaceInode(peer)
		if err != nil {
			return err
		}
		stamp.Namespace = inode
	}
	return updateSwitchMetadataFields(m, func(meta *SwitchMetadata) {
		meta.WorkerLinks = append(meta.WorkerLinks, stamp)
	})
}

// Both indices are namespace-local. A reciprocal index is insufficient if
// the peer namespace was rebound or the peer moved to another namespace.
func checkWorkerPeer(ns *netns.NetNS, link nl.Link, peer *netns.NetNS, name string, mac net.HardwareAddr, requireUp bool) error {
	p, err := netns.GetLinkInNs(peer, name)
	if err != nil {
		return fmt.Errorf("check shared peer %s: %w", name, err)
	}
	id, err := workerPeerNSID(ns, peer)
	if err != nil {
		return err
	}
	return matchWorkerPeer(link, p, name, mac, id, requireUp)
}

func workerPeerNSID(ns, peer *netns.NetNS) (int, error) {
	// Local peers have no IFLA_LINK_NETNSID, even with bind aliases.
	if ns.Handle().Equal(peer.Handle()) {
		return -1, nil
	}
	var id int
	err := ns.Do(func() error {
		var err error
		id, err = nl.GetNetNsIdByFd(int(peer.Handle()))
		if err == nil && id < 0 {
			return fmt.Errorf("shared peer namespace is not registered")
		}
		return err
	})
	return id, err
}

func matchWorkerPeer(link, p nl.Link, name string, mac net.HardwareAddr, id int, requireUp bool) error {
	if p == nil {
		return fmt.Errorf("shared peer %s missing", name)
	}
	a, b := link.Attrs(), p.Attrs()
	if link.Type() != "veth" || p.Type() != "veth" || a.Index != b.ParentIndex || a.ParentIndex != b.Index || !slices.Equal(b.HardwareAddr, mac) {
		return fmt.Errorf("shared peer %s changed", name)
	}
	if requireUp && (a.Flags&net.FlagUp == 0 || b.Flags&net.FlagUp == 0) {
		return fmt.Errorf("shared management link %s or peer %s is down", a.Name, name)
	}
	if id < 0 {
		if a.NetNsID >= 0 || b.NetNsID >= 0 {
			return fmt.Errorf("shared peer %s is not local", name)
		}
	} else if a.NetNsID != id {
		return fmt.Errorf("shared peer namespace changed for %s", name)
	}
	return nil
}

// A free veth must be available by name in the recorded port namespace.
// Allocated peers may already be inside guests. Take one snapshot per
// namespace and retry only a mismatch that could have raced a handoff.
func (m *SwitchMetadata) checkFreeWorkerPeers(metadata BPFMap, ns *netns.NetNS, name string, cfg *SwitchConfig, slots *MmappedSlots, ports []portCheck, links map[int]nl.Link) error {
	var free []portCheck
	for _, p := range ports {
		if slots.GetInnerIP(p.slotID) == InnerIPFree && SlotPortKind(slots.GetSlot(p.slotID)) == PortKindVeth {
			free = append(free, p)
		}
	}
	if len(free) == 0 {
		return nil
	}
	local := *m
	var err error
	local.PortNamespace, err = m.portNamespaceInode(metadata)
	if err != nil {
		return err
	}
	w := workerPorts{meta: &local}
	defer w.close()
	peer, err := w.portNS(nil)
	var id int
	var peers map[string]nl.Link
	if err == nil {
		id, err = workerPeerNSID(ns, peer)
	}
	if err == nil {
		err = peer.Do(func() error {
			items, err := netlinkLinkList()
			// As in the switch dump, retain usable entries. Missing or
			// inconsistent ones get an individual lookup below.
			if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
				return err
			}
			peers = make(map[string]nl.Link, len(items))
			for _, item := range items {
				peers[item.Attrs().Name] = item
			}
			return nil
		})
	}
	for _, p := range free {
		if slots.GetInnerIP(p.slotID) != InnerIPFree {
			continue
		}
		if err != nil {
			return err
		}
		dev := PortDeviceName(name, p.slotID)
		mac := GetPortMAC(cfg.SwitchMac[:], cfg.PortMac[:], p.slotID)
		if matchWorkerPeer(links[p.portIfindex], peers[dev], dev, mac, id, false) == nil {
			continue
		}
		// Both the peer ifindex and namespace ID can change on a round
		// trip through a guest between the two dumps.
		link, retry := netns.GetLinkInNs(ns, PeerDeviceName(name, p.slotID))
		if retry == nil && link.Attrs().Index != p.portIfindex {
			retry = fmt.Errorf("shared port %d changed index", p.slotID+1)
		}
		if retry == nil {
			retry = checkWorkerPeer(ns, link, peer, dev, mac, false)
		}
		if retry != nil && slots.GetInnerIP(p.slotID) == InnerIPFree {
			return retry
		}
	}
	return nil
}

// An administrative DOWN removes direct routes. Restoring UP alone does
// not restore the path back to the management ingress program.
func checkManagementRoutes(dev string, index, plane int, cfg *SwitchConfig) error {
	routes, err := nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{LinkIndex: index}, nl.RT_FILTER_OIF)
	if err != nil {
		return fmt.Errorf("list shared management routes for %s: %w", dev, err)
	}
	metric := managementRouteMetric(plane)
	nets := floatingReturnNets(bpf.Uint32ToIP(cfg.FloatingIpBase), cfg.GenerationBits)
	if len(nets) == 0 {
		return fmt.Errorf("invalid shared management return range for %s", dev)
	}
	for _, dst := range nets {
		found := false
		for _, r := range routes {
			if r.Table != unix.RT_TABLE_MAIN || r.LinkIndex != index || r.Priority != metric || r.Type != unix.RTN_UNICAST ||
				len(r.Gw) != 0 || r.Via != nil || len(r.MultiPath) != 0 || r.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
				continue
			}
			if (r.Dst == nil && dst.String() == "0.0.0.0/0") || (r.Dst != nil && r.Dst.String() == dst.String()) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("shared management return route %s dev %s metric %d missing", dst, dev, metric)
		}
	}
	return nil
}

func (me MgmtExtractMeta) openPeerNamespace() (*netns.NetNS, error) {
	if me.NetNS == "" {
		return netnsGetCurrent()
	}
	return netnsGetByName(me.NetNS)
}

// A moved switch end disappears from both its original name and index.
// Do not mistake that for a completed deletion while its peer survives.
func (me MgmtExtractMeta) checkPeerRemoved(stamp workerLink) error {
	if stamp.RetiredNamespace != 0 && stamp.Namespace == 0 {
		return nil
	}
	peer, err := me.openPeerNamespace()
	if errors.Is(err, netns.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer peer.Close()
	inode, err := namespaceInode(peer)
	if err != nil {
		return err
	}
	if stamp.Namespace != inode {
		return fmt.Errorf("management peer %s namespace changed", me.Dev)
	}
	return peer.Do(func() error {
		if _, err := nl.LinkByIndex(stamp.Peer); !netlink.IsLinkNotExist(err) {
			return fmt.Errorf("cannot confirm removal of management peer %s", me.Dev)
		}
		return nil
	})
}

type linkCheck uint8

const (
	checkRemoval linkCheck = iota
	checkReadiness
	checkProvision
)

func (m *SwitchMetadata) checkWorkerLinks(ns *netns.NetNS, name string, cfg *SwitchConfig, check linkCheck) error {
	return m.checkWorkerLinkRange(ns, name, cfg, check, 0, m.MgmtCount()+1)
}

// The anchor belongs to the port plane. Report its health independently
// from the management devices, including on a switch without management.
func (m *SwitchMetadata) checkWorkerLinkRange(ns *netns.NetNS, name string, cfg *SwitchConfig, check linkCheck, first, end int) error {
	require := check != checkRemoval
	if len(m.WorkerLinks) > m.MgmtCount()+1 || (require && len(m.WorkerLinks) < end) {
		return fmt.Errorf("incomplete shared Worker link record")
	}
	if ns == nil {
		for i, me := range m.MgmtExtracts {
			if i+1 < len(m.WorkerLinks) {
				if err := me.checkPeerRemoved(m.WorkerLinks[i+1]); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// Active older switches have the planned address but no saved index.
	// During activation an unrecorded name may still be an unrelated link
	// that predates LinkAdd. The rollback scan handles marked links only.
	for i := first; i < end; i++ {
		recorded := i < len(m.WorkerLinks)
		if !recorded && (m.ManagedStarting || (m.Shared != nil && m.Shared.Activating)) {
			break
		}
		var stamp workerLink
		if recorded {
			stamp = m.WorkerLinks[i]
		}
		dev := name + "-dummy"
		if i > 0 {
			dev = fmt.Sprintf("%s-m%d", name, i-1)
		}
		link, err := netnsGetLinkInNs(ns, dev)
		if netlink.IsLinkNotExist(err) && !require {
			if !recorded {
				continue
			}
			// A previous cleanup may have succeeded before unpinning.
			if err := ns.Do(func() error {
				_, err := nl.LinkByIndex(stamp.Index)
				if netlink.IsLinkNotExist(err) {
					return nil
				}
				return fmt.Errorf("cannot confirm absence of shared link %s", dev)
			}); err != nil {
				return err
			}
			if i > 0 {
				if err := m.MgmtExtracts[i-1].checkPeerRemoved(stamp); err != nil {
					return err
				}
			}
			continue
		}
		if err != nil {
			return err
		}
		a := link.Attrs()
		if stamp.RetiredNamespace != 0 {
			return fmt.Errorf("management link %s remains after namespace loss", dev)
		}
		if recorded && (a.Index != stamp.Index || a.ParentIndex != stamp.Peer) {
			return fmt.Errorf("shared link %s changed index or peer", dev)
		}
		if len(m.LinkOwner) != 6 || !slices.Equal(a.HardwareAddr, workerLinkMAC(m.LinkOwner, i)) {
			return fmt.Errorf("shared link %s changed", dev)
		}
		if i == 0 {
			if link.Type() != "dummy" && !isTAP(link) {
				return fmt.Errorf("shared anchor %s changed", dev)
			}
			// The anchor must keep the filter alive after the last port
			// is released. A different link can still hold the block now.
			if require {
				if err := ns.Do(func() error { return netlink.CheckIngressBlock(a.Index, PortIngressBlockID) }); err != nil {
					return fmt.Errorf("shared anchor %s: %w", dev, err)
				}
			}
			continue
		}
		me := m.MgmtExtracts[i-1]
		// Managed port provisioning can run outside the original owner.
		// The slot only uses the switch device. An unnamed management
		// peer cannot be resolved relative to the host provisioner.
		if check == checkProvision && m.Shared == nil && me.NetNS == "" {
			if link.Type() != "veth" || a.Group != MgmtLinkGroup || a.Flags&net.FlagUp == 0 {
				return fmt.Errorf("management device %s changed or down", dev)
			}
			if err := ns.Do(func() error { return netlink.CheckIngressProgram(link, m.IngressMX, "tc_ingress_mx") }); err != nil {
				return err
			}
			continue
		}
		peer, err := me.openPeerNamespace()
		if err != nil {
			return err
		}
		defer peer.Close()
		inode, err := namespaceInode(peer)
		if err != nil || (recorded && inode != stamp.Namespace) || a.Group != MgmtLinkGroup {
			return fmt.Errorf("shared management peer %s changed", me.Dev)
		}
		if err := checkWorkerPeer(ns, link, peer, me.Dev, MgmtMAC(cfg.SwitchMac[:], i-1), require); err != nil {
			return err
		}
		if require {
			if err := peer.Do(func() error {
				return checkManagementRoutes(me.Dev, a.ParentIndex, i-1, cfg)
			}); err != nil {
				return err
			}
			if err := ns.Do(func() error {
				return netlink.CheckIngressProgram(link, m.IngressMX, "tc_ingress_mx")
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func isTAP(link nl.Link) bool {
	tap, ok := link.(*nl.Tuntap)
	return ok && tap.Mode == nl.TUNTAP_MODE_TAP
}

// Persist one random owner per switch, not one metadata entry per Slot.
// Include the kind so an interrupted mode change can account for both ends.
// Veth creation accepts the local address atomically. Keep the guest MAC
// unchanged and use a separate range from the anchor and management links.
func workerVethMAC(owner net.HardwareAddr, id uint32) net.HardwareAddr {
	mac := slices.Clone(owner)
	mac[1] ^= 1
	mac[4] ^= byte(id >> 8)
	mac[5] ^= byte(id)
	return mac
}

func workerPortName(name string, id uint32, kind PortKind) string {
	if kind == PortKindVeth {
		return PeerDeviceName(name, id)
	}
	return TapDeviceName(name, id)
}
func portMarker(owner net.HardwareAddr, id uint32, kind PortKind) string {
	if len(owner) != 6 {
		return ""
	}
	if kind == PortKindVeth {
		return workerVethMAC(owner, id).String()
	}
	return fmt.Sprintf("connector:%s:%s:%d", owner, kind, id)
}

func checkWorkerPort(name string, meta *SwitchMetadata, cfg *SwitchConfig, id uint32, kind PortKind, l nl.Link) error {
	a := l.Attrs()
	alias := portMarker(meta.LinkOwner, id, kind)
	valid := false
	switch kind {
	case PortKindTap:
		valid = a.Alias == alias && a.Name == TapDeviceName(name, id) && isTAP(l) && slices.Equal(a.HardwareAddr, GetPortMAC(cfg.SwitchMac[:], cfg.PortMac[:], id))
	case PortKindVeth:
		valid = a.HardwareAddr.String() == alias && a.Name == PeerDeviceName(name, id) && l.Type() == "veth" && a.ParentIndex != 0
	}
	if !valid || a.Group != PortLinkGroup || alias == "" {
		return fmt.Errorf("cannot verify %s port %s for slot %d", meta.transitMode(), a.Name, id)
	}
	return nil
}

type workerPorts struct {
	name    string
	meta    *SwitchMetadata
	cfg     *SwitchConfig
	ns      *netns.NetNS
	peer    *netns.NetNS
	index   map[int]nl.Link
	names   map[string]nl.Link
	markers map[string]nl.Link
}

func inspectWorkerPorts(ns *netns.NetNS, name string, meta *SwitchMetadata, cfg *SwitchConfig) (*workerPorts, error) {
	if len(meta.LinkOwner) != 6 {
		return nil, fmt.Errorf("missing switch port owner")
	}
	w := &workerPorts{name: name, meta: meta, cfg: cfg, ns: ns, index: make(map[int]nl.Link), names: make(map[string]nl.Link), markers: make(map[string]nl.Link)}
	err := ns.Do(func() error {
		links, err := netlinkLinkList()
		if err != nil {
			return err
		}
		for _, l := range links {
			a := l.Attrs()
			w.index[a.Index] = l
			w.names[a.Name] = l
			marker := a.Alias
			if l.Type() == "veth" {
				marker = a.HardwareAddr.String()
			}
			if marker != "" {
				if _, ok := w.markers[marker]; ok {
					w.markers[marker] = nil
				} else {
					w.markers[marker] = l
				}
			}
		}
		return nil
	})
	return w, err
}

func (w *workerPorts) close() {
	if w.peer != nil {
		w.peer.Close()
	}
}

func (w *workerPorts) portNS(m BPFMap) (*netns.NetNS, error) {
	if w.peer != nil {
		return w.peer, nil
	}
	if w.meta.PortNetNS == "" {
		return nil, fmt.Errorf("port-netns is required for veth-mode provision")
	}
	p, err := netnsGetByName(w.meta.PortNetNS)
	if err != nil {
		return nil, err
	}
	w.peer = p
	inode, err := namespaceInode(p)
	if err != nil {
		return nil, err
	}
	if w.meta.PortNamespace == 0 && m != nil {
		if err := updateSwitchMetadataFields(m, func(meta *SwitchMetadata) { meta.PortNamespace = inode }); err != nil {
			return nil, err
		}
		w.meta.PortNamespace = inode
	}
	if inode != w.meta.PortNamespace {
		return nil, fmt.Errorf("shared port namespace changed")
	}
	return p, nil
}

func (w *workerPorts) verify(l nl.Link, id uint32, kind PortKind) error {
	if err := checkWorkerPort(w.name, w.meta, w.cfg, id, kind, l); err != nil {
		return err
	}
	// A managed peer can be in a guest after force-reserve. Its
	// switch end has a per-generation MAC. Provision also checks
	// peer placement before reusing the link.
	if kind == PortKindVeth && w.meta.Shared != nil {
		peer, err := w.portNS(nil)
		if err != nil {
			return err
		}
		return checkWorkerPeer(w.ns, l, peer, PortDeviceName(w.name, id), GetPortMAC(w.cfg.SwitchMac[:], w.cfg.PortMac[:], id), false)
	}
	return nil
}

// All recorded selectors must agree. With no published index, a marked
// device may still exist if the last provisioner stopped before the Slot write.
func (w *workerPorts) find(id uint32, kind PortKind, idx uint32, requested bool) (nl.Link, error) {
	alias := portMarker(w.meta.LinkOwner, id, kind)
	l, marked := w.markers[alias]
	if idx == 0 && !marked && !requested {
		return nil, nil
	}
	name := workerPortName(w.name, id, kind)
	if !marked && w.index[int(idx)] == nil && w.names[name] == nil {
		return nil, nil
	}
	if l == nil || w.names[name] != l || idx != 0 && w.index[int(idx)] != l {
		if w.meta.ManagedPorts {
			return nil, fmt.Errorf("cannot verify managed port %s (ifindex %d)", name, idx)
		}
		return nil, fmt.Errorf("shared port %s identity conflict (ifindex %d)", name, idx)
	}
	if err := w.verify(l, id, kind); err != nil {
		return nil, err
	}
	return l, nil
}

func (w *workerPorts) verifiedPort(id uint32, kind PortKind, idx int) (nl.Link, error) {
	l, err := netns.GetLinkInNs(w.ns, workerPortName(w.name, id, kind))
	if err != nil {
		return nil, fmt.Errorf("verify shared port %d: %w", id+1, err)
	}
	if l.Attrs().Index != idx {
		return nil, fmt.Errorf("shared port %d index changed", id+1)
	}
	return l, w.verify(l, id, kind)
}

func (w *workerPorts) recheck(id uint32, kind PortKind, idx int) error {
	_, err := w.verifiedPort(id, kind, idx)
	return err
}

func checkPortUp(id uint32, l nl.Link) error {
	if l.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("port %d is administratively down", id+1)
	}
	return nil
}

// A prior LinkAdd may have succeeded without the subsequent LinkSetUp.
// Only repair Reserved ports after verifying both ends. Carrier may be
// absent until a guest opens its TAP or configures its veth.
func (w *workerPorts) ensurePortUp(id uint32, kind PortKind, idx int) error {
	l, err := w.verifiedPort(id, kind, idx)
	if err != nil {
		return err
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		if err := w.ns.Do(func() error { return netlinkSetPortUp(l) }); err != nil {
			return fmt.Errorf("bring up port %d: %w", id+1, err)
		}
		l, err = w.verifiedPort(id, kind, idx)
		if err != nil {
			return err
		}
	}
	return checkPortUp(id, l)
}

type slotDevice struct {
	id    uint32
	kind  PortKind
	index uint32
}

// A Reserved Slot may have received a new index but not its mode.
// Inspect both kinds so an interrupted change cannot strand the old link.
func (w *workerPorts) inspectSlot(m *Maps, id uint32, slot *SlotItem, requested *PortKind) ([]slotDevice, error) {
	mode := SlotPortKind(slot)
	if slot.Ifindex != 0 {
		if mode != PortKindTap && mode != PortKindVeth {
			return nil, fmt.Errorf("invalid slot %d mode", id)
		}
		if _, err := reverseSlot(m.IfindexToSlot, slot.Ifindex, id); err != nil {
			return nil, err
		}
		if atomic.LoadUint32(&slot.InnerIp) == InnerIPReserved {
			current := w.index[int(slot.Ifindex)]
			if current != nil {
				for _, kind := range []PortKind{PortKindTap, PortKindVeth} {
					if w.markers[portMarker(w.meta.LinkOwner, id, kind)] == current {
						mode = kind
					}
				}
			}
		}
	}
	var found []slotDevice
	for _, kind := range []PortKind{PortKindTap, PortKindVeth} {
		var idx uint32
		if mode == kind {
			idx = slot.Ifindex
		}
		l, err := w.find(id, kind, idx, requested != nil && *requested == kind)
		if err != nil {
			return nil, err
		}
		if l == nil {
			continue
		}
		key := uint32(l.Attrs().Index)
		if key != slot.Ifindex {
			if _, err := reverseSlot(m.IfindexToSlot, key, id); err != nil {
				return nil, err
			}
		}
		found = append(found, slotDevice{id, kind, key})
	}
	return found, nil
}

func (w *workerPorts) releasePlan(ctx *switchContext) (func(int) error, []portIfaceToDel, error) {
	devices := make(map[int]slotDevice)
	var pending []portIfaceToDel
	// Verify the entire inventory before the first reservation or delete.
	for id := uint32(0); id < w.cfg.N_ports; id++ {
		slot := ctx.mmapSlots.GetSlot(id)
		ports, err := w.inspectSlot(ctx.maps, id, slot, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, p := range ports {
			devices[int(p.index)] = p
			if p.index != slot.Ifindex {
				pending = append(pending, portIfaceToDel{slotID: id, ifindex: p.index})
			}
		}
	}
	remove := func(idx int) error {
		p, ok := devices[idx]
		if !ok {
			return nil
		} // already absent; never delete a new occupant
		if err := w.recheck(p.id, p.kind, idx); err != nil {
			return fmt.Errorf("port device changed during cleanup: %w", err)
		}
		return netlinkDelLinkByIndexInNs(w.ns, idx)
	}
	return remove, pending, nil
}

// Check the block once per inventory or provision batch, and once for the
// selected port at admission. Neither return nor teardown requires a live filter.
func (m *SwitchMetadata) checkPortFilter() error {
	if m.Shared != nil {
		return netlink.CheckBlockProgram(PortIngressBlockID, m.IngressNX)
	}
	if !netlinkHasBlockFilter(PortIngressBlockID) {
		return fmt.Errorf("shared ingress block filter missing")
	}
	return nil
}

// CheckTapPort verifies the persistent endpoint on both sides of
// TUNSETIFF. Opening by name alone can create a new, unconnected TAP.
func CheckTapPort(sw Interface, ns *netns.NetNS, id uint32) error {
	if ns == nil || id >= sw.Config().N_ports {
		return fmt.Errorf("invalid TAP port %d", id+1)
	}
	slot := sw.MmapSlots().GetSlot(id)
	idx := atomic.LoadUint32(&slot.Ifindex)
	if idx == 0 || SlotPortKind(slot) != PortKindTap {
		return fmt.Errorf("port %d: %w", id+1, ErrPortNotProvisioned)
	}
	meta := sw.Metadata()
	if meta.Shared != nil {
		_, err := SharedPort(sw, ns, id)
		return err
	}
	if err := meta.checkManagedStart(); err != nil {
		return err
	}
	link, err := netnsGetLinkInNs(ns, TapDeviceName(sw.Name(), id))
	if err != nil {
		return err
	}
	if uint32(link.Attrs().Index) != idx {
		return fmt.Errorf("TAP port %d index changed", id+1)
	}
	if err := requireReverseSlot(sw.Maps().IfindexToSlot, idx, id); err != nil {
		return err
	}
	if meta.ManagedPorts {
		err = checkWorkerPort(sw.Name(), meta, sw.Config(), id, PortKindTap, link)
	} else {
		err = verifyManagedReuse(sw, ns, nil, id, PortKindTap, int(idx), link)
	}
	if err != nil {
		return err
	}
	if err := checkPortUp(id, link); err != nil {
		return err
	}
	return ns.Do(func() error {
		if err := netlink.CheckIngressBlock(int(idx), PortIngressBlockID); err != nil {
			return err
		}
		return meta.checkPortFilter()
	})
}

// SharedPort verifies the switch endpoint and its reverse entry before a
// shared port is published, moved or opened by the TAP fd service.
func SharedPort(sw Interface, ns *netns.NetNS, id uint32) (nl.Link, error) {
	link, err := sharedEndpoint(sw, ns, id, false)
	if err != nil {
		return nil, err
	}
	if err := checkPortUp(id, link); err != nil {
		return nil, err
	}
	if err := ns.Do(func() error {
		if err := netlink.CheckIngressBlock(link.Attrs().Index, PortIngressBlockID); err != nil {
			return err
		}
		return sw.Metadata().checkPortFilter()
	}); err != nil {
		return nil, fmt.Errorf("shared port %d: %w", id+1, err)
	}
	return link, nil
}

// A damaged qdisc prevents publication but must not strand an owned peer.
func sharedEndpoint(sw Interface, ns *netns.NetNS, id uint32, returning bool) (nl.Link, error) {
	meta, cfg := sw.Metadata(), sw.Config()
	if meta.Shared == nil || ns == nil || id >= cfg.N_ports {
		return nil, fmt.Errorf("invalid shared port %d", id+1)
	}
	if err := meta.Shared.CheckWorkerNamespaces(ns); err != nil {
		return nil, err
	}
	slot := sw.MmapSlots().GetSlot(id)
	idx := atomic.LoadUint32(&slot.Ifindex)
	// Only a locked, explicit return of a Reserved port can tolerate a
	// missing entry. Conflicts and lookup errors are never recoverable here.
	if returning {
		if _, err := reverseSlot(sw.Maps().IfindexToSlot, idx, id); err != nil {
			return nil, err
		}
	} else if err := requireReverseSlot(sw.Maps().IfindexToSlot, idx, id); err != nil {
		return nil, err
	}
	kind := SlotPortKind(slot)
	link, err := netns.GetLinkInNs(ns, workerPortName(sw.Name(), id, kind))
	if err != nil {
		return nil, err
	}
	if uint32(link.Attrs().Index) != idx {
		return nil, fmt.Errorf("shared port %d index changed", id+1)
	}
	if err := checkWorkerPort(sw.Name(), meta, cfg, id, kind, link); err != nil {
		return nil, err
	}
	return link, nil
}

// Open can predate the first veth provision. Only read our own generation
// and never update the snapshot shared by concurrent SDK calls.
func (m *SwitchMetadata) portNamespaceInode(metadata BPFMap) (uint64, error) {
	if m.PortNamespace != 0 {
		return m.PortNamespace, nil
	}
	current, err := getSwitchMetadataFn(metadata)
	if err != nil {
		return 0, fmt.Errorf("read port namespace: %w", err)
	}
	if !slices.Equal(current.LinkOwner, m.LinkOwner) || current.PortNetNS != m.PortNetNS {
		return 0, fmt.Errorf("shared port owner changed")
	}
	return current.PortNamespace, nil
}

// A successful provision only proves the peer at that instant. Check the
// actual endpoints again at handoff, then move by the verified source
// index. A name lookup after this check could select a replacement.
func (s *switchContext) movePort(id uint32, ports, source, target *netns.NetNS, returning, automatic bool) error {
	name := PortDeviceName(s.name, id)
	if s.meta.Shared != nil {
		expected, err := s.meta.portNamespaceInode(s.maps.Metadata)
		if err != nil {
			return err
		}
		inode, err := namespaceInode(ports)
		if err != nil || expected != inode {
			return fmt.Errorf("shared port namespace changed")
		}
	}
	ns, err := netnsGetByName(s.meta.SwitchNetNS)
	if err != nil {
		return err
	}
	defer ns.Close()
	var link nl.Link
	if s.meta.Shared != nil {
		link, err = sharedEndpoint(s, ns, id, returning)
	} else {
		link, err = s.managedEndpoint(ns, id, returning)
	}
	if err != nil {
		return err
	}
	peer, err := lookupPortPeer(source, name, automatic && s.meta.Shared == nil)
	if err != nil {
		return err
	}
	peerNS, err := workerPeerNSID(ns, source)
	if err != nil {
		return err
	}
	if err := matchWorkerPeer(link, peer, name, GetPortMAC(s.cfg.SwitchMac[:], s.cfg.PortMac[:], id), peerNS, false); err != nil {
		return err
	}
	if target == nil {
		return nil
	}
	return source.Do(func() error { return nl.LinkSetNsFd(peer, int(target.Handle())) })
}

// Only skip an absent source. A missing switch end or a failure at
// the destination is not a reason to try another slot.
func lookupPortPeer(source *netns.NetNS, name string, skipAbsent bool) (nl.Link, error) {
	peer, err := netnsGetLinkInNs(source, name)
	if err == nil {
		return peer, nil
	}
	if skipAbsent && netlink.IsLinkNotExist(err) {
		return nil, fmt.Errorf("%w: %w", errPeerAway, err)
	}
	return nil, fmt.Errorf("inspect source %s: %w", name, err)
}

func (s *switchContext) managedEndpoint(ns *netns.NetNS, id uint32, returning bool) (nl.Link, error) {
	slot := s.mmapSlots.GetSlot(id)
	idx := atomic.LoadUint32(&slot.Ifindex)
	if returning {
		if _, err := reverseSlot(s.maps.IfindexToSlot, idx, id); err != nil {
			return nil, err
		}
	} else if err := requireReverseSlot(s.maps.IfindexToSlot, idx, id); err != nil {
		return nil, err
	}
	link, err := netnsGetLinkInNs(ns, PeerDeviceName(s.name, id))
	if err != nil {
		return nil, err
	}
	a := link.Attrs()
	if SlotPortKind(slot) != PortKindVeth || uint32(a.Index) != idx || link.Type() != "veth" || a.Group != PortLinkGroup || a.ParentIndex == 0 {
		return nil, fmt.Errorf("managed port %d changed", id+1)
	}
	if s.meta.ManagedPorts {
		if err := checkWorkerPort(s.name, s.meta, s.cfg, id, PortKindVeth, link); err != nil {
			return nil, err
		}
	}
	return link, nil
}
