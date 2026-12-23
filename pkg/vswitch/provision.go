package vswitch

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/cilium/ebpf"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
)

// mgmtInfo holds per-mgmt-extract device info for slot writes.
type mgmtInfo struct {
	ifindex int
	mac     net.HardwareAddr
	cidrs   []MgmtCIDR
}

// writeSlotDeviceInfo writes port ifindex, mgmt CIDRs, and transit info to a slot.
func writeSlotDeviceInfo(mmapSlots *MmappedSlots, slotID uint32, ifindex int, mgmtInfos []mgmtInfo, transitIfindex int, transitIP uint32) {
	mmapSlots.UpdateSlotFields(slotID, func(slot *SlotItem) {
		slot.Ifindex = uint32(ifindex)
		slot.MgmtCidrCount = 0
		for _, mi := range mgmtInfos {
			for _, cidr := range mi.cidrs {
				if slot.MgmtCidrCount >= MaxMgmtCIDRPerSlot {
					break
				}
				if slot.MgmtCidrCount == 0 {
					slot.MgmtCidrs0 = cidr
				} else {
					slot.MgmtCidrsExt[slot.MgmtCidrCount-1] = cidr
				}
				slot.MgmtCidrCount++
			}
		}
		slot.TransitIfindex = uint32(transitIfindex)
		slot.TransitIp = transitIP
	})
}

// Existing devices are namespace-local. A matching name or even a
// matching ifindex can denote a management peer, Transit, or a foreign
// device. Check the port role before modifying its qdisc or slot.
func checkManagedReuse(sw Interface, ns, portNS *netns.NetNS, id uint32, kind PortKind, index int) error {
	name := workerPortName(sw.Name(), id, kind)
	link, err := netnsGetLinkInNs(ns, name)
	if err != nil {
		return err
	}
	if err := verifyManagedReuse(sw, ns, portNS, id, kind, index, link); err != nil {
		return err
	}
	// Generation-tagged ports use ensurePortUp after installing clsact.
	// An older managed switch can also have an interrupted LinkSetUp.
	if sw.Metadata().ManagedPorts || link.Attrs().Flags&net.FlagUp != 0 {
		return nil
	}
	if err := netnsDoFn(ns, func() error { return netlinkSetPortUp(link) }); err != nil {
		return fmt.Errorf("bring up managed port %s: %w", name, err)
	}
	link, err = netnsGetLinkInNs(ns, name)
	if err != nil {
		return err
	}
	if err := verifyManagedReuse(sw, ns, portNS, id, kind, index, link); err != nil {
		return err
	}
	return checkPortUp(id, link)
}

func verifyManagedReuse(sw Interface, ns, portNS *netns.NetNS, id uint32, kind PortKind, index int, link netlink.Link) error {
	name := workerPortName(sw.Name(), id, kind)
	a := link.Attrs()
	var err error
	meta := sw.Metadata()
	if index <= 0 || a.Index != index || a.Name != name || name == meta.TransitDev {
		return fmt.Errorf("device %s is not the expected managed port", name)
	}
	for _, l := range meta.WorkerLinks {
		if l.Index == index {
			return fmt.Errorf("port %s conflicts with switch infrastructure", name)
		}
	}
	var mapped bool
	if reverse := sw.Maps().IfindexToSlot; reverse != nil {
		mapped, err = reverseSlot(reverse, uint32(index), id)
		if err != nil {
			return err
		}
	}
	cfg := sw.Config()
	mac := GetPortMAC(cfg.SwitchMac[:], cfg.PortMac[:], id)
	if kind == PortKindTap {
		slot := sw.MmapSlots().GetSlot(id)
		// The TUN creation path can leave group zero on an existing TAP.
		// Require both the exact retained slot and its expected MAC.
		if !isTAP(link) || (a.Group != 0 && a.Group != PortLinkGroup) || !slices.Equal(a.HardwareAddr, mac) || slot.Ifindex != uint32(index) || SlotPortKind(slot) != PortKindTap {
			return fmt.Errorf("cannot verify managed TAP %s", name)
		}
		return nil
	}
	if link.Type() != "veth" || a.Group != PortLinkGroup || a.ParentIndex == 0 {
		return fmt.Errorf("cannot verify managed veth %s", name)
	}
	err = checkWorkerPeerFn(ns, link, portNS, PortDeviceName(sw.Name(), id), mac, false)
	if !netlink.IsLinkNotExist(err) {
		return err
	}
	// A forced reservation does not move a guest's veth back. Permit
	// reuse of the original switch end only when both maps agree and
	// the peer is outside the port namespace, not just renamed in it.
	slot := sw.MmapSlots().GetSlot(id)
	if !mapped || slot.Ifindex != uint32(index) || SlotPortKind(slot) != PortKindVeth || a.NetNsID < 0 {
		return err
	}
	portID, idErr := workerPeerNSID(ns, portNS)
	if idErr != nil {
		return idErr
	}
	if a.NetNsID == portID {
		return err
	}
	return nil
}

// An unmarked legacy switch has no independent proof for a second
// endpoint after a crash. Never reconstruct its old index from a slot
// which may already point at the new device.
func checkLegacyTransition(sw Interface, ns, ports *netns.NetNS, id uint32, next PortKind) (bool, error) {
	slot := sw.MmapSlots().GetSlot(id)
	other := PortKindTap
	if next == PortKindTap {
		other = PortKindVeth
	}
	name := workerPortName(sw.Name(), id, other)
	old, err := netnsGetLinkInNs(ns, name)
	if netlink.IsLinkNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if SlotPortKind(slot) != other || old.Attrs().Index != int(slot.Ifindex) {
		return false, fmt.Errorf("cannot verify legacy port %s after interrupted mode change, drain and rebuild the switch", name)
	}
	if err := verifyManagedReuse(sw, ns, ports, id, other, int(slot.Ifindex), old); err != nil {
		return false, err
	}
	return true, nil
}

// provisionVethSlot creates (or reuses) a veth pair for a single slot in the
// switch namespace and attaches the shared TC ingress block. Returns the switch-
// side peer ifindex. Reuse verifies both endpoints.
//
// Requires the port netns to exist; caller must have set it up via openPortNetns.
func provisionVethSlot(switchNs, portNs *netns.NetNS, sw Interface, slotID uint32, w *workerPorts) (int, error) {
	switchName, cfg := sw.Name(), sw.Config()
	portName := fmt.Sprintf("%s-p%d", switchName, slotID+1)
	peerName := fmt.Sprintf("%s-n%d", switchName, slotID+1)
	peerMAC := GetPortMAC(cfg.SwitchMac[:], cfg.PortMac[:], slotID)

	// Idempotent: reuse existing peer if present.
	var mac net.HardwareAddr
	if w != nil {
		mac = workerVethMAC(w.meta.LinkOwner, slotID)
	}
	if existing, err := netlinkGetLinkIndexInNs(switchNs, peerName); err == nil {
		if w != nil {
			if err := w.recheck(slotID, PortKindVeth, existing); err != nil {
				return 0, err
			}
		}
		if sw.Metadata().Shared == nil {
			if err := checkManagedReuse(sw, switchNs, portNs, slotID, PortKindVeth, existing); err != nil {
				return 0, err
			}
		}
		if err := netnsDoFn(switchNs, func() error {
			return netlinkAddClsactWithBlock(existing, PortIngressBlockID)
		}); err != nil {
			return 0, fmt.Errorf("ensure clsact on existing veth peer: %w", err)
		}
		return existing, nil
	} else if !netlink.IsLinkNotExist(err) {
		return 0, fmt.Errorf("inspect existing veth peer: %w", err)
	}

	spec := netlink.VethSpec{
		Name:        peerName,
		MACAddr:     mac,
		PeerName:    portName,
		PeerNsFd:    int(portNs.Handle()),
		PeerMACAddr: peerMAC,
		Group:       PortLinkGroup,
	}
	if err := netnsDoFn(switchNs, func() error {
		return netlinkCreateVethPairs([]netlink.VethSpec{spec})
	}); err != nil {
		return 0, fmt.Errorf("failed to create veth: %w", err)
	}

	var newIfindex int
	if err := netnsDoFn(switchNs, func() error {
		link, err := netlinkLinkByName(peerName)
		if err != nil {
			return err
		}
		if w != nil {
			if err := checkWorkerPort(switchName, w.meta, cfg, slotID, PortKindVeth, link); err != nil {
				return err
			}
		}
		newIfindex = link.Attrs().Index
		return netlinkAddClsactWithBlock(newIfindex, PortIngressBlockID)
	}); err != nil {
		return 0, fmt.Errorf("failed to add clsact: %w", err)
	}
	return newIfindex, nil
}

// provisionTapSlot creates (or reuses) a persistent tap device for a single
// slot in the switch namespace and attaches the shared TC ingress block.
// Returns the tap's ifindex. The tap is created persistent so that
// connector-ctl vswitch owns its lifecycle (provision creates, stop deletes).
//
// Marked ports verify the current generation before touching clsact.
func provisionTapSlot(switchNs *netns.NetNS, sw Interface, slotID uint32, w *workerPorts) (int, error) {
	switchName, cfg := sw.Name(), sw.Config()
	tapName := fmt.Sprintf("%s-t%d", switchName, slotID+1)
	portMAC := GetPortMAC(cfg.SwitchMac[:], cfg.PortMac[:], slotID)

	// Idempotent: reuse existing tap if present.
	alias := ""
	if w != nil {
		alias = portMarker(w.meta.LinkOwner, slotID, PortKindTap)
	}
	if existing, err := netlinkGetLinkIndexInNs(switchNs, tapName); err == nil {
		if w != nil {
			if err := w.recheck(slotID, PortKindTap, existing); err != nil {
				return 0, err
			}
		} else if err := checkManagedReuse(sw, switchNs, nil, slotID, PortKindTap, existing); err != nil {
			return 0, err
		}
		if err := netnsDoFn(switchNs, func() error {
			return netlinkAddClsactWithBlock(existing, PortIngressBlockID)
		}); err != nil {
			return 0, fmt.Errorf("ensure clsact on existing tap: %w", err)
		}
		return existing, nil
	} else if !netlink.IsLinkNotExist(err) {
		return 0, fmt.Errorf("inspect existing tap: %w", err)
	}

	ifindex, err := netlinkCreateTapInNs(switchNs, netlink.TapSpec{
		Name:    tapName,
		Alias:   alias,
		MACAddr: portMAC,
		// MTU intentionally not set here: SwitchConfig (BPF map) does not carry
		// the user-facing MTU. The tap inherits the kernel default
		// (defaultPortMTU),
		// matching how veth provision behaves when --mtu is unspecified.
		// MTU is reported in open-port metadata by reading it back from the
		// netdev, which is the single source of truth.
		Group: PortLinkGroup,
	})
	if err != nil {
		return 0, fmt.Errorf("create tap: %w", err)
	}
	if w != nil {
		if err := w.recheck(slotID, PortKindTap, ifindex); err != nil {
			return 0, err
		}
	}
	if err := netnsDoFn(switchNs, func() error {
		return netlinkAddClsactWithBlock(ifindex, PortIngressBlockID)
	}); err != nil {
		// Tap was created but we couldn't attach clsact — clean up so the next
		// retry sees a clean state instead of a half-provisioned device.
		if w == nil {
			_ = netlinkDeleteTapInNs(switchNs, tapName)
		}
		return 0, fmt.Errorf("add clsact on tap: %w", err)
	}
	return ifindex, nil
}

// deleteOldSlotDeviceByIfindex removes a stale device left over from a
// previous mode by ifindex. Called AFTER the new-mode device is successfully
// created and the slot points at the new ifindex; this ordering means a
// transient error during create leaves the old device intact (slot stays
// usable in its previous mode for a retry) instead of corrupting state.
//
// The slot.Ifindex field is NOT modified here — the caller has already
// overwritten it with the new device's ifindex in the unified tail.
func deleteOldSlotDeviceByIfindex(sw Interface, switchNs *netns.NetNS, slotID, oldIfindex uint32) error {
	if oldIfindex == 0 {
		return nil
	}
	// Clear the reverse map entry first, but only if it still points at THIS
	// slot — guards against the old ifindex having been reassigned to an
	// unrelated slot in between.
	if sw.Maps().IfindexToSlot != nil {
		var stored uint32
		if err := sw.Maps().IfindexToSlot.Lookup(oldIfindex, &stored); err == nil && stored == slotID {
			_ = sw.Maps().IfindexToSlot.Delete(oldIfindex)
		}
	}
	// Delete the device. For veth this also auto-deletes the sandbox-side
	// peer (kernel pairs them); for tap this fully removes the device.
	if err := netnsDoFn(switchNs, func() error {
		if err := netlinkDelLinkByIndex(int(oldIfindex)); err != nil {
			if netlink.IsLinkNotExist(err) {
				return nil
			}
			return err
		}
		return nil
	}); err != nil {
		return fmt.Errorf("delete stale device ifindex=%d: %w", oldIfindex, err)
	}
	return nil
}

// reverseSlot checks the map used by the TC ingress classifier. The control
// lock serializes provisioning and release, but a previous process may have
// stopped after writing the Slot and before inserting the reverse key.
func reverseSlot(m *ebpf.Map, idx, slot uint32) (bool, error) {
	if m == nil || idx == 0 {
		return false, fmt.Errorf("slot %d has no reverse index", slot)
	}
	var owner uint32
	if err := m.Lookup(idx, &owner); err != nil {
		if bpf.IsKeyNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("lookup ifindex_to_slot[%d]: %w", idx, err)
	}
	if owner != slot {
		return false, fmt.Errorf("ifindex_to_slot[%d] points to slot %d, expected %d", idx, owner, slot)
	}
	return true, nil
}

func requireReverseSlot(m *ebpf.Map, idx, slot uint32) error {
	found, err := reverseSlot(m, idx, slot)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("ifindex_to_slot[%d] missing for slot %d", idx, slot)
	}
	return nil
}

func ensureReverseSlot(m *ebpf.Map, idx, slot uint32) error {
	if found, err := reverseSlot(m, idx, slot); err != nil || found {
		return err
	}
	if err := m.Update(idx, slot, ebpf.UpdateNoExist); err != nil {
		if errors.Is(err, ebpf.ErrKeyExist) {
			return requireReverseSlot(m, idx, slot)
		}
		return fmt.Errorf("update ifindex_to_slot for slot %d: %w", slot, err)
	}
	return nil
}

// ProvisionPorts creates veth devices for Reserved slots and transitions them to Free.
// It operates incrementally: successfully provisioned slots remain Free even if a later
// slot fails. Failed slots stay Reserved and can be retried by calling ProvisionPorts again.
// Each slot transitions: Reserved → (create veth + TC attach + write ifindex) → Free.
// This is idempotent: already-Free/Allocated slots are skipped.
func ProvisionPorts(switchName string, opts ProvisionOptions) (*ProvisionOutput, error) {
	return provisionPorts(switchName, opts, nil)
}

func provisionPorts(switchName string, opts ProvisionOptions, start *StartOutput) (*ProvisionOutput, error) {
	if opts.Mode != PortKindTap && opts.Mode != PortKindVeth {
		return nil, fmt.Errorf("unsupported port mode %d", opts.Mode)
	}
	// Acquire control lock (ensures bpffs is mounted)
	lock, err := acquireControlLockFn(switchName)
	if err != nil {
		return nil, fmt.Errorf("failed to acquire control lock: %w", err)
	}
	defer lock.Release()

	// Open switch context
	sw, err := Open(switchName)
	if err != nil {
		return nil, err
	}
	defer sw.Close()

	cfg := sw.Config()
	if opts.Port < 0 || uint64(opts.Port) > uint64(cfg.N_ports) {
		return nil, fmt.Errorf("port %d: %w (max %d)", opts.Port, ErrPortOutOfRange, cfg.N_ports)
	}
	if opts.Count < 0 {
		return nil, fmt.Errorf("count must be non-negative")
	}
	if opts.Port != 0 && opts.Count != 0 {
		return nil, fmt.Errorf("count and port are mutually exclusive")
	}
	meta := sw.Metadata()
	if err := meta.checkManagedStart(); err != nil {
		return nil, err
	}
	mmapSlots := sw.MmapSlots()

	// Get switch namespace
	switchNs, err := netnsGetByName(meta.SwitchNetnsName())
	if err != nil {
		return nil, fmt.Errorf("failed to get switch netns: %w", err)
	}
	defer switchNs.Close()
	var w *workerPorts
	if meta.LinkOwner != nil && meta.Shared == nil {
		if err := meta.checkWorkerLinks(switchNs, switchName, cfg, checkProvision); err != nil {
			return nil, err
		}
	}
	if b := meta.Shared; b != nil {
		if err := b.CheckWorkerNamespaces(switchNs); err != nil {
			return nil, err
		}
		if err := meta.checkWorkerLinks(switchNs, switchName, cfg, checkReadiness); err != nil {
			return nil, err
		}
	}
	if meta.Shared != nil || meta.ManagedPorts {
		w, err = inspectWorkerPorts(switchNs, switchName, meta, cfg)
		if err != nil {
			return nil, err
		}
		defer w.close()
	}

	// Port namespace is only required for veth mode. Open it lazily so that
	// tap-only provisioning works without --port-netns being configured.
	// portNsName == "" means no port netns; lookup is deferred until we hit
	// a veth slot in the loop.
	portNsName := meta.PortNetnsName()
	var portNs *netns.NetNS
	defer func() {
		if portNs != nil && meta.Shared == nil {
			portNs.Close()
		}
	}()
	openPortNetns := func() error {
		if portNs != nil {
			return nil
		}
		if portNsName == "" {
			return fmt.Errorf("port-netns is required for veth-mode provision but switch has none configured")
		}
		if meta.Shared != nil {
			var err error
			portNs, err = w.portNS(sw.Maps().Metadata)
			return err
		}
		ns, err := netnsGetByName(portNsName)
		if err != nil {
			return fmt.Errorf("failed to get port netns: %w", err)
		}
		portNs = ns
		return nil
	}

	// Pre-query mgmt info for slot writes
	// Existing switches can carry metadata written before validation.
	var mgmtInfos []mgmtInfo
	routes := 0
	for i, me := range meta.MgmtExtracts {
		routes += len(me.ServiceRoutes)
		if routes > int(MaxMgmtCIDRPerSlot) || i >= int(MaxMgmtCIDRPerSlot) {
			return nil, fmt.Errorf("too many retained mgmt-extract CIDRs or entries (max %d)", MaxMgmtCIDRPerSlot)
		}
		mgmtName := fmt.Sprintf("%s-m%d", switchName, i)
		mgmtIfindex, err := netlinkGetLinkIndexInNs(switchNs, mgmtName)
		if err != nil {
			return nil, fmt.Errorf("failed to get ifindex for mgmt device %s: %w", mgmtName, err)
		}
		mgmtDevMAC := MgmtMAC(cfg.SwitchMac[:], i)

		var cidrs []MgmtCIDR
		for _, routeStr := range me.ServiceRoutes {
			_, ipnet, err := net.ParseCIDR(routeStr)
			if err != nil {
				return nil, fmt.Errorf("failed to parse mgmt service route %s: %w", routeStr, err)
			}
			if err := validateMgmtRoute(ipnet); err != nil {
				return nil, fmt.Errorf("invalid retained mgmt service route %s: %w", routeStr, err)
			}
			cidr := MgmtCIDR{
				Ip:      bpf.IPToUint32(ipnet.IP),
				Mask:    bpf.MaskToUint32(ipnet.Mask),
				Ifindex: uint32(mgmtIfindex),
			}
			cidr.SetMgmtMacAddr(mgmtDevMAC)
			cidrs = append(cidrs, cidr)
		}
		mgmtInfos = append(mgmtInfos, mgmtInfo{
			ifindex: mgmtIfindex,
			mac:     mgmtDevMAC,
			cidrs:   cidrs,
		})
	}

	// Pre-query transit info for slot writes
	var transitIfindex int
	var transitIP uint32
	if b := meta.Shared; b != nil {
		if b.Activating {
			return nil, fmt.Errorf("shared Transit activation incomplete")
		}
		if err := switchNs.Do(meta.checkPortFilter); err != nil {
			return nil, err
		}
		if err := switchNs.Do(b.CheckTransitIngress); err != nil {
			return nil, err
		}
		if err := b.Check(); err != nil {
			return nil, err
		}
		idx, err := netlinkGetLinkIndexInNs(switchNs, b.Private.Name)
		if err != nil || idx != b.Private.Index {
			return nil, fmt.Errorf("shared Transit endpoint %s missing or replaced", b.Private.Name)
		}
		transitIfindex = idx
	} else if meta.TransitDevName() != "" {
		var err error
		transitIfindex, err = netlinkGetLinkIndexInNs(switchNs, meta.TransitDevName())
		if err != nil {
			return nil, fmt.Errorf("failed to get ifindex for transit device %s: %w", meta.TransitDevName(), err)
		}
		// Read transit IP from metadata (CIDR format, e.g. "192.168.1.2/24")
		if meta.TransitDevAddrStr() == "" {
			return nil, fmt.Errorf("transit device %s configured but transit address missing in metadata", meta.TransitDevName())
		}
		ip, _, err := net.ParseCIDR(meta.TransitDevAddrStr())
		if err != nil {
			return nil, fmt.Errorf("failed to parse transit address %s from metadata: %w", meta.TransitDevAddrStr(), err)
		}
		transitIP = bpf.IPToUint32(ip)
	}

	provisioned := 0
	startTime := time.Now()
	lastProgressTime := startTime
	const progressInterval = 5 * time.Second

	for slotID := uint32(0); slotID < cfg.N_ports; slotID++ {
		// Filter by specific port if requested
		if opts.Port > 0 && slotID != uint32(opts.Port-1) {
			continue
		}

		// Only provision Reserved slots
		if mmapSlots.GetInnerIP(slotID) != InnerIPReserved {
			continue
		}

		// Mode-switch handling: record the existing device's ifindex (if any)
		// so we can delete it AFTER the new-mode device is up and the slot
		// points to it. This ordering means a transient error during create
		// leaves the slot in its previous mode (recoverable) instead of
		// in a half-state with no device.
		existingSlot := mmapSlots.GetSlot(slotID)
		existingMode := SlotPortKind(existingSlot)
		oldIfindex := existingSlot.Ifindex
		isModeSwitch := oldIfindex != 0 && existingMode != opts.Mode
		stale := oldIfindex
		staleMode := existingMode
		if w != nil {
			devices, err := w.inspectSlot(sw.Maps(), slotID, existingSlot, &opts.Mode)
			if err != nil {
				return nil, err
			}
			isModeSwitch = false
			for _, d := range devices {
				if d.kind != opts.Mode {
					stale, staleMode, isModeSwitch = d.index, d.kind, true
				}
			}
		} else if oldIfindex != 0 {
			if isModeSwitch && existingMode == PortKindVeth {
				if err := openPortNetns(); err != nil {
					return nil, err
				}
			}
			var err error
			isModeSwitch, err = checkLegacyTransition(sw, switchNs, portNs, slotID, opts.Mode)
			if err != nil {
				return nil, err
			}
		}

		// Create (or reuse, if idempotent) the device for the requested mode.
		// Names of veth (<sw>-pX/-nX) and tap (<sw>-tX) don't collide, so the
		// old and new devices can coexist briefly during a mode switch.
		var newIfindex int
		var err error
		switch opts.Mode {
		case PortKindVeth:
			if err := openPortNetns(); err != nil {
				return nil, err
			}
			newIfindex, err = provisionVethSlot(switchNs, portNs, sw, slotID, w)
		case PortKindTap:
			newIfindex, err = provisionTapSlot(switchNs, sw, slotID, w)
		default:
			return nil, fmt.Errorf("slot %d: unsupported mode %s", slotID, opts.Mode)
		}
		if err != nil {
			// Create failed before we touched anything else → old device (if
			// any) is intact, slot still points at it. Caller can retry.
			return nil, fmt.Errorf("slot %d: %w", slotID, err)
		}

		if w == nil && oldIfindex != 0 && uint32(newIfindex) == oldIfindex && existingMode != opts.Mode {
			return nil, fmt.Errorf("ambiguous legacy port %d mode, drain and rebuild the switch", slotID+1)
		}
		if b := meta.Shared; b != nil {
			if err := w.recheck(slotID, opts.Mode, newIfindex); err != nil {
				return nil, err
			}
			name := TapDeviceName(switchName, slotID)
			if opts.Mode == PortKindVeth {
				name = PeerDeviceName(switchName, slotID)
				if err = netlinkSetMTUInNs(portNs, fmt.Sprintf("%s-p%d", switchName, slotID+1), b.PortMTU); err != nil {
					return nil, fmt.Errorf("shared port MTU: %w", err)
				}
			}
			if err = netlinkSetMTUInNs(switchNs, name, b.PortMTU); err != nil {
				return nil, fmt.Errorf("shared port MTU: %w", err)
			}
		}
		if w != nil {
			if err := w.ensurePortUp(slotID, opts.Mode, newIfindex); err != nil {
				return nil, err
			}
		}
		// ── Unified tail: update slot and reverse index in correct order ──

		// Step 1: Delete stale reverse entry (avoid old mapping lingering)
		if uint32(newIfindex) != oldIfindex && sw.Maps().IfindexToSlot != nil {
			if oldIfindex != 0 {
				var storedSlot uint32
				if err := sw.Maps().IfindexToSlot.Lookup(oldIfindex, &storedSlot); err == nil && storedSlot == slotID {
					_ = sw.Maps().IfindexToSlot.Delete(oldIfindex)
				}
			}
		}

		// Step 2: Write slot device info (port + mgmt + transit + mode)
		writeSlotDeviceInfo(mmapSlots, slotID, newIfindex, mgmtInfos, transitIfindex, transitIP)
		mmapSlots.UpdateSlotFields(slotID, func(s *SlotItem) {
			s.Mode = uint8(opts.Mode)
		})

		// Step 3: Even if the index did not change, a retry must complete
		// the reverse mapping before making this Slot available.
		if sw.Maps().IfindexToSlot != nil || w != nil {
			if err := ensureReverseSlot(sw.Maps().IfindexToSlot, uint32(newIfindex), slotID); err != nil {
				return nil, err
			}
		}

		// Step 4: never publish the replacement with an unconfirmed
		// cleanup. Marked devices can be rediscovered on retry.
		if isModeSwitch {
			if stale == uint32(newIfindex) {
				return nil, fmt.Errorf("slot %d: stale and replacement indexes coincide", slotID)
			}
			if w != nil {
				if err := w.recheck(slotID, staleMode, int(stale)); err != nil {
					return nil, err
				}
			}
			if err := deleteOldSlotDeviceByIfindex(sw, switchNs, slotID, stale); err != nil {
				return nil, err
			}
			if w != nil {
				if err := w.ensurePortUp(slotID, opts.Mode, newIfindex); err != nil {
					return nil, err
				}
			}
		}

		// CAS(Reserved → Free) with retry
		for {
			if mmapSlots.TryUnreserve(slotID) {
				break
			}
			current := mmapSlots.GetInnerIP(slotID)
			if current == InnerIPFree {
				break // Already free
			}
			if current != InnerIPReserved {
				return nil, fmt.Errorf("slot %d: unexpected state %#x during provision", slotID, current)
			}
			// Still Reserved, retry
		}

		provisioned++

		// Progress reporting
		if now := time.Now(); now.Sub(lastProgressTime) >= progressInterval {
			elapsed := now.Sub(startTime).Seconds()
			fmt.Fprintf(os.Stderr, "[info] provision progress: %d ports (%.1fs elapsed)\n", provisioned, elapsed)
			lastProgressTime = now
		}

		if opts.Count > 0 && provisioned >= opts.Count {
			break
		}
	}

	used, reserved, available := mmapSlots.CountSlots()
	if start != nil {
		start.PortsUsed, start.PortsReserved, start.PortsAvailable = used, reserved, available
	}

	return &ProvisionOutput{
		Provisioned: provisioned,
		Total:       int(cfg.N_ports),
		Available:   int(available),
	}, nil
}

// getExistingSwitch returns StartOutput for an existing switch after validating config.
