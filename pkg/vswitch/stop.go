package vswitch

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
)

func countAllocatedSlots(mmapSlots *MmappedSlots, nPorts uint32) uint32 {
	var count uint32
	for i := uint32(0); i < nPorts; i++ {
		if IsSlotAllocated(mmapSlots.GetInnerIP(i)) {
			count++
		}
	}
	return count
}

// Attach can claim a Free slot without the control lock, even after the
// initial count. Only a successful CAS or an existing reservation gives us
// ownership. On a safe release conflict, put back just our reservations.
func reserveFreeSlots(slots *MmappedSlots, nPorts uint32, force bool) error {
	var claimed []uint32
	for i := uint32(0); i < nPorts; i++ {
		if slots.GetInnerIP(i) == InnerIPReserved {
			continue
		}
		if slots.TryReserve(i, InnerIPFree) {
			if !force {
				claimed = append(claimed, i)
			}
			continue
		}
		if !force {
			for _, id := range claimed {
				slots.TryRelease(id, InnerIPReserved)
			}
			return fmt.Errorf("port %d was claimed during release: %w", i+1, ErrPortsInUse)
		}
	}
	return nil
}

// reserveAllSlots reserves all non-Reserved slots (Free and Allocated).
func reserveAllSlots(mmapSlots *MmappedSlots, nPorts uint32) {
RESERVE_ALL:
	for {
		for i := uint32(0); i < nPorts; i++ {
			innerIP := mmapSlots.GetInnerIP(i)
			if innerIP != InnerIPReserved {
				if !mmapSlots.TryReserve(i, innerIP) {
					continue RESERVE_ALL // CAS failed, restart
				}
			}
		}
		break
	}
}

// collectPortInterfaces collects only control-owned port interfaces.
// It also collects unique mgmt ifindexes into mgmtSet.
func collectPortInterfaces(mmapSlots *MmappedSlots, nPorts uint32, mgmtSet map[uint32]bool) []portIfaceToDel {
	var portIfaces []portIfaceToDel
	for i := uint32(0); i < nPorts; i++ {
		slot := mmapSlots.GetSlot(i)

		if mmapSlots.GetInnerIP(i) == InnerIPReserved && slot.Ifindex != 0 {
			portIfaces = append(portIfaces, portIfaceToDel{
				slotID:  i,
				ifindex: slot.Ifindex,
			})
		}

		if slot.MgmtCidrCount > 0 {
			if slot.MgmtCidrs0.Ifindex != 0 && mgmtSet != nil {
				mgmtSet[slot.MgmtCidrs0.Ifindex] = true
			}
			for j := uint32(1); j < slot.MgmtCidrCount && j <= uint32(MaxMgmtCIDRExt); j++ {
				if slot.MgmtCidrsExt[j-1].Ifindex != 0 && mgmtSet != nil {
					mgmtSet[slot.MgmtCidrsExt[j-1].Ifindex] = true
				}
			}
		}
	}
	return portIfaces
}

// deletePortInterfaces deletes port veth pairs and clears BPF/slot state.
func deletePortInterfaces(ctx *switchContext, ifaces []portIfaceToDel, delLinkByIndex func(int) error) error {
	startTime := time.Now()
	lastProgressTime := startTime
	const progressInterval = 5 * time.Second

	for i, item := range ifaces {
		if err := delLinkByIndex(int(item.ifindex)); err != nil {
			if !netlink.IsLinkNotExist(err) {
				return fmt.Errorf("delete port veth ifindex %d: %w", item.ifindex, err)
			}
		}

		if ctx.maps.IfindexToSlot != nil {
			if err := ctx.maps.IfindexToSlot.Delete(item.ifindex); err != nil {
				if !bpf.IsKeyNotExist(err) {
					return fmt.Errorf("delete ifindex_to_slot entry %d: %w", item.ifindex, err)
				}
			}
		}
		// An interrupted mode change may also have an unpublished device.
		if ctx.mmapSlots.GetSlot(item.slotID).Ifindex == item.ifindex {
			ctx.mmapSlots.UpdateSlotFields(item.slotID, func(s *SlotItem) { s.Ifindex = 0 })
		}

		if now := time.Now(); now.Sub(lastProgressTime) >= progressInterval {
			elapsed := now.Sub(startTime).Seconds()
			fmt.Fprintf(os.Stderr, "[info] stop progress: %d/%d ports deleted (%.1fs elapsed)\n", i+1, len(ifaces), elapsed)
			lastProgressTime = now
		}
	}
	return nil
}

// validateAllReleased checks that all slots are Reserved with ifindex=0.
func validateAllReleased(mmapSlots *MmappedSlots, nPorts uint32) error {
	for i := uint32(0); i < nPorts; i++ {
		slot := mmapSlots.GetSlot(i)
		innerIP := mmapSlots.GetInnerIP(i)
		if innerIP != InnerIPReserved || slot.Ifindex != 0 {
			return fmt.Errorf("slot %d not released (innerIP=%#x, ifindex=%d): %w",
				i, innerIP, slot.Ifindex, ErrPortsNotReleased)
		}
	}
	return nil
}

// countPortsWithDevices counts slots with ifindex != 0.
func countPortsWithDevices(mmapSlots *MmappedSlots, nPorts uint32) int {
	count := 0
	for i := uint32(0); i < nPorts; i++ {
		if mmapSlots.GetSlot(i).Ifindex != 0 {
			count++
		}
	}
	return count
}

// ReleasePorts releases port devices without touching mgmt/transit/BPF.
//
// Safe mode (opts.Force == false): refuses if there are Allocated ports,
// returning ErrPortsInUse. Reserves Free slots and deletes port devices.
//
// Force mode (opts.Force == true): two-round cleanup — first free/reserved ports,
// then used ports. Both rounds reserve-then-delete.
func ReleasePorts(switchName string, opts ReleaseOptions) (*ReleaseOutput, error) {
	lock, err := acquireControlLockFn(switchName)
	if err != nil {
		return nil, fmt.Errorf("failed to acquire control lock: %w", err)
	}
	defer lock.Release()

	sw, err := Open(switchName)
	if err != nil {
		return nil, err
	}
	defer sw.Close()

	ctx, ok := sw.(*switchContext)
	if !ok {
		return nil, fmt.Errorf("unexpected switch context type")
	}

	nPorts := ctx.cfg.N_ports

	// Get switch namespace for device operations
	switchNs, delLinkByIndex, err := stopGetSwitchNs(ctx)
	if err != nil {
		return nil, err
	}
	if switchNs != nil {
		defer switchNs.Close()
	}

	if !opts.Force {
		if used := countAllocatedSlots(ctx.mmapSlots, nPorts); used > 0 {
			return nil, fmt.Errorf("switch %s has %d allocated port(s): %w", switchName, used, ErrPortsInUse)
		}
	}
	var pending []portIfaceToDel
	if ctx.meta.Shared != nil && switchNs != nil {
		if err := ctx.meta.checkWorkerLinks(switchNs, switchName, ctx.cfg, false); err != nil {
			return nil, err
		}
		w, err := inspectWorkerPorts(switchNs, switchName, ctx.meta, ctx.cfg)
		if err != nil {
			return nil, err
		}
		defer w.close()
		delLinkByIndex, pending, err = w.releasePlan(ctx)
		if err != nil {
			// A concurrent Attach can move a peer out of the port namespace
			// after the initial count, before we can attempt the reserve CAS.
			if !opts.Force && countAllocatedSlots(ctx.mmapSlots, nPorts) != 0 {
				return nil, fmt.Errorf("%w during port inventory: %w", ErrPortsInUse, err)
			}
			return nil, err
		}
	}
	beforeDevices := countPortsWithDevices(ctx.mmapSlots, nPorts)

	if err := reserveFreeSlots(ctx.mmapSlots, nPorts, opts.Force); err != nil {
		return nil, err
	}
	if opts.Force {
		// In the first round leave allocated slots intact until taken over.
		reserved := collectPortInterfaces(ctx.mmapSlots, nPorts, nil)
		if err := deletePortInterfaces(ctx, reserved, delLinkByIndex); err != nil {
			return nil, err
		}
		reserveAllSlots(ctx.mmapSlots, nPorts)
	}
	// All slots, including any with unpublished devices, are now Reserved.
	ports := append(pending, collectPortInterfaces(ctx.mmapSlots, nPorts, nil)...)
	if err := deletePortInterfaces(ctx, ports, delLinkByIndex); err != nil {
		return nil, err
	}

	remaining := countPortsWithDevices(ctx.mmapSlots, nPorts)
	return &ReleaseOutput{
		Released:  beforeDevices - remaining,
		Total:     int(nPorts),
		Remaining: remaining,
	}, nil
}

// StopReleased performs the final cleanup of a switch whose ports have already
// been released via ReleasePorts. It validates that all slots are Reserved with
// ifindex=0, then cleans up mgmt devices, transit device, dummy device, and BPF maps.
func StopReleased(switchName string) error {
	lock, err := acquireControlLockFn(switchName)
	if err != nil {
		return fmt.Errorf("failed to acquire control lock: %w", err)
	}
	defer lock.Release()

	sw, err := Open(switchName)
	if err != nil {
		return err
	}
	defer sw.Close()

	ctx, ok := sw.(*switchContext)
	if !ok {
		return fmt.Errorf("unexpected switch context type")
	}

	nPorts := ctx.cfg.N_ports

	// Validate all ports are released
	if err := validateAllReleased(ctx.mmapSlots, nPorts); err != nil {
		return err
	}

	// Collect mgmt ifindexes (port ifindexes are all 0 at this point)
	mgmtIfaceSet := make(map[uint32]bool)
	collectPortInterfaces(ctx.mmapSlots, nPorts, mgmtIfaceSet)

	switchNs, delLinkByIndex, err := stopGetSwitchNs(ctx)
	if err != nil {
		return err
	}
	if switchNs != nil {
		defer switchNs.Close()
	}

	// A direct StopReleased can follow an interrupted provision before the
	// first Slot write. Recover any marked but unpublished device as well.
	if ctx.meta.Shared != nil && switchNs != nil {
		if err := ctx.meta.checkWorkerLinks(switchNs, switchName, ctx.cfg, false); err != nil {
			return err
		}
		w, err := inspectWorkerPorts(switchNs, switchName, ctx.meta, ctx.cfg)
		if err != nil {
			return err
		}
		defer w.close()
		remove, pending, err := w.releasePlan(ctx)
		if err != nil {
			return err
		}
		if err = deletePortInterfaces(ctx, pending, remove); err != nil {
			return err
		}
	}
	return stopCommonCleanup(ctx, switchName, switchNs, mgmtIfaceSet, delLinkByIndex)
}

// Stop stops and cleans up a virtual switch.
// It is a convenience wrapper that calls ReleasePorts followed by StopReleased.
func Stop(switchName string, opts StopOptions) error {
	_, err := ReleasePorts(switchName, ReleaseOptions{Force: opts.Force})
	if err != nil {
		return err
	}
	return StopReleased(switchName)
}

// stopGetSwitchNs gets the switch namespace and returns a delLinkByIndex closure.
func stopGetSwitchNs(ctx *switchContext) (*netns.NetNS, func(int) error, error) {
	switchNsName := ctx.meta.SwitchNetnsName()
	var switchNs *netns.NetNS
	if switchNsName != "" {
		var nsErr error
		switchNs, nsErr = netnsGetByName(switchNsName)
		if nsErr != nil {
			if !errors.Is(nsErr, netns.ErrNotExist) {
				return nil, nil, fmt.Errorf("get switch netns %s: %w", switchNsName, nsErr)
			}
			// These ifindices belong to the missing named namespace, not
			// the caller. Release stale bookkeeping without touching caller
			// devices that happen to reuse the same namespace-local indices.
			switchNs = nil
		}
	}
	if b := ctx.meta.Shared; b != nil {
		if switchNsName == "" {
			return nil, nil, errors.New("shared Transit has no switch namespace")
		}
		if err := b.CheckWorkerNamespaces(switchNs); err != nil {
			if switchNs != nil {
				switchNs.Close()
			}
			return nil, nil, err
		}
	}
	if switchNs == nil && switchNsName != "" {
		return nil, func(int) error { return nil }, nil
	}
	delLinkByIndex := func(ifindex int) error {
		if switchNs != nil {
			return netlinkDelLinkByIndexInNs(switchNs, ifindex)
		}
		return netlinkDelLinkByIndex(ifindex)
	}
	return switchNs, delLinkByIndex, nil
}

func workerLinkMAC(owner net.HardwareAddr, n int) net.HardwareAddr {
	mac := slices.Clone(owner)
	mac[5] ^= byte(n)
	return mac
}

// A reserved switch has no management indexes in Slots yet. The first
// metadata record assigns MACs to its anchor and management links before
// LinkAdd. Never remove a replacement based on its name or index alone.
func removeWorkerLinks(ns *netns.NetNS, name string, owner net.HardwareAddr, planes int) error {
	if ns == nil {
		return nil
	}
	if len(owner) != 6 || planes > int(MaxMgmtCIDRPerSlot) {
		return errors.New("invalid shared link identity")
	}
	return netnsDoFn(ns, func() error {
		links, err := netlinkLinkList()
		if err != nil {
			return err
		}
		owned := map[string]int{owner.String(): 0}
		for i := 1; i <= planes; i++ {
			owned[workerLinkMAC(owner, i).String()] = i
		}
		var indexes []int
		for _, l := range links {
			a := l.Attrs()
			id, ok := owned[a.HardwareAddr.String()]
			if !ok {
				continue
			}
			valid := l.Type() == "veth" && a.Group == MgmtLinkGroup && a.Name == fmt.Sprintf("%s-m%d", name, id-1)
			if id == 0 {
				valid = a.Name == name+"-dummy" && (l.Type() == "dummy" || isTAP(l))
			}
			if id < 0 || !valid {
				return fmt.Errorf("cannot verify shared device %s", a.Name)
			}
			owned[a.HardwareAddr.String()] = -1
			indexes = append(indexes, a.Index)
		}
		for _, idx := range indexes {
			if err := netlinkDelLinkByIndex(idx); err != nil && !netlink.IsLinkNotExist(err) {
				return err
			}
		}
		return nil
	})
}

// stopCommonCleanup performs the common cleanup steps: delete mgmt interfaces,
// move transit device, delete dummy device, and unpin BPF maps.
func stopCommonCleanup(ctx *switchContext, switchName string, switchNs *netns.NetNS, mgmtIfaceSet map[uint32]bool, delLinkByIndex func(int) error) error {
	nPorts := ctx.cfg.N_ports

	if ctx.meta.Shared != nil && switchNs != nil && len(ctx.meta.LinkOwner) != 6 {
		return errors.New("missing shared Worker owner")
	}
	// A legacy managed switch can predate both the ownership stamps
	// and the first slot write. Never infer ownership from a name or
	// discard the only recovery record while that link is still present.
	if switchNs != nil && ctx.meta.LinkOwner == nil && len(mgmtIfaceSet) == 0 {
		for i := range ctx.meta.MgmtExtracts {
			name := fmt.Sprintf("%s-m%d", switchName, i)
			if _, err := netnsGetLinkInNs(switchNs, name); err == nil {
				return fmt.Errorf("cannot confirm ownership of legacy management device %s, verify it before retrying stop", name)
			} else if !netlink.IsLinkNotExist(err) {
				return err
			}
		}
	}
	if owner := ctx.meta.LinkOwner; owner != nil {
		if err := ctx.meta.checkWorkerLinks(switchNs, switchName, ctx.cfg, false); err != nil {
			return err
		}
		if err := removeWorkerLinks(switchNs, switchName, owner, ctx.meta.MgmtCount()); err != nil {
			return fmt.Errorf("remove shared worker links: %w", err)
		}
		mgmtIfaceSet = nil
	}
	// Previously provisioned legacy switches use the published indexes.
	for ifindex := range mgmtIfaceSet {
		if err := delLinkByIndex(int(ifindex)); err != nil {
			if !netlink.IsLinkNotExist(err) {
				return fmt.Errorf("delete mgmt veth ifindex %d: %w", ifindex, err)
			}
		}
	}

	// Clear mgmt CIDR fields in all slots
	for i := uint32(0); i < nPorts; i++ {
		slot := ctx.mmapSlots.GetSlot(i)
		if slot.MgmtCidrCount > 0 || slot.MgmtCidrs0.Ifindex != 0 {
			ctx.mmapSlots.UpdateSlotFields(i, func(s *SlotItem) {
				s.MgmtCidrCount = 0
				s.MgmtCidrs0 = MgmtCIDR{}
				for j := range s.MgmtCidrsExt {
					s.MgmtCidrsExt[j] = MgmtCIDR{}
				}
			})
		}
	}

	// Move transit device back
	if b := ctx.meta.Shared; b != nil {
		if err := b.RemoveWorker(switchNs); err != nil {
			return fmt.Errorf("remove shared transit: %w", err)
		}
	}
	transitDevName := ctx.meta.TransitDev
	if switchNs != nil && transitDevName != "" {
		callerNs, err := netnsGetCurrent()
		if err != nil {
			return fmt.Errorf("get current netns: %w", err)
		}
		defer callerNs.Close()

		if err := netnsMoveDevice(transitDevName, switchNs, callerNs); err != nil {
			if !netlink.IsLinkNotExist(err) {
				return fmt.Errorf("move transit device %s: %w", transitDevName, err)
			}
		}
	}

	// Delete block anchor dummy device
	dummyDevName := fmt.Sprintf("%s-dummy", switchName)
	if switchNs != nil && ctx.meta.LinkOwner == nil {
		if err := netlinkDeleteLinkByNameInNs(switchNs, dummyDevName); err != nil {
			if !netlink.IsLinkNotExist(err) {
				return fmt.Errorf("delete block device %s: %w", dummyDevName, err)
			}
		}
	}

	// Unpin BPF maps
	return bpfUnpinMaps(switchName)
}

// Cleanup retry constants
