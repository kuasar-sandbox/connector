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
	nl "github.com/vishvananda/netlink"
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
	return releasePorts(switchName, opts, nil)
}

// ReleasePortsForRepair drains a managed switch before rebuilding a local
// pair. The link owner supplies only its own missing, previously created
// namespaces and their original inodes. Run in the owner if it still exists.
func ReleasePortsForRepair(switchName, owner string, missing map[string]uint64) (*ReleaseOutput, error) {
	return releasePorts(switchName, ReleaseOptions{}, &managedStop{owner: owner, missing: missing, repair: true})
}

// ReleasePortsForReplacement checks the planned names under the same
// control lock as ReleasePortsForRepair, before reserving the first port.
// A missing previous switch still requires the names to be available.
func ReleasePortsForReplacement(next *Config, owner string, missing map[string]uint64) (*ReleaseOutput, error) {
	if next == nil {
		return nil, errors.New("missing replacement configuration")
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	if err := next.validateNewTransitAddress(); err != nil {
		return nil, err
	}
	return releasePorts(next.Name, ReleaseOptions{}, &managedStop{owner: owner, missing: missing, repair: true, next: next})
}

type managedStop struct {
	next    *Config
	owner   string
	missing map[string]uint64
	repair  bool
}

// Stage a handoff in the private metadata copy. checkWorkerLinks must
// still prove that the recorded device is absent by both name and index.
// The saved old inode cannot authorize deleting any replacement device.
func (plan *managedStop) retireMissing(meta *SwitchMetadata) (bool, error) {
	change := false
	for i, me := range meta.MgmtExtracts {
		name := me.NetNS
		if name == "" {
			name = plan.owner
		}
		inode := plan.missing[name]
		if inode == 0 || name == "" || len(meta.LinkOwner) == 0 {
			continue
		}
		if i+1 >= len(meta.WorkerLinks) {
			if meta.ManagedStarting {
				// Startup ended before this peer was recorded.
				continue
			}
			return false, errors.New("missing management link identity")
		}
		stamp := &meta.WorkerLinks[i+1]
		if stamp.RetiredNamespace != 0 {
			continue
		}
		if stamp.Namespace != inode {
			return false, fmt.Errorf("management peer %s namespace changed", me.Dev)
		}
		peer, err := netnsGetByName(name)
		if err == nil {
			peer.Close()
			return false, fmt.Errorf("managed namespace %s reappeared", name)
		}
		if !errors.Is(err, netns.ErrNotExist) {
			return false, err
		}
		stamp.RetiredNamespace, stamp.Namespace = stamp.Namespace, 0
		change = true
	}
	return change, nil
}

func releasePorts(switchName string, opts ReleaseOptions, plan *managedStop) (*ReleaseOutput, error) {
	// Stopped switches may lack the pin directory itself or just its
	// contents. In both cases repair must check targets before teardown.
	missing := func(err error) (*ReleaseOutput, error) {
		if plan != nil && plan.next != nil && IsNotExist(err) {
			if checkErr := plan.checkReplacement(nil, nil); checkErr != nil {
				return nil, checkErr
			}
		}
		return nil, err
	}
	lock, err := acquireControlLockFn(switchName)
	if err != nil {
		return missing(fmt.Errorf("failed to acquire control lock: %w", err))
	}
	defer lock.Release()

	sw, err := Open(switchName)
	if err != nil {
		return missing(err)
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
	if plan != nil && plan.repair && (ctx.meta.Shared != nil || switchNs == nil) {
		return nil, errors.New("missing managed switch namespace or unexpected shared switch during repair")
	}
	retired := false
	if plan != nil && ctx.meta.Shared == nil {
		retired, err = plan.retireMissing(ctx.meta)
		if err != nil {
			return nil, err
		}
		if ctx.meta.LinkOwner != nil {
			if err := ctx.meta.checkWorkerLinks(switchNs, switchName, ctx.cfg, checkRemoval); err != nil {
				return nil, err
			}
		} else if ctx.meta.MgmtCount() > 0 {
			indices := map[uint32]bool{}
			collectPortInterfaces(ctx.mmapSlots, nPorts, indices)
			if err := ctx.checkLegacyManagement(switchNs, switchName, indices); err != nil {
				return nil, err
			}
		}
	}
	var inventory *workerPorts
	var pending []portIfaceToDel
	if (ctx.meta.Shared != nil || ctx.meta.ManagedPorts) && switchNs != nil {
		if ctx.meta.Shared != nil {
			if err := ctx.meta.checkWorkerLinks(switchNs, switchName, ctx.cfg, checkRemoval); err != nil {
				return nil, err
			}
		}
		w, err := inspectWorkerPorts(switchNs, switchName, ctx.meta, ctx.cfg)
		if err != nil {
			return nil, err
		}
		defer w.close()
		inventory = w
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
	if plan != nil && plan.next != nil {
		if plan.next.SwitchNetNS != ctx.meta.SwitchNetNS || plan.next.TransitDev != ctx.meta.TransitDev {
			return nil, errors.New("managed attachment changed before repair")
		}
		if err := plan.checkReplacement(ctx, inventory); err != nil {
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

	// Persist only after a successful drain. On interruption before this
	// point the caller still has the original namespace records.
	if retired {
		if err := saveMetadataFn(ctx.maps.Metadata, ctx.meta); err != nil {
			return nil, err
		}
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
	if (ctx.meta.Shared != nil || ctx.meta.ManagedPorts) && switchNs != nil {
		if err := ctx.meta.checkWorkerLinks(switchNs, switchName, ctx.cfg, checkRemoval); err != nil {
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
	_, err := releasePorts(switchName, ReleaseOptions{Force: opts.Force}, &managedStop{})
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

// Older slot writers truncated CIDRs at the slot limit. An index from
// one management plane is not evidence for another. Check every live
// device and discard stale indices before attempting any deletion.
func (ctx *switchContext) checkLegacyManagement(ns *netns.NetNS, name string, indices map[uint32]bool) error {
	if ns == nil || ctx.meta.MgmtCount() == 0 {
		return nil
	}
	live := map[uint32]bool{}
	for i, me := range ctx.meta.MgmtExtracts {
		dev := fmt.Sprintf("%s-m%d", name, i)
		link, err := netnsGetLinkInNs(ns, dev)
		if netlink.IsLinkNotExist(err) {
			// A moved switch end loses both its original name and index.
			// Never discard pins if the management peer is still present.
			peer, peerErr := me.openPeerNamespace()
			if errors.Is(peerErr, netns.ErrNotExist) {
				continue
			}
			if peerErr != nil {
				return peerErr
			}
			_, peerErr = netnsGetLinkInNs(peer, me.Dev)
			peer.Close()
			if !netlink.IsLinkNotExist(peerErr) {
				return fmt.Errorf("cannot confirm removal of legacy management peer %s", me.Dev)
			}
			continue
		}
		if err != nil {
			return err
		}
		id := uint32(link.Attrs().Index)
		if !indices[id] || live[id] || link.Type() != "veth" || link.Attrs().Group != MgmtLinkGroup {
			return fmt.Errorf("cannot confirm ownership of legacy management device %s, verify it before retrying stop", dev)
		}
		peer, err := me.openPeerNamespace()
		if err != nil {
			return err
		}
		err = checkWorkerPeerFn(ns, link, peer, me.Dev, MgmtMAC(ctx.cfg.SwitchMac[:], i), false)
		peer.Close()
		if err != nil {
			return err
		}
		live[id] = true
	}
	for id := range indices {
		if !live[id] {
			if err := ns.Do(func() error {
				_, err := nl.LinkByIndex(int(id))
				if netlink.IsLinkNotExist(err) {
					return nil
				}
				return fmt.Errorf("cannot confirm absence of legacy management index %d", id)
			}); err != nil {
				return err
			}
			delete(indices, id)
		}
	}
	return nil
}

// stopCommonCleanup performs the common cleanup steps: delete mgmt interfaces,
// move transit device, delete dummy device, and unpin BPF maps.
func stopCommonCleanup(ctx *switchContext, switchName string, switchNs *netns.NetNS, mgmtIfaceSet map[uint32]bool, delLinkByIndex func(int) error) error {
	nPorts := ctx.cfg.N_ports

	if ctx.meta.Shared != nil && switchNs != nil && len(ctx.meta.LinkOwner) != 6 {
		return errors.New("missing shared Worker owner")
	}
	if ctx.meta.LinkOwner == nil {
		if err := ctx.checkLegacyManagement(switchNs, switchName, mgmtIfaceSet); err != nil {
			return err
		}
	}
	if owner := ctx.meta.LinkOwner; owner != nil {
		if err := ctx.meta.checkWorkerLinks(switchNs, switchName, ctx.cfg, checkRemoval); err != nil {
			return err
		}
		if err := removeWorkerLinks(switchNs, switchName, owner, ctx.meta.MgmtCount()); err != nil {
			return fmt.Errorf("remove switch links: %w", err)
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
