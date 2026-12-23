package vswitch

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
)

// Status returns the status of a virtual switch.
func Status(switchName string) (*StatusOutput, error) {
	sw, err := Open(switchName)
	if err != nil {
		return nil, err
	}
	defer sw.Close()
	return sw.Status()
}

// Status implements Interface.Status.
// Returns the switch status using the pre-loaded context.
func (s *switchContext) Status() (*StatusOutput, error) {
	cfg := s.cfg
	meta, err := s.activationSnapshot()
	if err != nil {
		return nil, err
	}
	used, reserved, free := s.mmapSlots.CountSlots()
	if meta.ManagedStarting || meta.Shared != nil && meta.Shared.Activating {
		reserved += free
		free = 0
	}

	output := &StatusOutput{
		Switch:         s.name,
		State:          "running",
		SwitchNetNS:    meta.SwitchNetnsName(),
		PortNetNS:      meta.PortNetnsName(),
		Ports:          cfg.N_ports,
		PortsUsed:      used,
		PortsAvailable: free,
		PortsReserved:  reserved,
		GenerationBits: cfg.GenerationBits,
		MgmtPlanes:     meta.MgmtPlaneInfos(),
		MgmtServices:   meta.MgmtServiceInfos(),
		TransitDevMode: meta.transitMode(),
		TransitDev:     meta.TransitDevName(),
		TransitDevIP:   meta.transitOutputIP(),
	}

	if meta.Shared != nil {
		// Report the addresses actually leased by the lifetime owner, not
		// a fresh enumeration of the current Linux interface.
		for _, p := range meta.Shared.Addresses {
			output.TransitDevAddresses = append(output.TransitDevAddresses, p.String())
		}
		slices.Sort(output.TransitDevAddresses)
	}

	// Check conditions in switch namespace
	switchNetNSName := meta.SwitchNetnsName()

	if switchNetNSName != "" {
		switchNs, err := netnsGetByName(switchNetNSName)
		if err == nil {
			defer switchNs.Close()
			conditions, err := checkConditions(s.name, cfg, meta, switchNs, s.maps, s.mmapSlots)
			if err != nil {
				return nil, fmt.Errorf("check conditions: %w", err)
			}
			output.Conditions = conditions
		} else {
			// Switch namespace not found - all conditions unknown
			output.Conditions = []Condition{
				{Type: ConditionReady, Status: ConditionUnknown, Reason: "NamespaceNotFound", Message: fmt.Sprintf("switch netns %s not found", switchNetNSName)},
			}
		}
	}

	return output, nil
}

// portCheck holds slot ID and port ifindex for status checking.
type portCheck struct {
	slotID      uint32
	portIfindex int // 0 = device missing (no ifindex in slot)
}

// buildPortsToCheck reads slot states and extracts ifindex info for non-Reserved slots.
// Returns port checks, deduplicated mgmt ifindexes, and deduplicated transit ifindexes.
// All slot reads happen BEFORE netnsDoFn/LinkList to avoid race with provisioning.
func buildPortsToCheck(numPorts uint32, mmapSlots *MmappedSlots) ([]portCheck, map[int]struct{}, map[int]struct{}) {
	var ports []portCheck
	mgmtIfindexes := make(map[int]struct{})
	transitIfindexes := make(map[int]struct{})

	for i := uint32(0); i < numPorts; i++ {
		if mmapSlots != nil && mmapSlots.GetInnerIP(i) == InnerIPReserved {
			continue
		}

		pc := portCheck{slotID: i}
		if mmapSlots != nil {
			slot := mmapSlots.GetSlot(i)
			pc.portIfindex = int(slot.Ifindex)

			// Collect mgmt ifindexes from MgmtCidrs0 and MgmtCidrsExt
			if slot.MgmtCidrCount > 0 && slot.MgmtCidrs0.Ifindex != 0 {
				mgmtIfindexes[int(slot.MgmtCidrs0.Ifindex)] = struct{}{}
			}
			for j := uint32(1); j < slot.MgmtCidrCount && j <= uint32(MaxMgmtCIDRExt); j++ {
				if slot.MgmtCidrsExt[j-1].Ifindex != 0 {
					mgmtIfindexes[int(slot.MgmtCidrsExt[j-1].Ifindex)] = struct{}{}
				}
			}

			// Collect transit ifindex
			if slot.TransitIfindex != 0 {
				transitIfindexes[int(slot.TransitIfindex)] = struct{}{}
			}
		}
		ports = append(ports, pc)
	}

	return ports, mgmtIfindexes, transitIfindexes
}

// The send path checks the actual FIB result for every packet. Report
// affected ports without disabling other gateways on the same uplink.
func checkSharedTransit(meta *SwitchMetadata, cfg *SwitchConfig, slots *MmappedSlots, links map[int]netlink.Link) error {
	b := meta.Shared
	if b.Activating {
		return errors.New("incomplete shared Transit activation")
	}
	if err := b.Check(); err != nil {
		return err
	}
	// Carrier loss affects readiness even without Slots. The guardian keeps
	// the leases across a transient loss and only checks ownership.
	if up, carrier := b.LinkState(); !up || !carrier {
		return fmt.Errorf("shared Transit %s has no carrier", b.Main.Name)
	}
	if slots == nil {
		return nil
	}
	type path struct {
		src, gw  uint32
		required int
	}
	checked := map[path]error{}
	var failures []string
	for i := uint32(0); i < cfg.N_ports; i++ {
		slot := slots.GetSlot(i)
		if atomic.LoadUint32(&slot.Flags)&PortFUp == 0 {
			continue
		}
		ip := slots.GetInnerIP(i)
		if !IsSlotAllocated(ip) {
			continue
		}
		generation := atomic.LoadUint32(&slot.Generation)
		key := path{src: atomic.LoadUint32(&slot.TransitIp), gw: atomic.LoadUint32(&slot.TransitGatewayIp)}
		if key.gw == 0 {
			continue
		}
		idx := atomic.LoadUint32(&slot.Ifindex)
		port := links[int(idx)]
		if port == nil {
			// The independent port condition reports missing devices.
			continue
		}
		options := slot.GeneveOptsLen
		key.required = transitRequiredMTU(cfg, port.Attrs().MTU,
			int(geneveTotalOptionsLen(geneveLocatorFromConfig(cfg), options)))
		if _, ok := checked[key]; !ok {
			checked[key] = b.CheckPublishedRoute(bpf.Uint32ToIP(key.src), bpf.Uint32ToIP(key.gw), key.required)
		}
		if err := checked[key]; err != nil {
			// A detach or deferred publication may race the FIB lookup.
			// Never report an obsolete path against the new attachment.
			if slots.GetInnerIP(i) != ip || atomic.LoadUint32(&slot.Generation) != generation ||
				atomic.LoadUint32(&slot.Ifindex) != idx || slot.GeneveOptsLen != options ||
				atomic.LoadUint32(&slot.TransitIp) != key.src || atomic.LoadUint32(&slot.TransitGatewayIp) != key.gw ||
				atomic.LoadUint32(&slot.Flags)&PortFUp == 0 {
				continue
			}
			failures = append(failures, fmt.Sprintf("port %d: %v", i+1, err))
		}
	}
	if len(failures) != 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

// checkConditions batches per-slot link queries in the switch namespace.
// Shared management peers also require their own namespace handles.
func checkConditions(switchName string, cfg *SwitchConfig, meta *SwitchMetadata, switchNs *netns.NetNS, maps *Maps, mmapSlots *MmappedSlots) ([]Condition, error) {
	var portCond, mgmtCond, transitCond Condition
	var nsIfindexMap map[int]netlink.Link

	// Read slot states BEFORE LinkList to avoid race with provisioning.
	// Provisioning order: create device → CAS(Reserved→Free).
	// By reading slots first, a non-Reserved slot guarantees its device already exists.
	portsToCheck, mgmtIfindexes, transitIfindexes := buildPortsToCheck(cfg.N_ports, mmapSlots)
	hasMgmt := len(mgmtIfindexes) > 0 || ((meta.Shared != nil || meta.LinkOwner != nil) && meta.MgmtCount() != 0)
	if meta.Shared != nil {
		transitIfindexes[meta.Shared.Private.Index] = struct{}{}
	}
	checkAddress := meta.Shared == nil && !meta.ManagedStarting && meta.TransitDev != "" && meta.TransitDevAddr != ""
	hasTransit := len(transitIfindexes) > 0 || checkAddress

	// Use the same scan as the readiness checks.
	reservedCount := cfg.N_ports - uint32(len(portsToCheck))

	if err := netnsDoFn(switchNs, func() error {
		// One LinkList for all checks
		links, err := netlinkLinkList()
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			return err
		}
		// err == ErrDumpInterrupted: use partial links and continue
		nsIfindexMap = make(map[int]netlink.Link, len(links))
		for _, l := range links {
			nsIfindexMap[l.Attrs().Index] = l
		}

		// All checks use nsIfindexMap (TC FilterList calls also happen here, in ns context)
		portCond = meta.checkPortDevices(portsToCheck, nsIfindexMap)
		if portCond.Status == ConditionTrue && len(portsToCheck) > 0 {
			bound, err := netlinkIngressBlockLinks(PortIngressBlockID)
			if err != nil {
				return fmt.Errorf("inspect port ingress blocks: %w", err)
			}
			for _, p := range portsToCheck {
				if !bound[p.portIfindex] {
					portCond = Condition{Type: ConditionPortDevicesReady, Status: ConditionFalse, Reason: "IngressBlockMissing", Message: fmt.Sprintf("port %d is not bound to ingress block %d", p.slotID+1, PortIngressBlockID)}
					break
				}
			}
		}
		if hasMgmt {
			mgmtCond = checkMgmtDevices(mgmtIfindexes, nsIfindexMap)
		}
		if hasTransit {
			if checkAddress {
				transitCond = checkManagedTransit(meta, transitIfindexes, nsIfindexMap)
			} else {
				transitCond = checkTransitDevice(transitIfindexes, nsIfindexMap, meta.Shared != nil)
			}
			if b := meta.Shared; b != nil {
				if err := b.CheckTransitIngress(); err != nil {
					transitCond = Condition{Type: ConditionTransitDeviceReady, Status: ConditionFalse, Reason: "SharedTransitUnavailable", Message: err.Error()}
				}
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("check devices in switch namespace: %w", err)
	}

	if err := meta.checkManagedStart(); err != nil {
		portCond = Condition{Type: ConditionPortDevicesReady, Status: ConditionFalse, Reason: "ActivationIncomplete", Message: err.Error()}
	}
	if meta.Shared != nil || meta.LinkOwner != nil {
		reason := "Shared"
		if meta.Shared == nil {
			reason = "Managed"
		}
		// Start creates these links before any slot is provisioned. Resolve
		// unnamed peers in the owner namespace, outside the switch callback.
		if portCond.Status == ConditionTrue {
			if err := meta.checkWorkerLinkRange(switchNs, switchName, cfg, checkReadiness, 0, 1); err != nil {
				portCond = Condition{Type: ConditionPortDevicesReady, Status: ConditionFalse, Reason: reason + "AnchorUnavailable", Message: err.Error()}
			}
		}
		if hasMgmt && mgmtCond.Status == ConditionTrue {
			if err := meta.checkWorkerLinkRange(switchNs, switchName, cfg, checkReadiness, 1, meta.MgmtCount()+1); err != nil {
				mgmtCond = Condition{Type: ConditionMgmtDevicesReady, Status: ConditionFalse, Reason: reason + "ManagementUnavailable", Message: err.Error()}
			}
		}
	}
	if meta.Shared != nil || meta.ManagedPorts {
		if portCond.Status == ConditionTrue {
			for _, p := range portsToCheck {
				slot := mmapSlots.GetSlot(p.slotID)
				if err := checkWorkerPort(switchName, meta, cfg, p.slotID, SlotPortKind(slot), nsIfindexMap[p.portIfindex]); err != nil {
					portCond = Condition{Type: ConditionPortDevicesReady, Status: ConditionFalse, Reason: "PortIdentityConflict", Message: err.Error()}
					break
				}
				if err := requireReverseSlot(maps.IfindexToSlot, uint32(p.portIfindex), p.slotID); err != nil {
					portCond = Condition{Type: ConditionPortDevicesReady, Status: ConditionFalse, Reason: "PortMappingUnavailable", Message: err.Error()}
					break
				}
			}
		}
	}
	if meta.Shared != nil {
		if portCond.Status == ConditionTrue {
			if err := meta.checkFreeWorkerPeers(maps.Metadata, switchNs, switchName, cfg, mmapSlots, portsToCheck, nsIfindexMap); err != nil {
				portCond = Condition{Type: ConditionPortDevicesReady, Status: ConditionFalse, Reason: "PortPeerUnavailable", Message: err.Error()}
			}
		}
		if err := checkSharedTransit(meta, cfg, mmapSlots, nsIfindexMap); err != nil {
			transitCond = Condition{Type: ConditionTransitDeviceReady, Status: ConditionFalse, Reason: "SharedTransitUnavailable", Message: err.Error()}
		}
	}
	var conditions []Condition
	allReady := true

	conditions = append(conditions, portCond)
	if portCond.Status != ConditionTrue {
		allReady = false
	}

	if hasMgmt {
		conditions = append(conditions, mgmtCond)
		if mgmtCond.Status != ConditionTrue {
			allReady = false
		}
	}

	if hasTransit {
		conditions = append(conditions, transitCond)
		if transitCond.Status != ConditionTrue {
			allReady = false
		}
	}

	// PortReserved condition (informational, does not affect Ready)
	if reservedCount > 0 {
		conditions = append(conditions, Condition{
			Type:    ConditionPortReserved,
			Status:  ConditionTrue,
			Message: fmt.Sprintf("%d ports reserved", reservedCount),
		})
	}

	// Build Ready condition (summary) - prepend to list
	readyCondition := Condition{Type: ConditionReady}
	if allReady {
		readyCondition.Status = ConditionTrue
	} else {
		readyCondition.Status = ConditionFalse
	}
	conditions = append([]Condition{readyCondition}, conditions...)

	return conditions, nil
}

// checkPortDevices checks port devices by ifindex from slot data.
// Uses nsIfindexMap for existence/state checks and shared block filter for TC check.
func (m *SwitchMetadata) checkPortDevices(portsToCheck []portCheck, nsIfindexMap map[int]netlink.Link) Condition {
	// The shared classifier is installed before the first port. No ports
	// means no per-device checks, but provisioning still needs the program.
	if len(portsToCheck) == 0 && m.Shared == nil && m.LinkOwner == nil {
		return Condition{Type: ConditionPortDevicesReady, Status: ConditionTrue, Message: "0 ports to check (all reserved)"}
	}

	var missingDevices, downDevices []string

	for _, pc := range portsToCheck {
		if pc.portIfindex == 0 {
			missingDevices = append(missingDevices, fmt.Sprintf("port%d(no ifindex)", pc.slotID+1))
			continue
		}
		link, ok := nsIfindexMap[pc.portIfindex]
		if !ok {
			missingDevices = append(missingDevices, fmt.Sprintf("port%d(ifindex=%d)", pc.slotID+1, pc.portIfindex))
			continue
		}
		if link.Attrs().Flags&net.FlagUp == 0 {
			downDevices = append(downDevices, link.Attrs().Name)
			continue
		}
	}

	total := len(portsToCheck)
	if len(missingDevices) > 0 {
		return Condition{
			Type:    ConditionPortDevicesReady,
			Status:  ConditionFalse,
			Reason:  "DevicesMissing",
			Message: fmt.Sprintf("%d/%d ready, %s", total-len(missingDevices)-len(downDevices), total, formatMissingList("missing", missingDevices)),
		}
	}
	if len(downDevices) > 0 {
		return Condition{
			Type:    ConditionPortDevicesReady,
			Status:  ConditionFalse,
			Reason:  "DevicesDown",
			Message: fmt.Sprintf("%d/%d ready, %s", total-len(downDevices), total, formatMissingList("DOWN", downDevices)),
		}
	}

	// Check shared block filter (1 FilterList instead of N per-port checks)
	var err error
	if m.Shared != nil {
		err = m.checkPortFilter()
	} else {
		err = netlinkCheckNamedBlockProgram(PortIngressBlockID, "tc_ingress_nx")
	}
	if err != nil {
		return Condition{
			Type:    ConditionPortDevicesReady,
			Status:  ConditionFalse,
			Reason:  "TCFilterMissing",
			Message: err.Error(),
		}
	}

	return Condition{Type: ConditionPortDevicesReady, Status: ConditionTrue}
}

// checkMgmtDevices checks mgmt devices by ifindex using nsIfindexMap.
func checkMgmtDevices(mgmtIfindexes map[int]struct{}, nsIfindexMap map[int]netlink.Link) Condition {
	var missingDevices, downDevices, missingTC []string

	for ifindex := range mgmtIfindexes {
		link, ok := nsIfindexMap[ifindex]
		if !ok {
			missingDevices = append(missingDevices, fmt.Sprintf("mgmt(ifindex=%d)", ifindex))
			continue
		}
		devName := link.Attrs().Name
		if link.Attrs().Flags&net.FlagUp == 0 {
			downDevices = append(downDevices, devName)
			continue
		}
		if !netlinkHasTCFilter(link, netlink.Ingress) {
			missingTC = append(missingTC, devName)
		}
	}

	if len(missingDevices) > 0 {
		return Condition{
			Type:    ConditionMgmtDevicesReady,
			Status:  ConditionFalse,
			Reason:  "DevicesMissing",
			Message: formatMissingList("missing", missingDevices),
		}
	}
	if len(downDevices) > 0 {
		return Condition{
			Type:    ConditionMgmtDevicesReady,
			Status:  ConditionFalse,
			Reason:  "DevicesDown",
			Message: formatMissingList("DOWN", downDevices),
		}
	}
	if len(missingTC) > 0 {
		return Condition{
			Type:    ConditionMgmtDevicesReady,
			Status:  ConditionFalse,
			Reason:  "TCFilterMissing",
			Message: formatMissingList("missing TC", missingTC),
		}
	}
	return Condition{Type: ConditionMgmtDevicesReady, Status: ConditionTrue}
}

func checkManagedTransit(meta *SwitchMetadata, indices map[int]struct{}, links map[int]netlink.Link) Condition {
	fail := func(reason string, err error) Condition {
		return Condition{Type: ConditionTransitDeviceReady, Status: ConditionFalse, Reason: reason, Message: err.Error()}
	}
	// Before provisioning, every slot may be Reserved. Resolve the
	// committed device by name in the same namespace snapshot.
	var dev netlink.Link
	for _, l := range links {
		if l.Attrs().Name == meta.TransitDev {
			dev = l
			break
		}
	}
	if dev == nil {
		return fail("DeviceMissing", fmt.Errorf("missing Transit device %s", meta.TransitDev))
	}
	idx := dev.Attrs().Index
	if len(indices) != 0 {
		if _, ok := indices[idx]; !ok || len(indices) != 1 {
			return fail("TransitIdentityMismatch", fmt.Errorf("Transit index differs for %s", meta.TransitDev))
		}
	}
	cond := checkTransitDevice(map[int]struct{}{idx: {}}, links, false)
	if cond.Status != ConditionTrue {
		return cond
	}
	ip, want, err := net.ParseCIDR(meta.TransitDevAddr)
	if err != nil || ip.To4() == nil {
		return fail("TransitAddressInvalid", fmt.Errorf("invalid Transit address %q", meta.TransitDevAddr))
	}
	want.IP = ip
	addresses, err := netlinkListIPv4(meta.TransitDev)
	if err != nil {
		return fail("TransitAddressLookupFailed", fmt.Errorf("read IPv4 addresses of %s: %w", meta.TransitDev, err))
	}
	if !containsTransitAddress(addresses, want) {
		return fail("TransitAddressMismatch", fmt.Errorf("Transit device %s is missing %s", meta.TransitDev, meta.TransitDevAddr))
	}
	return cond
}

// checkTransitDevice checks transit devices by ifindex using nsIfindexMap.
func checkTransitDevice(transitIfindexes map[int]struct{}, nsIfindexMap map[int]netlink.Link, shared bool) Condition {
	var missingDevices, downDevices, missingTC []string

	for ifindex := range transitIfindexes {
		link, ok := nsIfindexMap[ifindex]
		if !ok {
			missingDevices = append(missingDevices, fmt.Sprintf("transit(ifindex=%d)", ifindex))
			continue
		}
		devName := link.Attrs().Name
		if link.Attrs().OperState != netlink.OperUp {
			downDevices = append(downDevices, devName)
			continue
		}
		// Shared bindings verify their own saved program ID in CheckTransitIngress.
		if shared {
			if !netlinkHasTCFilter(link, netlink.Ingress) {
				missingTC = append(missingTC, devName)
			}
		} else if netlinkCheckIngressProgram(link, 0, "tc_ingress_transit") != nil {
			missingTC = append(missingTC, devName+" (tc_ingress_transit)")
		}
	}

	if len(missingDevices) > 0 {
		return Condition{
			Type:    ConditionTransitDeviceReady,
			Status:  ConditionFalse,
			Reason:  "DeviceMissing",
			Message: formatMissingList("missing", missingDevices),
		}
	}
	if len(downDevices) > 0 {
		return Condition{
			Type:    ConditionTransitDeviceReady,
			Status:  ConditionFalse,
			Reason:  "DeviceDown",
			Message: formatMissingList("DOWN", downDevices),
		}
	}
	if len(missingTC) > 0 {
		return Condition{
			Type:    ConditionTransitDeviceReady,
			Status:  ConditionFalse,
			Reason:  "TCFilterMissing",
			Message: formatMissingList("missing TC", missingTC),
		}
	}
	return Condition{Type: ConditionTransitDeviceReady, Status: ConditionTrue}
}

// formatMissingList formats a list of missing items for condition message.
func formatMissingList(prefix string, items []string) string {
	if len(items) <= 3 {
		return fmt.Sprintf("%d %s: %s", len(items), prefix, strings.Join(items, ", "))
	}
	return fmt.Sprintf("%d %s: %s, ... (+%d more)", len(items), prefix, strings.Join(items[:3], ", "), len(items)-3)
}

// IsReady returns true if all conditions are True.
func (s *StatusOutput) IsReady() bool {
	for _, c := range s.Conditions {
		if c.Type == ConditionReady {
			return c.Status == ConditionTrue
		}
	}
	return false
}

// GetNotReadyReasons returns a summary of why the switch is not ready.
func (s *StatusOutput) GetNotReadyReasons() string {
	var reasons []string
	for _, c := range s.Conditions {
		if c.Type != ConditionReady && c.Status != ConditionTrue {
			reasons = append(reasons, fmt.Sprintf("%s=%s", c.Type, c.Status))
		}
	}
	return strings.Join(reasons, ", ")
}

// Stats returns traffic statistics for the specified ports.
// If ports is empty, returns stats for all allocated ports.
func Stats(switchName string, ports []int) (*StatsOutput, error) {
	sw, err := Open(switchName)
	if err != nil {
		return nil, err
	}
	defer sw.Close()
	return sw.Stats(ports)
}

// Stats implements Interface.Stats.
// Returns port statistics using the pre-loaded context.
func (s *switchContext) Stats(ports []int) (*StatsOutput, error) {
	return s.readStats(ports, false)
}

// ObservePortStats reads the current ports for telemetry. A port whose binding
// changes during observation is omitted. Switch-wide errors invalidate the snapshot.
func ObservePortStats(sw Interface) (*StatsOutput, error) {
	if native, ok := sw.(*switchContext); ok {
		return native.readStats(nil, true)
	}
	return sw.Stats(nil)
}

func (s *switchContext) readStats(ports []int, skipUnavailable bool) (*StatsOutput, error) {
	cfg := s.cfg
	for _, port := range ports {
		if port < 1 || uint64(port) > uint64(cfg.N_ports) {
			return nil, fmt.Errorf("port %d out of range (max %d)", port, cfg.N_ports)
		}
	}
	lock, err := acquireStatsLock(s)
	if err != nil {
		return nil, err
	}
	defer lock.Release()

	// Determine which slots to query
	var slotIDs []uint32
	if len(ports) > 0 {
		for _, p := range ports {
			sid := uint32(p - 1)
			slotIDs = append(slotIDs, sid)
		}
	} else {
		// All allocated ports
		for i := uint32(0); i < cfg.N_ports; i++ {
			if IsSlotAllocated(s.mmapSlots.GetInnerIP(i)) {
				slotIDs = append(slotIDs, i)
			}
		}
	}

	out := &StatsOutput{
		Switch: s.name,
		Ports:  []PortStatsOutput{},
	}

	for _, sid := range slotIDs {
		row, err := s.readPortStats(sid)
		if err != nil {
			if skipUnavailable {
				continue
			}
			return nil, err
		}
		out.Ports = append(out.Ports, row)
	}

	// ForceCleanup can unpin maps without taking the directory flock. A
	// removed or replaced map set must invalidate the entire observation.
	if err := verifyCurrentSwitchFn(s); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStatsUnavailable, err)
	}

	return out, nil
}

func (s *switchContext) readPortStats(sid uint32) (PortStatsOutput, error) {
	cfg := s.cfg
	slot := s.mmapSlots.GetSlot(sid)
	if !IsSlotAllocated(s.mmapSlots.GetInnerIP(sid)) {
		return PortStatsOutput{}, fmt.Errorf("port %d: %w", sid+1, ErrPortNotAttached)
	}
	hasPortUp := cfg.Features&SwitchFPortUp != 0
	ready := func() bool {
		return s.maps != nil && s.maps.GeneveOpts != nil &&
			(!hasPortUp || atomic.LoadUint32(&slot.Flags)&PortFUp != 0) &&
			atomic.LoadUint32(&slot.StatsReady) == 1
	}
	if !ready() {
		return PortStatsOutput{}, fmt.Errorf("port %d: %w: current attachment reset is not confirmed", sid+1, ErrStatsUnavailable)
	}
	// The existing observation lock does not exclude capable Attach/Detach.
	// Bracket only the identity fields we use with locked counter-generation
	// reads; do not copy mutable slot fields with a non-atomic struct load.
	first, err := s.statsMgr.GetStats(sid)
	if err != nil {
		return PortStatsOutput{}, fmt.Errorf("%w: %w", ErrStatsUnavailable, err)
	}
	innerIP := s.mmapSlots.GetInnerIP(sid)
	generation := atomic.LoadUint32(&slot.Generation)
	st, err := s.statsMgr.GetStats(sid)
	if err != nil {
		return PortStatsOutput{}, fmt.Errorf("%w: %w", ErrStatsUnavailable, err)
	}
	if first.Generation == 0 || first.Generation != st.Generation ||
		!IsSlotAllocated(innerIP) || !ready() ||
		s.mmapSlots.GetInnerIP(sid) != innerIP ||
		atomic.LoadUint32(&slot.Generation) != generation {
		return PortStatsOutput{}, fmt.Errorf("port %d: %w: attachment changed during stats read", sid+1, ErrStatsUnavailable)
	}
	portMAC := GetPortMAC(cfg.SwitchMac[:], cfg.PortMac[:], sid)
	return PortStatsOutput{
		Port: sid + 1, InnerIP: bpf.Uint32ToIP(innerIP).String(),
		FloatingIP: bpf.Uint32ToIP(FloatingIPForAttachment(cfg.FloatingIpBase, sid, generation)).String(),
		Generation: generation, PortMAC: portMAC.String(),
		MgmtRxPackets: st.MgmtRxPackets, MgmtRxBytes: st.MgmtRxBytes,
		MgmtTxPackets: st.MgmtTxPackets, MgmtTxBytes: st.MgmtTxBytes,
		TransitRxPackets: st.TransitRxPackets, TransitRxBytes: st.TransitRxBytes,
		TransitTxPackets: st.TransitTxPackets, TransitTxBytes: st.TransitTxBytes,
	}, nil
}
