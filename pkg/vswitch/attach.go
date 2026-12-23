package vswitch

import (
	"errors"
	"fmt"
	"net"
	"sync/atomic"

	"github.com/cilium/ebpf"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
)

// Attach allocates a port to a sandbox.
// Uses atomic CAS on mmap'd BPF map for concurrent-safe slot allocation.
func Attach(switchName string, opts AttachOptions) (*AttachOutput, error) {
	sw, err := Open(switchName)
	if err != nil {
		return nil, err
	}
	defer sw.Close()
	return sw.Attach(opts)
}

// requireAttachmentABI rejects switches that cannot enforce preparation-down.
// An unsupported pinned switch must be rebuilt; attachment operations must never
// fall back to the defective switch-wide flock path. Reading and management
// cleanup of old instances remain available through Open/Status/Stop.
func (s *switchContext) requireAttachmentABI() error {
	if s.cfg.Features&SwitchFPortUp == 0 {
		return fmt.Errorf("switch %s lacks PORT_F_UP support; rebuild the switch before attachment operations", s.name)
	}
	if s.maps == nil || s.maps.GeneveOpts == nil {
		return fmt.Errorf("PORT_F_UP switch is missing its required geneve_opts map; rebuild the switch")
	}
	return nil
}

// Only read a slot's mode after acquiring it. Skip incompatible slots
// without changing attachment fields, and never retry the same slot.
func (s *switchContext) claimAttachment(opts AttachOptions, innerIP, first uint32) (uint32, error) {
	if opts.Port < 0 {
		return 0, fmt.Errorf("port %d: %w", opts.Port, ErrPortOutOfRange)
	}
	if first == 0 && opts.Port == 0 && !opts.RequireTap {
		return s.mmapSlots.FindFreeSlot(innerIP)
	}
	end := s.cfg.N_ports
	if opts.Port > 0 {
		if uint64(opts.Port) > uint64(end) {
			return 0, fmt.Errorf("port %d: %w (max %d)", opts.Port, ErrPortOutOfRange, end)
		}
		first, end = uint32(opts.Port-1), uint32(opts.Port)
	}
	var mismatch error
	for id := first; id < end; id++ {
		if !s.mmapSlots.TryAllocate(id, innerIP) {
			continue
		}
		if !opts.RequireTap || SlotPortKind(s.mmapSlots.GetSlot(id)) == PortKindTap {
			return id, nil
		}
		s.mmapSlots.TryRelease(id, innerIP)
		if mismatch == nil {
			mismatch = fmt.Errorf("port %d: %w", id+1, ErrTapRequired)
		}
	}
	if mismatch != nil {
		return 0, mismatch
	}
	if opts.Port > 0 {
		return 0, fmt.Errorf("port %d: %w", opts.Port, ErrPortAllocated)
	}
	return 0, fmt.Errorf("no free slots available")
}

// Attach implements Interface.Attach.
// Allocates a port to a sandbox using the pre-loaded context.
func (s *switchContext) Attach(opts AttachOptions) (*AttachOutput, error) {
	cfg := s.cfg
	locator := geneveLocatorFromConfig(cfg)
	if !locator.valid() {
		return nil, fmt.Errorf("switch has invalid GENEVE locator value %d; rebuild the switch", cfg.GeneveLocator)
	}
	if err := validateTransitGeneveVNI(locator, opts.TransitGeneveVNI); err != nil {
		return nil, err
	}

	var tlvLocator *GeneveTLVLocator
	if locator == GeneveLocatorTLV {
		value := geneveTLVLocatorFromConfig(cfg)
		tlvLocator = &value
	}
	geneveOptsValue, totalGeneveOptsLen, err := marshalGeneveOptions(locator, tlvLocator, opts.TransitGeneveOpts)
	if err != nil {
		return nil, err
	}
	innerIP, err := validateAttachmentAddresses(opts.InnerIP, opts.TransitGatewayIP, opts.TransitMAC)
	if err != nil {
		return nil, err
	}
	if cfg.GenerationBits == 0 {
		if opts.Generation != 0 {
			return nil, fmt.Errorf("generation %d requires generation_bits > 0", opts.Generation)
		}
	} else if uint64(opts.Generation) >= (uint64(1) << cfg.GenerationBits) {
		return nil, fmt.Errorf("generation %d exceeds %d-bit range", opts.Generation, cfg.GenerationBits)
	}
	if err := s.requireAttachmentABI(); err != nil {
		return nil, err
	}
	if opts.AdminDown {
		if err := s.requireDeferredAttachmentABI(); err != nil {
			return nil, err
		}
	}

	if err := s.requireActivation(); err != nil {
		return nil, err
	}
	var missing error
	for first := uint32(0); ; {
		slotID, err := s.claimAttachment(opts, innerIP, first)
		if err != nil {
			if missing != nil {
				return nil, missing
			}
			return nil, err
		}
		result, err := s.attachClaimed(opts, slotID, innerIP, geneveOptsValue, totalGeneveOptsLen)
		if !errors.Is(err, errPeerAway) {
			return result, err
		}
		// The failed claim is already released. Never revisit it in this call.
		first = slotID + 1
		missing = err
	}
}

var errPeerAway = errors.New("port peer is absent from the port namespace")

func (s *switchContext) attachClaimed(opts AttachOptions, slotID, innerIP uint32, geneveOptsValue GeneveOptsValue, totalGeneveOptsLen uint8) (*AttachOutput, error) {
	cfg := s.cfg
	locator := geneveLocatorFromConfig(cfg)
	const unpublishedGeneration = ^uint32(0)

	// From this point the claim is ours. As the first mmap update, suppress the
	// old option lookup and overwrite every retained transit field. This happens
	// before any map syscall, MTU lookup, or namespace work, so a reused slot
	// cannot spend a slow operation using the previous attachment's transit
	// state. Reserved is an explicit provision/control state and is never used
	// as a transient Attach state.
	s.mmapSlots.UpdateSlotFields(slotID, func(slot *SlotItem) {
		atomic.StoreUint32(&slot.StatsReady, 0)
		atomic.StoreUint32(&slot.Flags, 0)
		atomic.StoreUint32(&slot.Generation, unpublishedGeneration)
		slot.GeneveOptsLen = 0
		if opts.TransitGatewayIP != nil {
			slot.TransitGatewayIp = bpf.IPToUint32(opts.TransitGatewayIP)
		} else {
			slot.TransitGatewayIp = 0
		}
		slot.TransitGeneveVni = opts.TransitGeneveVNI
		slot.ClearTransitMac()
		if len(opts.TransitMAC) >= 6 {
			slot.SetTransitMacAddr(opts.TransitMAC)
		}
	})
	rollbackClaim := func() {
		// No up/hint has been published on any fallible preparation path.
		// Release our claim last. If management reserved the port meanwhile,
		// the CAS fails without modifying control-owned fields.
		s.mmapSlots.TryRelease(slotID, innerIP)
	}

	// Mode-specific validation: tap ports must have been provisioned (have a
	// real ifindex) before attach because attach does not create devices. For
	// veth this is enforced implicitly by the netns move below failing.
	portKind := SlotPortKind(s.mmapSlots.GetSlot(slotID))
	if portKind == PortKindTap && s.mmapSlots.GetSlot(slotID).Ifindex == 0 {
		rollbackClaim()
		return nil, fmt.Errorf("port %d: %w (tap mode requires provision first)", slotID+1, ErrPortNotProvisioned)
	}

	// Overwrite the entire fixed-size value, including empty options, before
	// publishing any hint. The required map was validated before claiming.
	if err := writeGeneveOptsFn(s.maps.GeneveOpts, slotID, &geneveOptsValue); err != nil {
		rollbackClaim()
		return nil, fmt.Errorf("write GENEVE options for port %d: %w", slotID+1, err)
	}

	source, err := s.transitSource(slotID, portKind, opts.TransitGatewayIP, int(totalGeneveOptsLen))
	if err != nil {
		rollbackClaim()
		return nil, err
	}
	if s.meta != nil && s.meta.Shared != nil {
		s.mmapSlots.UpdateSlotFields(slotID, func(item *SlotItem) { item.TransitIp = source })
	}

	// Move port device from port namespace to target sandbox namespace.
	// Tap-mode ports stay in the switch namespace (the sandbox process receives
	// a file descriptor via 'open-port' instead of a kernel netdev), so the
	// netns-move step is skipped entirely.
	portName := fmt.Sprintf("%s-p%d", s.name, slotID+1)

	if portKind == PortKindVeth && !opts.SkipDevice && opts.ToNetNS != "" {
		portNsName := s.meta.PortNetnsName()
		portNs, err := netnsGetByName(portNsName)
		if err != nil {
			// Rollback: release the slot
			rollbackClaim()
			return nil, fmt.Errorf("failed to get port netns %s: %w", portNsName, err)
		}
		defer portNs.Close()

		toNs, err := netnsGetByName(opts.ToNetNS)
		if err != nil {
			// Rollback: release the slot
			rollbackClaim()
			return nil, fmt.Errorf("failed to get target netns %s: %w", opts.ToNetNS, err)
		}
		defer toNs.Close()

		if err := s.checkPortMove(slotID, portNs, portNs, false); err != nil {
			rollbackClaim()
			return nil, err
		}
		if err := netnsMoveDevice(portName, portNs, toNs); err != nil {
			// Forced reservation can leave a managed peer inside a guest.
			// Only an automatic move can try another port, and only when
			// the source really is absent. Preserve target and lookup errors.
			if opts.Port == 0 && s.meta.Shared == nil && netlink.IsLinkNotExist(err) {
				_, lookupErr := netnsGetLinkInNs(portNs, portName)
				if netlink.IsLinkNotExist(lookupErr) {
					err = fmt.Errorf("%w: %w", errPeerAway, err)
				} else if lookupErr != nil {
					err = errors.Join(err, fmt.Errorf("inspect source %s: %w", portName, lookupErr))
				}
			}
			rollbackClaim()
			return nil, fmt.Errorf("failed to move %s to %s: %w", portName, opts.ToNetNS, err)
		}
	}

	// Management takeover is allowed during preparation. Stop when it is
	// observed; reopening Reserved ports is a separate management boundary.
	// This check is not an ownership token or a transaction with management.
	if s.mmapSlots.GetInnerIP(slotID) != innerIP {
		return nil, fmt.Errorf("port %d was taken over during attach", slotID+1)
	}

	// Publish the opaque length only after the fixed map value, every transit
	// field, MTU validation, and device movement are complete. Until this point
	// every failure path can release its claim with the hint still at zero.
	s.mmapSlots.UpdateSlotFields(slotID, func(slot *SlotItem) {
		slot.GeneveOptsLen = geneveOptsValue.Len
		atomic.StoreUint32(&slot.Generation, opts.Generation)
	})
	// Publish the new counter generation only after every attachment field and
	// fallible operation is complete. Packets captured before this point can
	// only update the old generation; the BPF lock serializes reset with TC.
	// A failed reset still does not change attachment success.
	if s.statsMgr.ResetStats(slotID) == nil {
		atomic.StoreUint32(&s.mmapSlots.GetSlot(slotID).StatsReady, 1)
	}
	// Dataplane-up is the final publication step. All fallible preparation and
	// every field consumed by TC is complete before this store.
	if !opts.AdminDown {
		atomic.StoreUint32(&s.mmapSlots.GetSlot(slotID).Flags, PortFUp)
	}

	// Calculate derived values
	floatingIP := bpf.Uint32ToIP(FloatingIPForAttachment(cfg.FloatingIpBase, slotID, opts.Generation))
	genevePort := geneveWirePort(locator, cfg.GenevePortBase, slotID)
	wireGeneveVNI := geneveWireVNI(locator, slotID, opts.TransitGeneveVNI)

	// Use GetPortMAC to get fixed or per-port derived MAC
	portMAC := GetPortMAC(cfg.SwitchMac[:], cfg.PortMac[:], slotID)

	out := &AttachOutput{
		Port:           slotID + 1,
		AdminDown:      opts.AdminDown,
		Generation:     opts.Generation,
		GenerationBits: cfg.GenerationBits,
		PortDev:        portName,
		PortNetNS:      opts.ToNetNS,
		PortMAC:        portMAC.String(),
		InnerIP:        opts.InnerIP.String(),
		FloatingIP:     floatingIP.String(),
		Mode:           portKind.String(),
	}
	if portKind == PortKindTap {
		// Tap ports live in the switch netns; the sandbox holds an fd via
		// open-port. Surface the tap device name and its actual location.
		out.PortDev = fmt.Sprintf("%s-t%d", s.name, slotID+1)
		out.PortNetNS = s.meta.SwitchNetnsName()
	}

	transitDev := s.meta.TransitDevName()
	if opts.TransitGatewayIP != nil && transitDev != "" {
		out.TransitType = "overlay-geneve"
		out.TransitGatewayIP = opts.TransitGatewayIP.String()
		out.GenevePort = genevePort
		out.GeneveLocator = locator.String()
		out.TransitGeneveVNI = opts.TransitGeneveVNI
		out.WireGeneveVNI = wireGeneveVNI
		out.GeneveOptsLen = totalGeneveOptsLen
	} else {
		out.TransitType = "none"
	}
	return out, nil
}

func writeGeneveOpts(optionsMap BPFMap, slotID uint32, value *GeneveOptsValue) error {
	if err := optionsMap.Update(slotID, value, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update geneve_opts map: %w", err)
	}
	return nil
}

func validateAttachMTU(s *switchContext, slotID uint32, portKind PortKind, optionsOverhead int) error {
	if s.meta == nil || s.meta.TransitDevName() == "" {
		return nil
	}
	switchNs, err := netnsGetByName(s.meta.SwitchNetnsName())
	if err != nil {
		return fmt.Errorf("validate GENEVE options MTU: get switch netns %s: %w", s.meta.SwitchNetnsName(), err)
	}
	defer switchNs.Close()

	portName := PeerDeviceName(s.name, slotID)
	if portKind == PortKindTap {
		portName = TapDeviceName(s.name, slotID)
	}
	portMTU, err := netlinkGetMTUInNs(switchNs, portName)
	if err != nil {
		return fmt.Errorf("validate GENEVE options MTU: get port %s MTU: %w", portName, err)
	}
	transitDev := s.meta.TransitDevName()
	transitMTU, err := netlinkGetMTUInNs(switchNs, transitDev)
	if err != nil {
		return fmt.Errorf("validate GENEVE options MTU: get transit device %s MTU: %w", transitDev, err)
	}

	baseOverhead := GeneveIPOverhead
	if s.cfg.GeneveEncapEth != 0 {
		baseOverhead = GeneveEthOverhead
	}
	requiredMTU := portMTU + baseOverhead + optionsOverhead
	if transitMTU < requiredMTU {
		return fmt.Errorf("transit device %s MTU %d is too small for port %s: port MTU %d + base GENEVE overhead %d + options overhead %d = required MTU %d",
			transitDev, transitMTU, portName, portMTU, baseOverhead, optionsOverhead, requiredMTU)
	}
	return nil
}

// Reserve reserves a port slot.
func Reserve(switchName string, opts ReserveOptions) (*ReserveOutput, error) {
	sw, err := Open(switchName)
	if err != nil {
		return nil, err
	}
	defer sw.Close()
	return sw.Reserve(opts)
}

// Reserve implements Interface.Reserve.
func (s *switchContext) Reserve(opts ReserveOptions) (*ReserveOutput, error) {
	if opts.Port <= 0 {
		return nil, fmt.Errorf("--port is required for reserve operations")
	}
	if uint64(opts.Port) > uint64(s.cfg.N_ports) {
		return nil, fmt.Errorf("port %d: %w (max %d)", opts.Port, ErrPortOutOfRange, s.cfg.N_ports)
	}
	if err := s.requireActivation(); err != nil {
		return nil, err
	}
	slotID := uint32(opts.Port - 1)
	hasGeneveOptsMap := s.maps != nil && s.maps.GeneveOpts != nil
	if hasGeneveOptsMap {
		lock, err := acquireCurrentSwitchControlLock(s)
		if err != nil {
			return nil, err
		}
		defer lock.Release()
	}

	status := "reserved"

	if opts.Force {
		// Force reserve: CAS loop until we set Reserved
		for {
			current := s.mmapSlots.GetInnerIP(slotID)
			if current == InnerIPReserved {
				status = "already_reserved"
				break
			}
			if s.mmapSlots.TryReserve(slotID, current) {
				if hasGeneveOptsMap && s.cfg.Features&SwitchFPortUp != 0 && IsSlotAllocated(current) {
					s.mmapSlots.UpdateSlotFields(slotID, func(slot *SlotItem) {
						atomic.StoreUint32(&slot.Flags, 0)
						slot.GeneveOptsLen = 0
					})
				}
				break
			}
			// CAS failed, retry
		}
	} else {
		// Normal reserve: CAS(Free → Reserved)
		if !s.mmapSlots.TryAllocate(slotID, InnerIPReserved) {
			current := s.mmapSlots.GetInnerIP(slotID)
			if current == InnerIPReserved {
				return nil, fmt.Errorf("port %d: already reserved", opts.Port)
			}
			return nil, fmt.Errorf("port %d: %w", opts.Port, ErrPortAllocated)
		}
	}

	return &ReserveOutput{
		Port:   slotID + 1,
		Status: status,
	}, nil
}

// Detach releases a port from a sandbox.
// Uses atomic CAS on the mmap'd BPF map for concurrent-safe slot release.
// The device move is idempotent and performed before claiming the slot for
// release.
func Detach(switchName string, opts DetachOptions) error {
	sw, err := Open(switchName)
	if err != nil {
		return err
	}
	defer sw.Close()
	return sw.Detach(opts)
}

// Detach implements Interface.Detach.
// Releases a port from a sandbox using the pre-loaded context.
func (s *switchContext) Detach(opts DetachOptions) error {
	if opts.Port <= 0 {
		return fmt.Errorf("port number is required")
	}

	cfg := s.cfg
	if uint64(opts.Port) > uint64(cfg.N_ports) {
		return fmt.Errorf("port %d: %w", opts.Port, ErrPortOutOfRange)
	}
	slotID := uint32(opts.Port - 1)
	if err := s.requireAttachmentABI(); err != nil {
		return err
	}

	// Read current InnerIP atomically
	currentIP := s.mmapSlots.GetInnerIP(slotID)
	// A force reservation may have taken over after Attach moved the
	// guest end. Only an explicit, verified return is allowed while Reserved.
	returning := currentIP == InnerIPReserved && s.meta != nil && s.meta.Shared != nil && !opts.SkipDevice && opts.FromNetNS != ""
	if returning {
		lock, err := acquireCurrentSwitchControlLock(s)
		if err != nil {
			return err
		}
		defer lock.Release()
		if s.mmapSlots.GetInnerIP(slotID) != InnerIPReserved || SlotPortKind(s.mmapSlots.GetSlot(slotID)) != PortKindVeth {
			return fmt.Errorf("port %d: %w", opts.Port, ErrPortNotAttached)
		}
	} else if IsSlotFreeOrReserved(currentIP) {
		return fmt.Errorf("port %d: %w", opts.Port, ErrPortNotAttached)
	}
	// Tap-mode ports never move between namespaces (the sandbox holds an fd,
	// not a kernel netdev), so detach is a pure slot operation for tap.
	// For veth, optionally move the port device back to the port namespace.
	portKind := SlotPortKind(s.mmapSlots.GetSlot(slotID))
	if portKind == PortKindVeth && !opts.SkipDevice {
		// Move port device back to port namespace first (idempotent operation)
		// This ensures the device is returned even if CAS fails
		portName := fmt.Sprintf("%s-p%d", s.name, slotID+1)
		portNsName := s.meta.PortNetnsName()

		portNs, err := netnsGetByName(portNsName)
		if err != nil {
			return fmt.Errorf("failed to get port netns %s: %w", portNsName, err)
		}
		defer portNs.Close()

		// Check if device is already in port namespace (idempotent check)
		_, alreadyInPortNs := netnsGetLinkInNs(portNs, portName)

		if alreadyInPortNs == nil {
			if err := s.checkPortMove(slotID, portNs, portNs, returning); err != nil {
				return err
			}
		} else {
			// Device not in port namespace, need to move it
			if opts.FromNetNS == "" {
				return fmt.Errorf("port device %s not found in %s (use --from-netns if the device was moved): %w", portName, portNsName, alreadyInPortNs)
			}

			fromNs, err := netnsGetByName(opts.FromNetNS)
			if err != nil {
				return fmt.Errorf("failed to get source netns %s: %w", opts.FromNetNS, err)
			}
			defer fromNs.Close()

			if err := s.checkPortMove(slotID, portNs, fromNs, returning); err != nil {
				return err
			}
			if err := netnsMoveDevice(portName, fromNs, portNs); err != nil {
				return fmt.Errorf("failed to move %s back to %s: %w", portName, portNsName, err)
			}
		}
		// else: device already in port namespace, skip move (idempotent)
	}

	if returning {
		// Only Provision can publish this port again.
		return nil
	}
	// Respect an observed administrative takeover without clearing its state.
	// The management Reserved -> Free boundary is not crossed by this operation.
	if observed := s.mmapSlots.GetInnerIP(slotID); observed != currentIP {
		if IsSlotFreeOrReserved(observed) {
			return nil
		}
		return fmt.Errorf("port %d was reattached by another process", opts.Port)
	}

	// All fallible teardown is complete. Revoke dataplane publication only now,
	// so a failed Detach leaves the current attachment usable.
	atomic.StoreUint32(&s.mmapSlots.GetSlot(slotID).Flags, 0)

	// Clear attachment publication before the ownership release CAS. Once Free,
	// a new Attach may claim immediately and this Detach must never write again.
	s.mmapSlots.UpdateSlotFields(slotID, func(slot *SlotItem) {
		slot.GeneveOptsLen = 0
	})

	// Release ownership directly. Reserved is an explicit
	// reserve/provision/stop state and is never a transient Detach state.
	if !s.mmapSlots.TryRelease(slotID, currentIP) {
		// A concurrent force-reserve must remain Reserved. A completed concurrent
		// detach is also idempotent; a new allocated owner is reported without
		// touching any of its state after the failed CAS.
		newIP := s.mmapSlots.GetInnerIP(slotID)
		if newIP == InnerIPFree || newIP == InnerIPReserved {
			return nil
		}
		return fmt.Errorf("port %d was reattached by another process", opts.Port)
	}

	return nil
}

// validateAttachmentAddresses is shared by provisional Attach and final SetPortUp.
// InnerIP also encodes allocation state, so neither control sentinel is an address.
func validateAttachmentAddresses(inner, gateway net.IP, mac net.HardwareAddr) (uint32, error) {
	if inner.To4() == nil {
		return 0, fmt.Errorf("inner-ip must be an IPv4 address")
	}
	ip := bpf.IPToUint32(inner)
	if ip == InnerIPFree {
		return 0, fmt.Errorf("inner-ip cannot be 0.0.0.0")
	}
	if ip == InnerIPReserved {
		return 0, fmt.Errorf("inner-ip cannot be 255.255.255.255 (Reserved)")
	}
	if len(gateway) != 0 && gateway.To4() == nil {
		return 0, fmt.Errorf("transit-gateway-ip must be an IPv4 address")
	}
	if len(mac) != 0 && len(mac) != 6 {
		return 0, fmt.Errorf("transit MAC must contain exactly 6 bytes")
	}
	return ip, nil
}
