package vswitch

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kuasar-sandbox/connector/pkg/dhcp"
	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const defaultPortMTU = 1500

// getTransitDeviceMTU gets the MTU of transit device in caller's namespace.
func getTransitDeviceMTU(transitDev string) (int, error) {
	callerNs, err := netnsGetCurrent()
	if err != nil {
		return 0, fmt.Errorf("failed to get current netns: %w", err)
	}
	defer callerNs.Close()

	mtu, err := netlinkGetMTUInNs(callerNs, transitDev)
	if err != nil {
		return 0, fmt.Errorf("failed to get MTU for transit device %s: %w", transitDev, err)
	}
	return mtu, nil
}

// resolveTransitMTU resolves transit device MTU based on the three-branch logic:
//   - TransitDevMTUAuto: compute and store requiredMTU
//   - TransitDevMTU > 0 (explicit): validate it's sufficient
//   - neither: validate existing device MTU is sufficient
//
// portMTU is the discovered/configured port MTU (cfg.MTU or read from veths).
func resolveTransitMTU(cfg *Config, portMTU int) error {
	baseOverhead := GeneveIPOverhead
	overheadName := "IP-over-GENEVE"
	if cfg.GeneveEncapEth {
		baseOverhead = GeneveEthOverhead
		overheadName = "Ether-over-GENEVE"
	}
	optionsOverhead := 0
	if cfg.GeneveLocator == GeneveLocatorTLV {
		optionsOverhead = geneveTLVLocatorWireLen
	}
	// Auto mode reserves the full protocol maximum so every later valid Attach
	// fits without resizing an active transit device.
	if cfg.TransitDevMTUAuto {
		optionsOverhead = int(MaxGeneveOptsLen)
	}
	requiredMTU := portMTU + baseOverhead + optionsOverhead

	if cfg.TransitDevMTUAuto {
		cfg.TransitDevMTU = requiredMTU
		return nil
	}
	if cfg.TransitDevMTU > 0 {
		if cfg.TransitDevMTU < requiredMTU {
			return fmt.Errorf("transit-dev-mtu %d is too small: requires at least %d (port MTU %d + %s overhead %d + fixed options overhead %d)",
				cfg.TransitDevMTU, requiredMTU, portMTU, overheadName, baseOverhead, optionsOverhead)
		}
		return nil
	}
	// Not setting transit MTU - validate existing device MTU
	transitMTU, err := getTransitDeviceMTU(cfg.TransitDev)
	if err != nil {
		return err
	}
	if transitMTU < requiredMTU {
		return fmt.Errorf("transit device %s MTU %d is too small: requires at least %d (port MTU %d + %s overhead %d + fixed options overhead %d)",
			cfg.TransitDev, transitMTU, requiredMTU, portMTU, overheadName, baseOverhead, optionsOverhead)
	}
	return nil
}

// ValidateTransitLimit checks a managed pair before the device exists.
// Resolve on a copy so auto still adapts at activation. A zero configured
// port MTU uses the same default as a reserved switch without devices.
func (cfg Config) ValidateTransitLimit(limit int) error {
	port := cfg.MTU
	if port == 0 {
		port = defaultPortMTU
	}
	if !cfg.TransitDevMTUAuto && cfg.TransitDevMTU == 0 {
		cfg.TransitDevMTU = limit // the pair starts at its ceiling
	}
	if cfg.TransitDevMTU < 0 || limit <= 0 {
		return fmt.Errorf("invalid transit MTU %d or link MTU %d", cfg.TransitDevMTU, limit)
	}
	if err := resolveTransitMTU(&cfg, port); err != nil {
		return err
	}
	if cfg.TransitDevMTU < 128 {
		return fmt.Errorf("transit MTU %d is below the managed link minimum of 128", cfg.TransitDevMTU)
	}
	if cfg.TransitDevMTU > limit {
		return fmt.Errorf("transit MTU %d exceeds link MTU %d", cfg.TransitDevMTU, limit)
	}
	return nil
}

// validateTransitDeviceEarly validates transit device state and MTU before resource creation.
// This is the "fast path" validation when --mtu is specified.
func validateTransitDeviceEarly(cfg *Config) error {
	if cfg.TransitDev == "" {
		return nil
	}

	if cfg.TransitDevMode == "shared" {
		_, err := uplink.Inspect(cfg.TransitDev, cfg.TransitAddr)
		return err
	}
	// Safety check: ensure transit device is DOWN
	isDown, err := netlinkIsLinkDown(cfg.TransitDev)
	if err != nil {
		return fmt.Errorf("failed to check transit device state: %w", err)
	}
	if !isDown {
		return fmt.Errorf("transit device %s must be DOWN before use (safety check)", cfg.TransitDev)
	}

	// Fast path MTU validation (only when --mtu is specified)
	if cfg.MTU > 0 {
		return resolveTransitMTU(cfg, cfg.MTU)
	}

	return nil
}

// buildVethSpecs builds veth pair specifications for all ports.
// Extracted for testability.
func buildVethSpecs(cfg *Config, portNsFd int) []netlink.VethSpec {
	specs := make([]netlink.VethSpec, cfg.NumPorts)
	for i := uint32(0); i < cfg.NumPorts; i++ {
		peerMAC := GetPortMAC(cfg.MACAddr, cfg.PortMAC, i)
		specs[i] = netlink.VethSpec{
			Name:        cfg.PeerDeviceName(int(i)),
			PeerName:    cfg.PortDeviceName(int(i)),
			MTU:         cfg.MTU,
			PeerNsFd:    portNsFd,
			PeerMACAddr: peerMAC,
			Group:       PortLinkGroup,
		}
	}
	return specs
}

// attachTCToPorts adds clsact with shared block to all port peer devices.
// Returns peer ifindexes. The block filter is shared via the dummy device.
func attachTCToPorts(cfg *Config) ([]int, error) {
	peerIfindexes := make([]int, cfg.NumPorts)
	startTime := time.Now()
	lastProgressTime := startTime
	const progressInterval = 5 * time.Second

	for i := uint32(0); i < cfg.NumPorts; i++ {
		peerName := cfg.PeerDeviceName(int(i))

		link, err := netlinkLinkByName(peerName)
		if err != nil {
			return nil, fmt.Errorf("get link %s: %w", peerName, err)
		}
		ifindex := link.Attrs().Index

		if err := netlinkAddClsactWithBlock(ifindex, PortIngressBlockID); err != nil {
			return nil, fmt.Errorf("configure %s: %w", peerName, err)
		}
		peerIfindexes[i] = ifindex

		// Report progress every 5 seconds
		if now := time.Now(); now.Sub(lastProgressTime) >= progressInterval {
			elapsed := now.Sub(startTime).Seconds()
			fmt.Fprintf(os.Stderr, "[info] TC attach progress: %d/%d ports (%.1fs elapsed)\n", i+1, cfg.NumPorts, elapsed)
			lastProgressTime = now
		}
	}
	return peerIfindexes, nil
}

// createPortVethPairs creates all port veth pairs and adds clsact with shared block.
// Returns the peer ifindexes for slot initialization.
func createPortVethPairs(cfg *Config, switchNs, portNs *netns.NetNS) ([]int, error) {
	// Phase 1: Batch create all veth pairs in switch namespace
	portNsFd := int(portNs.Handle())
	if err := netnsDoFn(switchNs, func() error {
		specs := buildVethSpecs(cfg, portNsFd)
		return netlinkCreateVethPairs(specs)
	}); err != nil {
		return nil, fmt.Errorf("failed to create veth pairs: %w", err)
	}

	// Phase 2: Add clsact with shared block to all port peers
	var peerIfindexes []int
	if err := netnsDoFn(switchNs, func() error {
		var err error
		peerIfindexes, err = attachTCToPorts(cfg)
		return err
	}); err != nil {
		return nil, fmt.Errorf("failed to configure ports in switch namespace: %w", err)
	}

	return peerIfindexes, nil
}

// initBPFSlotsReserved initializes all BPF slots to Reserved state via mmap CAS.
// Must be called after mmap is created.
func initBPFSlotsReserved(mmapSlots *MmappedSlots, numPorts uint32) error {
	for i := uint32(0); i < numPorts; i++ {
		if !InitSlotReserved(mmapSlots, i) {
			return fmt.Errorf("failed to reserve slot %d during init (unexpected non-Free state)", i)
		}
	}
	return nil
}

func managementRouteMetric(plane int) int { return 100 + plane }

// floatingReturnNets returns the network block(s) covering the complete
// FloatingIP attachment identity window. Low 12 bits are the slot id and the
// configured high bits are generation. An unaligned base spans at most two
// adjacent blocks, preserving the legacy behavior.
func floatingReturnNets(base net.IP, generationBits uint8) []*net.IPNet {
	if base.To4() == nil || generationBits > 20 {
		return nil
	}
	prefix := 20 - int(generationBits)
	mask := net.CIDRMask(prefix, 32)
	maskU := bpf.MaskToUint32(mask)
	u := bpf.IPToUint32(base)
	span := uint64(1) << (12 + generationBits)
	end64 := uint64(u) + span - 1
	if end64 > uint64(^uint32(0)) {
		return nil
	}
	startNet := u & maskU
	nets := []*net.IPNet{{IP: bpf.Uint32ToIP(startNet), Mask: mask}}
	if endNet := uint32(end64) & maskU; endNet != startNet {
		nets = append(nets, &net.IPNet{IP: bpf.Uint32ToIP(endNet), Mask: mask})
	}
	return nets
}

// createMgmtPlanes creates management veth pairs and configures the extraction
// data path. Extraction CIDRs are not assigned as management-side addresses.
// Returns the mgmt plane info list. Does NOT write to slots (deferred to ProvisionPorts).
func createMgmtPlanes(cfg *Config, switchNs *netns.NetNS, objects *bpf.Objects, cs *cleanupState) ([]MgmtPlaneInfo, error) {
	mgmtPlanes := []MgmtPlaneInfo{}

	for i, me := range cfg.MgmtExtracts {
		mgmtName := cfg.MgmtDeviceName(i)
		metric := managementRouteMetric(i)

		// Get management namespace. Empty me.NetNS means "caller netns" — used when
		// the mgmt service runs directly on the host (no dedicated netns).
		var mgmtNs *netns.NetNS
		var err error
		if me.IsCallerNetNS() {
			mgmtNs, err = netnsGetCurrent()
			if err != nil {
				return nil, fmt.Errorf("failed to get caller netns for mgmt plane %d: %w", i, err)
			}
		} else {
			mgmtNs, err = netnsGetByName(me.NetNS)
			if err != nil {
				return nil, fmt.Errorf("failed to get mgmt netns %s: %w", me.NetNS, err)
			}
		}

		// Compute MAC before CreateVethPairs so it can be set at creation time
		mgmtDevMAC := MgmtMAC(cfg.MACAddr, i)

		// Create veth pair via CreateVethPairs:
		// - MTU is set during creation (saves 2 SetMTU calls)
		// - Peer is placed directly in mgmt ns (saves 1 MoveDevice call)
		// - Peer MAC is set during creation (saves 1 SetHardwareAddr call)
		// - Group is set for batch deletion
		mgmtNsFd := int(mgmtNs.Handle())
		spec := netlink.VethSpec{
			Name:        mgmtName,
			PeerName:    me.Dev,
			MTU:         cfg.MTU,
			PeerNsFd:    mgmtNsFd,
			PeerMACAddr: mgmtDevMAC,
			Group:       MgmtLinkGroup,
		}
		if cs.linkOwner != nil {
			spec.MACAddr = workerLinkMAC(cs.linkOwner, i+1)
		}
		if err := netnsDoFn(switchNs, func() error {
			return netlinkCreateVethPairs([]netlink.VethSpec{spec})
		}); err != nil {
			mgmtNs.Close()
			return nil, fmt.Errorf("failed to create mgmt veth pair %d: %w", i, err)
		}
		// Get mgmt ifindex for cleanup tracking
		mgmtIfindex, err := netlinkGetLinkIndexInNs(switchNs, mgmtName)
		if err != nil {
			mgmtNs.Close()
			return nil, fmt.Errorf("failed to get ifindex for mgmt device %s: %w", mgmtName, err)
		}
		if cs.linkOwner == nil {
			cs.mgmtIfindexes = append(cs.mgmtIfindexes, mgmtIfindex)
		} else {
			link, err := netnsGetLinkInNs(switchNs, mgmtName)
			if err == nil {
				err = recordWorkerLinkFn(objects.Maps.Metadata, link, mgmtNs)
			}
			if err != nil {
				mgmtNs.Close()
				return nil, err
			}
		}

		// Attach TC ingress to mgmt port (ARP proxy + DNAT for responses)
		if err := netnsDoFn(switchNs, func() error {
			return netlinkAttachTC(mgmtName, objects.Programs.IngressMX, netlink.Ingress)
		}); err != nil {
			mgmtNs.Close()
			return nil, fmt.Errorf("failed to attach TC to %s: %w", mgmtName, err)
		}

		// Configure device in mgmt namespace:
		// MAC is already set by CreateVethPairs, only need:
		// 1. Bring up
		// 2. Add return route(s) for floating_ip traffic
		if err := netnsDoFn(mgmtNs, func() error {
			if err := netlinkSetLinkUp(me.Dev); err != nil {
				return fmt.Errorf("bring up: %w", err)
			}

			// Add return route(s) (direct, no gateway) scoped to the configured
			// attachment-identity span so management-service responses to a
			// floating_ip route back through sw-mX without replacing the default.
			for _, fn := range floatingReturnNets(cfg.FloatingIPBase, cfg.GenerationBits) {
				if err := netlinkAddDeviceRoute(me.Dev, fn, metric); err != nil {
					return fmt.Errorf("add return route: %w", err)
				}
			}

			return nil
		}); err != nil {
			mgmtNs.Close()
			return nil, fmt.Errorf("failed to configure %s in %s: %w", me.Dev, me.NetNS, err)
		}

		routes := []string{}
		for _, r := range me.ServiceRoutes {
			routes = append(routes, r.String())
		}
		mgmtPlanes = append(mgmtPlanes, MgmtPlaneInfo{
			Index:             i,
			MgmtNetNS:         me.NetNS,
			MgmtDev:           me.Dev,
			ServiceRoutes:     routes,
			ReturnRouteMetric: metric,
		})

		mgmtNs.Close()
	}

	return mgmtPlanes, nil
}

// validateMTUSlowPath validates MTU when --mtu was not specified.
// Reads actual MTU from created veths and validates/calculates transit dev MTU.
// Port veths that don't exist yet (e.g., in StartReserved) use the kernel
// default MTU that ProvisionPorts will assign.
func validateMTUSlowPath(cfg *Config, switchNs *netns.NetNS) error {
	if cfg.TransitDevMode == "shared" || cfg.MTU != 0 || cfg.TransitDev == "" {
		return nil
	}

	var portMTU int
	// Find max MTU among port veths (sw-nX) and mgmt veths (sw-mX).
	// Port veths may not exist yet (StartReserved creates them later via ProvisionPorts),
	// so missing devices are skipped gracefully.
	for i := uint32(0); i < cfg.NumPorts; i++ {
		peerName := cfg.PeerDeviceName(int(i))
		mtu, err := netlinkGetMTUInNs(switchNs, peerName)
		if err != nil {
			continue // device not yet created (StartReserved context)
		}
		if mtu > portMTU {
			portMTU = mtu
		}
	}
	for i := range cfg.MgmtExtracts {
		mgmtName := cfg.MgmtDeviceName(i)
		mtu, err := netlinkGetMTUInNs(switchNs, mgmtName)
		if err != nil {
			return fmt.Errorf("failed to get MTU for %s: %w", mgmtName, err)
		}
		if mtu > portMTU {
			portMTU = mtu
		}
	}

	if portMTU == 0 {
		portMTU = defaultPortMTU
	}
	return resolveTransitMTU(cfg, portMTU)
}

func listTransitIPv4(name string) ([]nl.Addr, error) {
	link, err := netlinkLinkByName(name)
	if err != nil {
		return nil, err
	}
	return nl.AddrList(link, nl.FAMILY_V4)
}

func containsTransitAddress(addresses []nl.Addr, addr *net.IPNet) bool {
	for _, actual := range addresses {
		if actual.IPNet != nil && actual.IP.Equal(addr.IP) && bytes.Equal(actual.Mask, addr.Mask) {
			return true
		}
	}
	return false
}

func installTransitAddress(name string, addr *net.IPNet) error {
	err := netlinkAddAddr(name, addr)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EEXIST) {
		addresses, listErr := netlinkListIPv4(name)
		if listErr != nil {
			return fmt.Errorf("verify existing address on %s: %w", name, listErr)
		}
		if containsTransitAddress(addresses, addr) {
			return nil
		}
	}
	return fmt.Errorf("install transit address %s on %s: %w", addr, name, err)
}

// Publish completion and the installed DHCP lease together. Keep the
// caller namespace open for rollback until the last metadata write.
func commitManagedStart(cfg *Config, objects *bpf.Objects, addr *net.IPNet, hop net.IP) error {
	return updateSwitchMetadataFieldsFn(objects.Maps.Metadata, func(m *SwitchMetadata) {
		m.ManagedStarting = false
		if cfg.TransitAddrAuto && addr != nil {
			m.TransitDevAddr = addr.String()
			m.TransitDevNexthop = hop.String()
		}
	})
}

// Only a fresh or replacement switch needs a new address source. A
// retained switch can still use a committed lease with no address request.
func (cfg *Config) validateNewTransitAddress() error {
	if cfg.TransitDev == "" || cfg.TransitDevMode == "shared" || cfg.TransitAddrAuto {
		return nil
	}
	usable := func(ip net.IP) bool {
		return ip.To4() != nil && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
	}
	if addr := cfg.TransitAddr; addr != nil && usable(addr.IP) && usable(cfg.TransitNexthop) {
		if _, bits := addr.Mask.Size(); bits == 32 {
			return nil
		}
	}
	return fmt.Errorf("managed Transit %s requires transit_dev_addr with IPv4 prefix and next hop or explicit auto", cfg.TransitDev)
}

// configureTransitDevice moves and configures the transit device.
// Returns the transit device IP string.
func configureTransitDevice(cfg *Config, switchNs *netns.NetNS, objects *bpf.Objects, cs *cleanupState) (string, error) {
	if cfg.TransitDev == "" {
		return "", commitManagedStart(cfg, objects, nil, nil)
	}

	var transitDevIP string

	// Save caller namespace for potential rollback before moving transit device
	callerNs, err := netnsGetCurrent()
	if err != nil {
		return "", fmt.Errorf("failed to get current netns: %w", err)
	}
	cs.callerNs = callerNs
	cs.transitDevName = cfg.TransitDev

	// Move transit device from caller's namespace to switch namespace
	if err := netnsMoveDevice(cfg.TransitDev, callerNs, switchNs); err != nil {
		cs.callerNs.Close()
		cs.callerNs = nil
		return "", fmt.Errorf("failed to move transit device %s to switch netns: %w", cfg.TransitDev, err)
	}
	cs.transitMoved = true

	// Configure transit device in switch namespace
	if err := netnsDoFn(switchNs, func() error {
		// Set transit device MTU if configured (before bringing up)
		if cfg.TransitDevMTU > 0 {
			if err := netlinkSetMTU(cfg.TransitDev, cfg.TransitDevMTU); err != nil {
				return fmt.Errorf("set transit MTU: %w", err)
			}
		}

		// Bring up transit device
		if err := netlinkSetLinkUp(cfg.TransitDev); err != nil {
			return err
		}

		addr, hop := cfg.TransitAddr, cfg.TransitNexthop
		if cfg.TransitAddrAuto {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			lease, err := dhcpRequest(ctx, dhcp.RequestOptions{
				Interface: cfg.TransitDev,
				Timeout:   5 * time.Second,
				Retries:   3,
			})
			if err != nil {
				return fmt.Errorf("DHCP failed: %w", err)
			}
			var inferred bool
			addr, hop, inferred = lease.ToTransitConfig()
			if inferred {
				fmt.Fprintf(os.Stderr, "[info] DHCP lease has no gateway, using subnet first IP %s as gateway\n", hop)
			}
		}
		if addr != nil {
			if err := installTransitAddress(cfg.TransitDev, addr); err != nil {
				return err
			}
			transitDevIP = addr.IP.String()
		}
		if cfg.TransitAddrAuto {
			if err := updateSwitchConfigFieldsFn(objects.Maps.Config, func(c *SwitchConfig) {
				c.TransitNexthop = bpf.IPToUint32(hop)
			}); err != nil {
				return fmt.Errorf("failed to update transit_nexthop in config: %w", err)
			}
		}
		if err := netlinkAttachTC(cfg.TransitDev, objects.Programs.IngressTransit, netlink.Ingress); err != nil {
			return err
		}
		if err := commitManagedStart(cfg, objects, addr, hop); err != nil {
			return err
		}
		cfg.TransitAddr, cfg.TransitNexthop = addr, hop
		return nil
	}); err != nil {
		return "", fmt.Errorf("failed to configure transit device %s: %w", cfg.TransitDev, err)
	}

	// Success: close callerNs as we no longer need it for rollback
	cs.callerNs.Close()
	cs.callerNs = nil

	return transitDevIP, nil
}

// switchMapPaths returns the bpffs pin path of every map a switch pins, keyed
// by map name. Kept in one place so command output stays in sync with
// Objects.PinMaps / LoadPinnedMaps.
func switchMapPaths(name string, includeGeneveOpts, slotsV2 bool) map[string]string {
	maps := []string{"slots", "config", "stats", "ifindex_to_slot", "metadata", "mgmt_svc_fwd", "mgmt_svc_rev"}
	if includeGeneveOpts {
		maps = append(maps, "geneve_opts")
	}
	out := make(map[string]string, len(maps))
	for _, m := range maps {
		pin := m
		if m == "slots" && slotsV2 {
			pin = "slots_v2"
		}
		out[m] = fmt.Sprintf("%s/%s/%s", bpf.BPFPath, name, pin)
	}
	return out
}

// buildStartOutput builds the StartOutput from configuration and created resources.
func buildStartOutput(cfg *Config, mgmtPlanes []MgmtPlaneInfo, transitDevIP string, reserved bool) *StartOutput {
	var portsAvailable, portsReserved uint32
	if reserved {
		portsReserved = cfg.NumPorts
	} else {
		portsAvailable = cfg.NumPorts
	}
	output := &StartOutput{
		Switch:         cfg.Name,
		SwitchNetNS:    cfg.SwitchNetNS,
		SwitchMaps:     switchMapPaths(cfg.Name, true, true),
		PortNetNS:      cfg.PortNetNS,
		Ports:          cfg.NumPorts,
		PortsUsed:      0,
		PortsAvailable: portsAvailable,
		PortsReserved:  portsReserved,
		FloatingIPBase: cfg.FloatingIPBase.String(),
		GenerationBits: cfg.GenerationBits,
		MgmtPlanes:     mgmtPlanes,
		MgmtServices:   MgmtServiceInfos(cfg.MgmtServices),
	}

	if cfg.TransitDev != "" {
		output.TransitType = "overlay-geneve"
		output.TransitDev = cfg.TransitDev
		if cfg.TransitDevMode == "shared" {
			output.TransitDevMode = "shared"
		}
		output.TransitDevIP = transitDevIP
		output.GeneveLocator = cfg.GeneveLocator.String()
		output.GenevePort = geneveWirePort(cfg.GeneveLocator, uint32(cfg.GenevePortBase), 0)
		if cfg.GeneveLocator == GeneveLocatorPort {
			output.GenevePortBase = cfg.GenevePortBase
		}
		if cfg.GeneveLocator == GeneveLocatorTLV && cfg.GeneveTLVLocator != nil {
			output.GeneveTLVLocator = cfg.GeneveTLVLocator.String()
		}
	} else {
		output.TransitType = "none"
	}

	return output
}

// Start creates and starts a new virtual switch (full synchronous startup).
// Combines StartReserved + ProvisionPorts for backward compatibility.
// If the switch already exists with matching config, returns its current status (idempotent).
//
// cfg.DefaultMode controls the port kind for the bulk auto-provision step:
// PortKindVeth (default) creates veth pairs and requires --port-netns; PortKindTap
// creates persistent tap devices in switch-netns and does not need --port-netns.
func Start(cfg *Config) (*StartOutput, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	output, err := StartReserved(cfg)
	if err != nil {
		return nil, err
	}
	_, err = provisionPorts(cfg.Name, ProvisionOptions{Mode: cfg.DefaultMode}, output)
	if err != nil {
		return nil, err
	}
	return output, nil
}

// StartReserved initializes a switch with all slots in Reserved state.
// Steps 1-7 + mmap + initSlotsReserved + mgmt/transit, but skips veth creation.
// The switch is functional after this call, but ports need ProvisionPorts to become available.
func StartReserved(cfg *Config) (*StartOutput, error) {
	// 1. Config validation (relaxed: port-netns not required since no port
	// devices are provisioned here — see Config.ValidateReserved).
	if err := cfg.ValidateReserved(); err != nil {
		return nil, err
	}

	// Ensure bpffs is mounted before acquiring flock
	if err := bpfEnsureBPFFS(); err != nil {
		return nil, fmt.Errorf("failed to ensure bpffs: %w", err)
	}

	// 2. Atomic mkdir — determines if this is a new or existing switch
	pinPath := filepath.Join(bpf.BPFPath, cfg.Name)
	if err := osMkdir(pinPath, 0755); err != nil {
		if !os.IsExist(err) {
			return nil, fmt.Errorf("create pin directory %s: %w", pinPath, err)
		}
		// EEXIST: switch already exists — acquire flock, return existing
		lock, err := acquireControlLockFn(cfg.Name)
		if err != nil {
			return nil, fmt.Errorf("failed to acquire control lock: %w", err)
		}
		defer lock.Release()
		return getExistingSwitch(cfg.Name, cfg)
	}

	// New switch — acquire flock, proceed with creation
	lock, err := acquireControlLockFn(cfg.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to acquire control lock: %w", err)
	}
	defer lock.Release()

	// Initialize cleanup state early — pinDir is already created
	cs := &cleanupState{pinDirCreated: true}

	// 3. Get namespaces
	switchNs, err := netnsGetByName(cfg.SwitchNetNS)
	if err != nil {
		cs.cleanup(cfg, nil, nil)
		return nil, fmt.Errorf("failed to get switch netns %s: %w", cfg.SwitchNetNS, err)
	}
	defer switchNs.Close()

	// 4. Early transit device validation (fast path)
	if err := validateTransitDeviceEarly(cfg); err != nil {
		cs.cleanup(cfg, switchNs, nil)
		return nil, err
	}

	if err := cfg.validateNewTransitAddress(); err != nil {
		cs.cleanup(cfg, switchNs, nil)
		return nil, err
	}

	// 5. Load BPF objects
	var objects *bpf.Objects
	var shared *uplink.Binding
	if cfg.TransitDevMode == "shared" {
		shared, objects, err = prepareShared(cfg, switchNs)
	} else {
		objects, err = bpfLoadObjects()
	}
	if err != nil {
		cs.cleanup(cfg, switchNs, nil)
		return nil, fmt.Errorf("failed to load BPF objects: %w", err)
	}
	cs.bpfLoaded = true

	// The block anchor and management pairs exist before any slot
	// contains an index. Pin the ownership plan before creating them.
	meta := initialMetadata(cfg)
	meta.Shared = shared
	meta.ManagedPorts = shared == nil
	cs.linkOwner = make(net.HardwareAddr, 6)
	rand.Read(cs.linkOwner)
	cs.linkOwner[0] = cs.linkOwner[0]&0xfc | 2
	meta.LinkOwner = cs.linkOwner
	if shared != nil {
		meta.IngressNX, err = sharedProgramID(objects.Programs.IngressNX)
		if err != nil {
			cs.cleanup(cfg, switchNs, objects)
			return nil, fmt.Errorf("record port ingress: %w", err)
		}
		if meta.MgmtCount() > 0 {
			meta.IngressMX, err = sharedProgramID(objects.Programs.IngressMX)
			if err != nil {
				cs.cleanup(cfg, switchNs, objects)
				return nil, fmt.Errorf("record management ingress: %w", err)
			}
		}
	}
	// Publish the pending generation before any reader can see N_ports.
	if err = saveMetadataFn(objects.Maps.Metadata, meta); err == nil {
		err = updateSwitchConfigFn(objects.Maps.Config, cfg)
	}
	if err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, err
	}

	// 6. Pin the initialized maps
	if err := bpfObjectsPinMaps(objects, cfg.Name); err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, fmt.Errorf("failed to pin maps: %w", err)
	}
	cs.mapsPinned = true

	// 7. Create dummy device and attach shared block filter
	dummyDevName := cfg.DummyDeviceName()
	if err := netnsDoFn(switchNs, func() error {
		if err := netlinkCreateOwnedAnchor(dummyDevName, cs.linkOwner); err != nil {
			return fmt.Errorf("create block anchor device: %w", err)
		}
		link, err := netlinkLinkByName(dummyDevName)
		if err != nil {
			return fmt.Errorf("get block anchor device: %w", err)
		}
		if err := recordWorkerLinkFn(objects.Maps.Metadata, link, nil); err != nil {
			return err
		}
		if err := netlinkAddClsactWithBlock(link.Attrs().Index, PortIngressBlockID); err != nil {
			return fmt.Errorf("add clsact with block: %w", err)
		}
		if err := netlinkAddBlockFilter(PortIngressBlockID, objects.Programs.IngressNX); err != nil {
			return fmt.Errorf("add block filter: %w", err)
		}
		return nil
	}); err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, err
	}

	// 8. Create mmap'd slots (before slot init, since InitSlotReserved uses mmap)
	mmapSlots, err := newMmappedSlotsFn(objects.Maps.Slots, cfg.NumPorts)
	if err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, fmt.Errorf("failed to mmap slots: %w", err)
	}
	defer mmapSlots.Close()

	// 9. Initialize all BPF slots to Reserved state via mmap CAS
	if err := initBPFSlotsReserved(mmapSlots, cfg.NumPorts); err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, err
	}

	// 10. Create management planes
	mgmtPlanes, err := createMgmtPlanes(cfg, switchNs, objects, cs)
	if err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, err
	}

	// 10a. Populate management service NAT maps (VIP<->target translation).
	if err := writeMgmtServicesFn(objects.Maps.MgmtSvcFwd, objects.Maps.MgmtSvcRev, cfg.MgmtServices); err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, err
	}

	// 10b. Slow-path MTU validation (when --mtu not specified, reads veth MTU)
	if err := validateMTUSlowPath(cfg, switchNs); err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, err
	}

	// 11. Configure transit device (MTU validation + device move)
	var transitDevIP string
	if shared != nil {
		transitDevIP, err = activateShared(cfg, switchNs, objects, shared)
		// Keep the original metadata pinned if activation rollback needs
		// another Stop. Never discard the only proof of TC ownership.
		if err != nil {
			if cleanupErr := shared.RemoveWorker(switchNs); cleanupErr != nil {
				objects.Close()
				return nil, errors.Join(err, cleanupErr)
			}
		}
	} else {
		// Keep the requested auto selection reusable for a later
		// validation or repair, even after a successful DHCP lease.
		runtimeConfig := *cfg
		transitDevIP, err = configureTransitDevice(&runtimeConfig, switchNs, objects, cs)
	}
	if err != nil {
		cs.cleanup(cfg, switchNs, objects)
		return nil, err
	}

	// 12. Build and return output (reserved=true since StartReserved)
	return buildStartOutput(cfg, mgmtPlanes, transitDevIP, true), nil
}

// Returns ErrConfigMismatch if critical config fields don't match.
func getExistingSwitch(switchName string, requestedCfg *Config) (*StartOutput, error) {
	sw, err := Open(switchName)
	if err != nil {
		return nil, err
	}
	defer sw.Close()

	cfg := sw.Config()
	meta := sw.Metadata()

	// Validate critical config fields match (uses both cfg and meta)
	if err := validateConfigMatch(requestedCfg, cfg, meta); err != nil {
		return nil, err
	}

	// Reopening the Worker is the only place that can accept a new MTU
	// request. Gateway lease polling must not enter the Worker namespace.
	checkMTU := meta.TransitDev != "" && (requestedCfg.TransitDevMTUAuto || requestedCfg.TransitDevMTU != 0)
	if meta.Shared == nil && (meta.LinkOwner != nil || checkMTU) {
		ns, err := netnsGetByName(meta.SwitchNetNS)
		if err != nil {
			return nil, err
		}
		defer ns.Close()
		if checkMTU {
			if err := checkRetainedTransitMTU(*requestedCfg, ns, sw.MmapSlots()); err != nil {
				return nil, err
			}
		}
		if meta.LinkOwner != nil {
			if err := meta.checkWorkerLinks(ns, switchName, cfg, checkReadiness); err != nil {
				return nil, err
			}
		}
	}
	used, reserved, free := sw.MmapSlots().CountSlots()

	out := &StartOutput{
		Switch:         switchName,
		SwitchNetNS:    meta.SwitchNetnsName(),
		SwitchMaps:     switchMapPaths(switchName, sw.Maps().GeneveOpts != nil, cfg.Features&SwitchFPortUp != 0),
		PortNetNS:      meta.PortNetnsName(),
		Ports:          cfg.N_ports,
		PortsUsed:      used,
		PortsAvailable: free,
		PortsReserved:  reserved,
		FloatingIPBase: bpf.Uint32ToIP(cfg.FloatingIpBase).String(),
		GenerationBits: cfg.GenerationBits,
		MgmtPlanes:     meta.MgmtPlaneInfos(),
		MgmtServices:   meta.MgmtServiceInfos(),
		TransitDevMode: meta.transitMode(),
		TransitDev:     meta.TransitDevName(),
		TransitDevIP:   meta.transitOutputIP(),
	}
	if meta.TransitDevName() != "" {
		out.TransitType = "overlay-geneve"
		locator := geneveLocatorFromConfig(cfg)
		out.GeneveLocator = locator.String()
		out.GenevePort = geneveWirePort(locator, cfg.GenevePortBase, 0)
		if locator == GeneveLocatorPort {
			out.GenevePortBase = uint16(cfg.GenevePortBase)
		}
		if locator == GeneveLocatorTLV {
			out.GeneveTLVLocator = geneveTLVLocatorFromConfig(cfg).String()
		}
	} else {
		out.TransitType = "none"
	}
	return out, nil
}

// WithRetainedTransit resolves a managed sender against its pinned switch.
// During first deployment the Gateway starts before any pins exist. On a
// restart the Gateway must accept the active wire format and actual address.
func (cfg Config) WithRetainedTransit() (*Config, error) {
	sw, err := Open(cfg.Name)
	if IsNotExist(err) {
		// ip netns exec may have hidden bpffs under a new sysfs.
		// Only an observable pin directory can establish first startup.
		var fs unix.Statfs_t
		if err := unix.Statfs(bpf.BPFPath, &fs); err != nil {
			return nil, err
		}
		if fs.Type != unix.BPF_FS_MAGIC {
			return nil, fmt.Errorf("managed Gateway cannot see the switch bpffs at %s", bpf.BPFPath)
		}
		return &cfg, nil
	}
	if err != nil {
		return nil, err
	}
	defer sw.Close()
	meta := sw.Metadata()
	if err := validateConfigMatch(&cfg, sw.Config(), meta); err != nil {
		return nil, err
	}
	if meta.Shared != nil || cfg.TransitDev == "" {
		return nil, fmt.Errorf("expected a managed transit on %s", cfg.Name)
	}
	ip, addr, err := net.ParseCIDR(meta.TransitDevAddrStr())
	if err != nil {
		return nil, fmt.Errorf("retained transit address: %w", err)
	}
	addr.IP = ip
	hop := net.ParseIP(meta.TransitDevNexthopStr())
	if !cfg.TransitAddrAuto && (cfg.TransitAddr == nil || cfg.TransitAddr.String() != addr.String() || !cfg.TransitNexthop.Equal(hop)) {
		return nil, fmt.Errorf("retained transit address or next hop changed on %s: %w", cfg.Name, ErrConfigMismatch)
	}
	// For explicit auto the current DHCP lease is now known. The Gateway
	// must match it even though offline validation cannot select a peer.
	cfg.TransitAddr, cfg.TransitAddrAuto, cfg.TransitNexthop = addr, false, hop
	if cfg.GeneveLocator == GeneveLocatorPort {
		cfg.GenevePortBase = uint16(sw.Config().GenevePortBase)
	}
	return &cfg, nil
}

// validateConfigMatch checks that critical config fields match between requested and existing.
func validateConfigMatch(requested *Config, existing *SwitchConfig, existingMeta *SwitchMetadata) error {
	if err := existingMeta.checkManagedStart(); err != nil {
		return err
	}
	requested.applyGeneveDefaults()
	var mismatches []string

	// Core fields (from config)
	if requested.NumPorts != existing.N_ports {
		mismatches = append(mismatches, fmt.Sprintf("ports: requested %d, existing %d", requested.NumPorts, existing.N_ports))
	}

	existingFloatingIP := bpf.Uint32ToIP(existing.FloatingIpBase)
	if !requested.FloatingIPBase.Equal(existingFloatingIP) {
		mismatches = append(mismatches, fmt.Sprintf("floating_ip_base: requested %s, existing %s", requested.FloatingIPBase, existingFloatingIP))
	}
	if requested.GenerationBits != existing.GenerationBits {
		mismatches = append(mismatches, fmt.Sprintf("generation_bits: requested %d, existing %d", requested.GenerationBits, existing.GenerationBits))
	}

	if len(requested.MACAddr) != 0 && !bytes.Equal(requested.MACAddr, existing.SwitchMac[:]) {
		mismatches = append(mismatches, "mac_addr")
	}
	if len(requested.PortMAC) != 0 && !bytes.Equal(requested.PortMAC, existing.PortMac[:]) {
		mismatches = append(mismatches, "port_mac_addr")
	}
	wanted := initialMetadata(requested)
	if !slices.EqualFunc(wanted.MgmtExtracts, existingMeta.MgmtExtracts, func(a, b MgmtExtractMeta) bool {
		return a.NetNS == b.NetNS && a.Dev == b.Dev && slices.Equal(a.ServiceRoutes, b.ServiceRoutes)
	}) {
		mismatches = append(mismatches, "mgmt_extracts")
	}
	if !slices.Equal(wanted.MgmtServices, existingMeta.MgmtServices) {
		mismatches = append(mismatches, "mgmt_services")
	}
	// Static requests bind both the CIDR and its gateway. An automatic
	// request reuses the committed lease. Preserve omitted legacy values.
	if existingMeta.Shared == nil && !requested.TransitAddrAuto {
		addressChanged := requested.TransitAddr != nil && wanted.TransitDevAddr != existingMeta.TransitDevAddr
		hopChanged := requested.TransitNexthop != nil && wanted.TransitDevNexthop != existingMeta.TransitDevNexthop
		if addressChanged || hopChanged {
			// The local Gateway also uses this check when reopening its sender.
			mismatches = append(mismatches, "retained transit address or next hop changed")
		}
	}

	// Namespace fields (from metadata)
	if requested.SwitchNetNS != existingMeta.SwitchNetnsName() {
		mismatches = append(mismatches, fmt.Sprintf("switch_netns: requested %s, existing %s", requested.SwitchNetNS, existingMeta.SwitchNetnsName()))
	}

	if requested.PortNetNS != existingMeta.PortNetnsName() {
		mismatches = append(mismatches, fmt.Sprintf("port_netns: requested %s, existing %s", requested.PortNetNS, existingMeta.PortNetnsName()))
	}

	// Transit/Geneve fields (transit_dev from metadata, wire contract from config)
	if (requested.TransitDevMode == "shared") != (existingMeta.Shared != nil) {
		mismatches = append(mismatches, "transit_dev_mode")
	}
	if b := existingMeta.Shared; b != nil {
		if b.Activating {
			return errors.New("shared Transit activation incomplete, stop and recreate switch")
		}
		if err := b.Check(); err != nil {
			return fmt.Errorf("shared transit unavailable, stop and recreate switch: %w", err)
		}
		if (requested.MTU > 0 && b.PortMTU != requested.MTU) || b.Limit != requested.TransitDevMTU || existingMeta.TransitDevAddr != transitAddress(requested) || b.NextHop != transitNextHop(requested) {
			mismatches = append(mismatches, "shared transit address or MTU")
		}
	}
	existingTransitDev := existingMeta.TransitDevName()
	if requested.TransitDev != existingTransitDev {
		mismatches = append(mismatches, fmt.Sprintf("transit_dev: requested %s, existing %s", requested.TransitDev, existingTransitDev))
	}

	if existingTransitDev != "" && requested.GeneveEncapEth != (existing.GeneveEncapEth != 0) {
		mismatches = append(mismatches, "geneve_encap_eth")
	}
	existingLocator := geneveLocatorFromConfig(existing)
	if requested.GeneveLocator != existingLocator {
		mismatches = append(mismatches, fmt.Sprintf("geneve_locator: requested %s, existing %s", requested.GeneveLocator, existingLocator))
	} else {
		switch requested.GeneveLocator {
		case GeneveLocatorPort:
			// Before the default was applied consistently, an omitted JSON or
			// directly-constructed port base was persisted as zero. An omitted
			// request may reopen that exact historical switch without changing
			// its active wire config. An explicit 50000 request still mismatches.
			legacyOmittedBase := requested.genevePortBaseDefaulted && existing.GenevePortBase == 0
			if !legacyOmittedBase && uint32(requested.GenevePortBase) != existing.GenevePortBase {
				mismatches = append(mismatches, fmt.Sprintf("geneve_port_base: requested %d, existing %d", requested.GenevePortBase, existing.GenevePortBase))
			}
		case GeneveLocatorTLV:
			existingTLV := geneveTLVLocatorFromConfig(existing)
			if requested.GeneveTLVLocator == nil || *requested.GeneveTLVLocator != existingTLV {
				requestedTLV := "<missing>"
				if requested.GeneveTLVLocator != nil {
					requestedTLV = requested.GeneveTLVLocator.String()
				}
				mismatches = append(mismatches, fmt.Sprintf("geneve_tlv_locator: requested %s, existing %s", requestedTLV, existingTLV.String()))
			}
		}
	}

	if len(mismatches) > 0 {
		return fmt.Errorf("switch %s already exists with different config (%s): %w",
			requested.Name, strings.Join(mismatches, "; "), ErrConfigMismatch)
	}
	return nil
}

// A retained switch can have both TAP and veth ports, including ones
// provisioned with a different MTU than the original startup estimate.
// Read one inventory in its own namespace. Never resize a live device.
func checkRetainedTransitMTU(cfg Config, ns *netns.NetNS, slots *MmappedSlots) error {
	mtus := make(map[string]int)
	ports := make(map[uint32]int)
	if err := netnsDoFn(ns, func() error {
		links, err := netlinkLinkList()
		if err != nil {
			return err
		}
		for _, l := range links {
			mtus[l.Attrs().Name] = l.Attrs().MTU
			ports[uint32(l.Attrs().Index)] = l.Attrs().MTU
		}
		return nil
	}); err != nil {
		return fmt.Errorf("inspect retained transit MTU: %w", err)
	}
	actual, exists := mtus[cfg.TransitDev]
	if !exists {
		return fmt.Errorf("retained Transit device %s missing: %w", cfg.TransitDev, ErrConfigMismatch)
	}
	port := cfg.MTU
	for i := uint32(0); i < cfg.NumPorts; i++ {
		if idx := atomic.LoadUint32(&slots.GetSlot(i).Ifindex); idx != 0 {
			port = max(port, ports[idx])
		}
	}
	for i := range cfg.MgmtExtracts {
		port = max(port, mtus[cfg.MgmtDeviceName(i)])
	}
	if port == 0 {
		port = defaultPortMTU
	}
	if err := resolveTransitMTU(&cfg, port); err != nil {
		return fmt.Errorf("%w: %v; drain and recreate the switch", ErrConfigMismatch, err)
	}
	if actual < cfg.TransitDevMTU || (!cfg.TransitDevMTUAuto && actual != cfg.TransitDevMTU) {
		return fmt.Errorf("%w: retained %s MTU %d cannot satisfy transit_dev_mtu %d; drain and recreate the switch", ErrConfigMismatch, cfg.TransitDev, actual, cfg.TransitDevMTU)
	}
	return nil
}

// StopOptions controls how Stop behaves.
type StopOptions struct {
	Force bool // true: two-round forced stop (free/reserved first, then used); false: safe mode
}

// portIfaceToDel holds a port slot's ID and ifindex for device deletion.
type portIfaceToDel struct {
	slotID  uint32
	ifindex uint32
}

// countAllocatedSlots returns count of slots that are Allocated (not Free, not Reserved).
// This is a standalone function used by reserveFreeSlots which operates on a subset of slots.
const (
	cleanupMaxRetries = 3
	cleanupRetryDelay = 100 * time.Millisecond
)

// cleanupState tracks created resources for rollback on error
type cleanupState struct {
	linkOwner      net.HardwareAddr
	pinDirCreated  bool // Whether pin directory was created by mkdir
	bpfLoaded      bool
	mapsPinned     bool
	mgmtIfindexes  []int        // Ifindexes of created mgmt veths (in switch ns)
	transitMoved   bool         // Whether transit device was moved
	transitDevName string       // Transit device name (for restoration)
	callerNs       *netns.NetNS // Caller namespace (for transit restoration)
}

// retryCleanup executes a cleanup operation with retries
func retryCleanup(fn func() error) error {
	var lastErr error
	for i := 0; i < cleanupMaxRetries; i++ {
		if err := fn(); err == nil {
			return nil
		} else {
			lastErr = err
			if i < cleanupMaxRetries-1 {
				time.Sleep(cleanupRetryDelay)
			}
		}
	}
	return lastErr
}

// cleanup performs rollback of all created resources in reverse order
func (cs *cleanupState) cleanup(cfg *Config, switchNs *netns.NetNS, objects *bpf.Objects) {
	var cleanupErrors []string

	// 1. Restore transit device (if moved)
	if cs.transitMoved && cs.callerNs != nil && cs.transitDevName != "" {
		err := retryCleanup(func() error {
			return netnsMoveDevice(cs.transitDevName, switchNs, cs.callerNs)
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[cleanup] failed to move transit device %s back: %v\n", cs.transitDevName, err)
			cleanupErrors = append(cleanupErrors, fmt.Sprintf("transit device: %v", err))
		}
		cs.callerNs.Close()
	}

	// 2. Tagged links may exist even if setup failed before returning an index.
	if cs.linkOwner != nil && cs.mapsPinned {
		if err := removeWorkerLinks(switchNs, cfg.Name, cs.linkOwner, len(cfg.MgmtExtracts)); err != nil {
			fmt.Fprintf(os.Stderr, "[cleanup] keep switch pins for retry: %v\n", err)
			objects.Close()
			return
		}
	}

	// 3. Delete mgmt veth pairs by ifindex
	for _, ifindex := range cs.mgmtIfindexes {
		err := retryCleanup(func() error {
			return netlinkDelLinkByIndexInNs(switchNs, ifindex)
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[cleanup] failed to delete mgmt veth ifindex %d: %v\n", ifindex, err)
			cleanupErrors = append(cleanupErrors, fmt.Sprintf("mgmt veth ifindex %d: %v", ifindex, err))
		}
	}

	// 4. Close BPF objects (no retry needed, memory operation)
	if cs.bpfLoaded && objects != nil {
		objects.Close()
	}

	// 5. Unpin BPF maps / remove pin directory
	if cs.mapsPinned || cs.pinDirCreated {
		if err := bpfUnpinMaps(cfg.Name); err != nil {
			fmt.Fprintf(os.Stderr, "[cleanup] failed to unpin BPF maps: %v\n", err)
			cleanupErrors = append(cleanupErrors, fmt.Sprintf("BPF maps: %v", err))
		}
	}

	// Report cleanup errors
	if len(cleanupErrors) > 0 {
		fmt.Fprintf(os.Stderr, "[cleanup] %d cleanup error(s) occurred during rollback\n", len(cleanupErrors))
	}
}

// StartOutput represents the JSON output of the start command.
type StartOutput struct {
	Switch           string            `json:"switch"`
	SwitchNetNS      string            `json:"switch_netns"`
	SwitchMaps       map[string]string `json:"switch_maps"`
	PortNetNS        string            `json:"port_netns"`
	Ports            uint32            `json:"ports"`
	PortsUsed        uint32            `json:"ports_used"`
	PortsAvailable   uint32            `json:"ports_available"`
	PortsReserved    uint32            `json:"ports_reserved"`
	FloatingIPBase   string            `json:"floating_ip_base"`
	GenerationBits   uint8             `json:"generation_bits,omitempty"`
	MgmtPlanes       []MgmtPlaneInfo   `json:"mgmt_planes,omitempty"`
	MgmtServices     []MgmtServiceInfo `json:"mgmt_services,omitempty"`
	TransitType      string            `json:"transit_type"`
	TransitDevMode   string            `json:"transit_dev_mode,omitempty"`
	TransitDev       string            `json:"transit_dev,omitempty"`
	TransitDevIP     string            `json:"transit_dev_ip,omitempty"`
	GeneveLocator    string            `json:"geneve_locator,omitempty"`
	GenevePort       uint16            `json:"geneve_port,omitempty"`
	GenevePortBase   uint16            `json:"geneve_port_base,omitempty"`
	GeneveTLVLocator string            `json:"geneve_tlv_locator,omitempty"`
}
