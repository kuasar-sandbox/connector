package vswitch

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
)

// --- ProvisionPorts tests ---

// newProvisionTestSwitch creates a switchContext with test mmap slots for ProvisionPorts tests.
// slotStates defines the InnerIP value for each slot (use InnerIPReserved, InnerIPFree, or an IP).
func newProvisionTestSwitch(name string, slotStates []uint32) *switchContext {
	numSlots := uint32(len(slotStates))
	m := newMmappedSlotsForTest(numSlots)
	for i, state := range slotStates {
		if state != InnerIPFree {
			slot := m.GetSlot(uint32(i))
			slot.InnerIp = state
		}
	}
	cfg := &SwitchConfig{N_ports: numSlots}
	meta := &SwitchMetadata{
		SwitchNetNS: "test_switch_ns",
		PortNetNS:   "test_port_ns",
	}
	return &switchContext{
		name:      name,
		maps:      &bpf.Maps{},
		cfg:       cfg,
		meta:      meta,
		mmapSlots: m,
	}
}

// mockProvisionDeps sets up all deps needed by ProvisionPorts and returns a cleanup function.
// vethErr and tcErr control whether netlinkCreateVethPairs or netlinkAddClsactWithBlock fail.
func mockProvisionDeps(sw *switchContext, vethErr, tcErr error) {
	mockStartControlDeps()
	openSwitchFn = func(switchName string) (Interface, error) {
		return sw, nil
	}
	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netnsDoFn = func(ns *netns.NetNS, f func() error) error {
		return f()
	}
	netnsGetLinkInNs = func(ns *netns.NetNS, name string) (nl.Link, error) {
		index, err := netlinkGetLinkIndexInNs(ns, name)
		return &nl.Veth{LinkAttrs: nl.LinkAttrs{Name: name, Index: index, ParentIndex: 42, Group: PortLinkGroup, Flags: net.FlagUp}}, err
	}
	checkWorkerPeerFn = func(*netns.NetNS, nl.Link, *netns.NetNS, string, net.HardwareAddr, bool) error { return nil }
	netlinkCreateVethPairs = func(specs []netlink.VethSpec) error {
		return vethErr
	}
	netlinkAddClsactWithBlock = func(ifIndex int, blockIndex uint32) error {
		return tcErr
	}
}

func TestProvisionPortsSpecificPort(t *testing.T) {
	defer resetDeps()

	// 4 slots, all Reserved
	sw := newProvisionTestSwitch("sw0", []uint32{
		InnerIPReserved, InnerIPReserved, InnerIPReserved, InnerIPReserved,
	})
	defer sw.mmapSlots.Close()
	mockProvisionDeps(sw, nil, nil)

	// opts.Port=2 means only provision slot index 1 (port numbering is 1-based)
	out, err := ProvisionPorts("sw0", ProvisionOptions{Port: 2})
	if err != nil {
		t.Fatalf("ProvisionPorts: %v", err)
	}
	if out.Provisioned != 1 {
		t.Errorf("Provisioned = %d, want 1", out.Provisioned)
	}
	// Slot 1 should be Free now (provisioned), others still Reserved
	if ip := sw.mmapSlots.GetInnerIP(1); ip != InnerIPFree {
		t.Errorf("slot 1 InnerIP = %#x, want Free", ip)
	}
	if ip := sw.mmapSlots.GetInnerIP(0); ip != InnerIPReserved {
		t.Errorf("slot 0 should still be Reserved, got %#x", ip)
	}
	if ip := sw.mmapSlots.GetInnerIP(2); ip != InnerIPReserved {
		t.Errorf("slot 2 should still be Reserved, got %#x", ip)
	}
}

func TestProvisionPortsSkipFreeSlots(t *testing.T) {
	defer resetDeps()

	// Slots: Free, Reserved, Free, Reserved
	sw := newProvisionTestSwitch("sw0", []uint32{
		InnerIPFree, InnerIPReserved, InnerIPFree, InnerIPReserved,
	})
	defer sw.mmapSlots.Close()
	mockProvisionDeps(sw, nil, nil)

	out, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err != nil {
		t.Fatalf("ProvisionPorts: %v", err)
	}
	// Only 2 Reserved slots should be provisioned
	if out.Provisioned != 2 {
		t.Errorf("Provisioned = %d, want 2", out.Provisioned)
	}
	// All slots should now be Free (Reserved ones got provisioned, Free ones stayed)
	for i := uint32(0); i < 4; i++ {
		if ip := sw.mmapSlots.GetInnerIP(i); ip != InnerIPFree {
			t.Errorf("slot %d InnerIP = %#x, want Free", i, ip)
		}
	}
}

func TestProvisionPortsCount(t *testing.T) {
	defer resetDeps()

	// 4 Reserved slots, but opts.Count=2 should stop after 2
	sw := newProvisionTestSwitch("sw0", []uint32{
		InnerIPReserved, InnerIPReserved, InnerIPReserved, InnerIPReserved,
	})
	defer sw.mmapSlots.Close()
	mockProvisionDeps(sw, nil, nil)

	out, err := ProvisionPorts("sw0", ProvisionOptions{Count: 2})
	if err != nil {
		t.Fatalf("ProvisionPorts: %v", err)
	}
	if out.Provisioned != 2 {
		t.Errorf("Provisioned = %d, want 2", out.Provisioned)
	}
	// First 2 slots provisioned (Free), last 2 still Reserved
	if ip := sw.mmapSlots.GetInnerIP(0); ip != InnerIPFree {
		t.Errorf("slot 0 should be Free, got %#x", ip)
	}
	if ip := sw.mmapSlots.GetInnerIP(1); ip != InnerIPFree {
		t.Errorf("slot 1 should be Free, got %#x", ip)
	}
	if ip := sw.mmapSlots.GetInnerIP(2); ip != InnerIPReserved {
		t.Errorf("slot 2 should still be Reserved, got %#x", ip)
	}
	if ip := sw.mmapSlots.GetInnerIP(3); ip != InnerIPReserved {
		t.Errorf("slot 3 should still be Reserved, got %#x", ip)
	}
}

func TestProvisionPortsVethError(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	mockProvisionDeps(sw, errors.New("veth creation failed"), nil)

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil {
		t.Fatal("expected error from veth creation, got nil")
	}
	if !containsSubstring(err.Error(), "failed to create veth") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestProvisionPortsTCError(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	mockProvisionDeps(sw, nil, errors.New("TC attach failed"))

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil {
		t.Fatal("expected error from TC attach, got nil")
	}
	if !containsSubstring(err.Error(), "failed to add clsact") {
		t.Errorf("unexpected error: %v", err)
	}
}

// --- ProvisionPorts idempotent tests ---

func TestProvisionPortsIdempotent(t *testing.T) {
	// When peer veth already exists with matching ifindex and TC attached,
	// veth creation should be skipped and CAS(Reserved→Free) still executes.
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	// Set existing ifindex in slot to match what netlinkGetLinkIndexInNs returns
	sw.mmapSlots.UpdateSlotFields(0, func(slot *SlotItem) {
		slot.Ifindex = 10
	})
	mockProvisionDeps(sw, nil, nil)

	vethCreated := false
	netlinkCreateVethPairs = func(specs []netlink.VethSpec) error {
		vethCreated = true
		return nil
	}
	// Peer device exists with ifindex=10
	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		if name == "sw0-t1" {
			return 0, syscall.ENODEV
		}
		return 10, nil
	}
	// TC already attached
	netlinkHasTCFilter = func(link netlink.Link, direction netlink.Direction) bool {
		return true
	}

	out, err := ProvisionPorts("sw0", ProvisionOptions{Port: 1})
	if err != nil {
		t.Fatalf("ProvisionPorts: %v", err)
	}
	if out.Provisioned != 1 {
		t.Errorf("Provisioned = %d, want 1", out.Provisioned)
	}
	if vethCreated {
		t.Error("veth should not have been created (peer already exists)")
	}
	// Slot should be Free now
	if ip := sw.mmapSlots.GetInnerIP(0); ip != InnerIPFree {
		t.Errorf("slot 0 InnerIP = %#x, want Free", ip)
	}
}

func TestProvisionPortsIdempotentIfindexMismatch(t *testing.T) {
	// When peer veth exists but ifindex differs from slot, slot should be updated.
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	// Slot has ifindex=10, but actual device has ifindex=20
	sw.mmapSlots.UpdateSlotFields(0, func(slot *SlotItem) {
		slot.Ifindex = 10
	})
	mockProvisionDeps(sw, nil, nil)

	netlinkCreateVethPairs = func(specs []netlink.VethSpec) error {
		t.Error("veth should not have been created")
		return nil
	}
	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		if name == "sw0-t1" {
			return 0, syscall.ENODEV
		}
		return 20, nil // Different ifindex
	}
	netlinkHasTCFilter = func(link netlink.Link, direction netlink.Direction) bool {
		return true
	}

	out, err := ProvisionPorts("sw0", ProvisionOptions{Port: 1})
	if err != nil {
		t.Fatalf("ProvisionPorts: %v", err)
	}
	if out.Provisioned != 1 {
		t.Errorf("Provisioned = %d, want 1", out.Provisioned)
	}
	// Verify ifindex was updated to 20
	slot := sw.mmapSlots.GetSlot(0)
	if slot.Ifindex != 20 {
		t.Errorf("slot.Ifindex = %d, want 20", slot.Ifindex)
	}
}

func TestProvisionPortsIdempotentTCMissing(t *testing.T) {
	// When peer veth exists but clsact/block is missing, it should be re-attached.
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	sw.mmapSlots.UpdateSlotFields(0, func(slot *SlotItem) {
		slot.Ifindex = 10
	})
	mockProvisionDeps(sw, nil, nil)

	netlinkCreateVethPairs = func(specs []netlink.VethSpec) error {
		t.Error("veth should not have been created")
		return nil
	}
	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		if name == "sw0-t1" {
			return 0, syscall.ENODEV
		}
		return 10, nil
	}
	clsactAttached := false
	netlinkAddClsactWithBlock = func(ifIndex int, blockIndex uint32) error {
		clsactAttached = true
		return nil
	}

	out, err := ProvisionPorts("sw0", ProvisionOptions{Port: 1})
	if err != nil {
		t.Fatalf("ProvisionPorts: %v", err)
	}
	if out.Provisioned != 1 {
		t.Errorf("Provisioned = %d, want 1", out.Provisioned)
	}
	if !clsactAttached {
		t.Error("clsact with block should have been re-attached")
	}
}

func TestProvisionPortsEnsureBPFFSError(t *testing.T) {
	defer resetDeps()
	// bpfEnsureBPFFS is now called inside AcquireControlLock;
	// test via acquireControlLockFn returning the bpffs error
	acquireControlLockFn = func(name string) (*ControlLock, error) {
		return nil, fmt.Errorf("failed to acquire control lock: %w",
			fmt.Errorf("failed to ensure bpffs: %w", errors.New("bpffs failed")))
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "failed to ensure bpffs") {
		t.Errorf("expected bpffs error, got: %v", err)
	}
}

func TestProvisionPortsLockError(t *testing.T) {
	defer resetDeps()
	acquireControlLockFn = func(name string) (*ControlLock, error) {
		return nil, errors.New("lock busy")
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "failed to acquire control lock") {
		t.Errorf("expected lock error, got: %v", err)
	}
}

func TestProvisionPortsNetnsError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	openSwitchFn = func(name string) (Interface, error) { return sw, nil }

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return nil, errors.New("ns not found")
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "failed to get switch netns") {
		t.Errorf("expected netns error, got: %v", err)
	}
}

func TestProvisionRetainedManagementRoutes(t *testing.T) {
	for _, routes := range [][]string{{"2001:db8::/64"}, {"192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "192.0.2.4/32"}, {"0.0.0.0/0"}} {
		t.Run(routes[0], func(t *testing.T) {
			defer resetDeps()
			sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
			defer sw.mmapSlots.Close()
			sw.meta.MgmtExtracts = []MgmtExtractMeta{{Dev: "mg0", ServiceRoutes: routes}}
			mockProvisionDeps(sw, nil, nil)
			netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
				if name == "sw0-m0" {
					return 100, nil
				}
				return 0, syscall.ENODEV
			}
			_, err := ProvisionPorts("sw0", ProvisionOptions{})
			ok := routes[0] == "0.0.0.0/0"
			if (err == nil) != ok || (sw.mmapSlots.GetInnerIP(0) == InnerIPFree) != ok {
				t.Errorf("routes %v, err=%v, slot=%+v", routes, err, sw.mmapSlots.GetSlot(0))
			}
		})
	}
}

func TestProvisionPortsWithMgmtAndTransit(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved, InnerIPReserved})
	defer sw.mmapSlots.Close()
	// Add mgmt and transit metadata
	sw.meta = &SwitchMetadata{
		SwitchNetNS:    "test_switch_ns",
		PortNetNS:      "test_port_ns",
		TransitDev:     "transit0",
		TransitDevAddr: "10.0.0.1/24",
		MgmtExtracts: []MgmtExtractMeta{
			{
				NetNS:         "mgmt_ns",
				Dev:           "mgmt0",
				ServiceRoutes: []string{"192.168.0.0/16", "172.16.0.0/12"},
			},
		},
	}
	mockProvisionDeps(sw, nil, nil)

	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		switch {
		case containsSubstring(name, "-m"):
			return 100, nil // mgmt device
		case name == "transit0":
			return 200, nil // transit device
		default:
			return 0, syscall.ENODEV // port peer not found → create
		}
	}

	out, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err != nil {
		t.Fatalf("ProvisionPorts: %v", err)
	}
	if out.Provisioned != 2 {
		t.Errorf("Provisioned = %d, want 2", out.Provisioned)
	}

	// Verify mgmt CIDRs written to slot
	slot := sw.mmapSlots.GetSlot(0)
	if slot.MgmtCidrCount != 2 {
		t.Errorf("MgmtCidrCount = %d, want 2", slot.MgmtCidrCount)
	}
	// First CIDR in MgmtCidrs0, second in MgmtCidrsExt[0]
	if slot.MgmtCidrs0.Ifindex != 100 {
		t.Errorf("MgmtCidrs0.Ifindex = %d, want 100", slot.MgmtCidrs0.Ifindex)
	}
	if slot.MgmtCidrsExt[0].Ifindex != 100 {
		t.Errorf("MgmtCidrsExt[0].Ifindex = %d, want 100", slot.MgmtCidrsExt[0].Ifindex)
	}
	if slot.MgmtCidrs0.Ip != bpf.IPToUint32(net.ParseIP("192.168.0.0")) ||
		slot.MgmtCidrs0.Mask != bpf.MaskToUint32(net.CIDRMask(16, 32)) {
		t.Errorf("MgmtCidrs0 match = ip %#x mask %#x, want 192.168.0.0/16", slot.MgmtCidrs0.Ip, slot.MgmtCidrs0.Mask)
	}
	if slot.MgmtCidrsExt[0].Ip != bpf.IPToUint32(net.ParseIP("172.16.0.0")) ||
		slot.MgmtCidrsExt[0].Mask != bpf.MaskToUint32(net.CIDRMask(12, 32)) {
		t.Errorf("MgmtCidrsExt[0] match = ip %#x mask %#x, want 172.16.0.0/12", slot.MgmtCidrsExt[0].Ip, slot.MgmtCidrsExt[0].Mask)
	}

	// Verify transit info written to slot
	if slot.TransitIfindex != 200 {
		t.Errorf("TransitIfindex = %d, want 200", slot.TransitIfindex)
	}
	if slot.TransitIp == 0 {
		t.Error("TransitIp should be non-zero")
	}
}

func TestProvisionPortsTransitMissingAddr(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	sw.meta = &SwitchMetadata{
		SwitchNetNS: "test_switch_ns",
		PortNetNS:   "test_port_ns",
		TransitDev:  "transit0",
		// TransitDevAddr intentionally empty
	}
	mockProvisionDeps(sw, nil, nil)

	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		return 200, nil
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "transit address missing") {
		t.Errorf("expected transit address error, got: %v", err)
	}
}

func TestProvisionPortsTransitInvalidAddr(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	sw.meta = &SwitchMetadata{
		SwitchNetNS:    "test_switch_ns",
		PortNetNS:      "test_port_ns",
		TransitDev:     "transit0",
		TransitDevAddr: "not-a-cidr",
	}
	mockProvisionDeps(sw, nil, nil)

	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		return 200, nil
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "failed to parse transit address") {
		t.Errorf("expected parse error, got: %v", err)
	}
}

func TestProvisionPortsTransitIfindexError(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	sw.meta = &SwitchMetadata{
		SwitchNetNS:    "test_switch_ns",
		PortNetNS:      "test_port_ns",
		TransitDev:     "transit0",
		TransitDevAddr: "10.0.0.1/24",
	}
	mockProvisionDeps(sw, nil, nil)

	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		if name == "transit0" {
			return 0, errors.New("device gone")
		}
		return 10, nil
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "failed to get ifindex for transit") {
		t.Errorf("expected transit ifindex error, got: %v", err)
	}
}

func TestProvisionPortsMgmtIfindexError(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	sw.meta = &SwitchMetadata{
		SwitchNetNS: "test_switch_ns",
		PortNetNS:   "test_port_ns",
		MgmtExtracts: []MgmtExtractMeta{
			{NetNS: "mgmt_ns", Dev: "mgmt0", ServiceRoutes: []string{"192.168.0.0/16"}},
		},
	}
	mockProvisionDeps(sw, nil, nil)

	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		if containsSubstring(name, "-m") {
			return 0, errors.New("mgmt device missing")
		}
		return 10, nil
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "failed to get ifindex for mgmt") {
		t.Errorf("expected mgmt ifindex error, got: %v", err)
	}
}

func TestProvisionPortsMgmtInvalidRoute(t *testing.T) {
	defer resetDeps()

	sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
	defer sw.mmapSlots.Close()
	sw.meta = &SwitchMetadata{
		SwitchNetNS: "test_switch_ns",
		PortNetNS:   "test_port_ns",
		MgmtExtracts: []MgmtExtractMeta{
			{NetNS: "mgmt_ns", Dev: "mgmt0", ServiceRoutes: []string{"not-a-cidr"}},
		},
	}
	mockProvisionDeps(sw, nil, nil)

	netlinkGetLinkIndexInNs = func(ns netlink.NetNS, name string) (int, error) {
		return 100, nil
	}

	_, err := ProvisionPorts("sw0", ProvisionOptions{})
	if err == nil || !containsSubstring(err.Error(), "failed to parse mgmt service route") {
		t.Errorf("expected route parse error, got: %v", err)
	}
}

func TestInvalidProvisionDoesNotChangeAnySlot(t *testing.T) {
	for _, opts := range []ProvisionOptions{
		{Port: -1}, {Count: -1}, {Port: 1, Count: 1}, {Port: 5}, {Port: 1<<32 + 1},
	} {
		t.Run(fmt.Sprint(opts), func(t *testing.T) {
			defer resetDeps()
			sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved, InnerIPReserved, InnerIPReserved, InnerIPReserved})
			defer sw.mmapSlots.Close()
			mockProvisionDeps(sw, nil, nil)
			if _, err := ProvisionPorts("sw0", opts); err == nil {
				t.Fatal("invalid selector accepted")
			}
			for i := uint32(0); i < 4; i++ {
				if got := sw.mmapSlots.GetInnerIP(i); got != InnerIPReserved {
					t.Errorf("slot %d changed to %d", i, got)
				}
			}
		})
	}
}

func TestProvisionUnknownPortIdentity(t *testing.T) {
	for _, kind := range []PortKind{PortKindTap, PortKindVeth} {
		t.Run(kind.String(), func(t *testing.T) {
			defer resetDeps()
			sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
			mockProvisionDeps(sw, nil, nil)
			netlinkGetLinkIndexInNs = func(netlink.NetNS, string) (int, error) { return 0, syscall.EIO }
			netlinkCreateVethPairs = func([]netlink.VethSpec) error { t.Fatal("created veth despite unknown identity"); return nil }
			netlinkCreateTapInNs = func(netlink.NetNS, netlink.TapSpec) (int, error) {
				t.Fatal("created TAP despite unknown identity")
				return 0, nil
			}
			_, err := ProvisionPorts("sw0", ProvisionOptions{Port: 1, Mode: kind})
			if !errors.Is(err, syscall.EIO) || sw.mmapSlots.GetInnerIP(0) != InnerIPReserved || sw.mmapSlots.GetSlot(0).Ifindex != 0 {
				t.Fatalf("provision: %v", err)
			}
		})
	}
}

func TestLegacyAmbiguousModeChange(t *testing.T) {
	for _, mode := range []PortKind{PortKindTap, PortKindVeth} {
		t.Run(mode.String(), func(t *testing.T) {
			defer resetDeps()
			sw := newProvisionTestSwitch("sw0", []uint32{InnerIPReserved})
			mockProvisionDeps(sw, nil, nil)
			slot := sw.mmapSlots.GetSlot(0)
			slot.Mode, slot.Ifindex = uint8(mode), 12
			netnsGetLinkInNs = func(_ *netns.NetNS, name string) (nl.Link, error) {
				if name == "sw0-t1" {
					return &nl.Tuntap{LinkAttrs: nl.LinkAttrs{Name: name, Index: 11, HardwareAddr: GetPortMAC(sw.cfg.SwitchMac[:], sw.cfg.PortMac[:], 0), Group: PortLinkGroup}, Mode: nl.TUNTAP_MODE_TAP}, nil
				}
				return &nl.Veth{LinkAttrs: nl.LinkAttrs{Name: name, Index: 12, ParentIndex: 42, Group: PortLinkGroup, Flags: net.FlagUp}}, nil
			}
			netlinkDelLinkByIndex = func(int) error { t.Fatal("deleted an unconfirmed endpoint"); return nil }
			_, err := ProvisionPorts("sw0", ProvisionOptions{Port: 1, Mode: PortKindVeth})
			if err == nil || !containsSubstring(err.Error(), "legacy") || slot.InnerIp != InnerIPReserved || slot.Ifindex != 12 {
				t.Fatalf("interrupted legacy mode %s: %+v %v", mode, slot, err)
			}
		})
	}
}
