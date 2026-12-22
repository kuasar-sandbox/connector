package vswitch

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
)

// mockStopSwitch sets up common mocks for stop tests with configurable slot state.
// allocatedIPs is a map of slotID -> innerIP for Allocated slots; all others start Free.
// Returns the shared MmappedSlots instance used across all Open calls.
func mockStopSwitch(nPorts uint32, allocatedIPs map[uint32]uint32) *MmappedSlots {
	bpfPinPathExists = func(name string) (bool, error) { return true, nil }
	bpfLoadPinnedMaps = func(name string) (*bpf.Maps, error) { return &bpf.Maps{}, nil }
	getSwitchConfigFn = func(configMap BPFMap) (*SwitchConfig, error) {
		return &SwitchConfig{N_ports: nPorts}, nil
	}
	getSwitchMetadataFn = func(metadataMap BPFMap) (*SwitchMetadata, error) {
		return &SwitchMetadata{}, nil
	}
	slots := newMmappedSlotsForTest(nPorts)
	for slotID, ip := range allocatedIPs {
		slots.TryAllocate(slotID, ip)
		slots.UpdateSlotFields(slotID, func(s *SlotItem) {
			s.Ifindex = 100 + slotID
		})
	}
	newMmappedSlotsFn = func(slotsMap BPFArrayMap, numSlots uint32) (*MmappedSlots, error) {
		return slots, nil
	}
	newStatsManagerFn = func(statsMap BPFMap, numPorts uint32) *StatsManager {
		return &StatsManager{}
	}
	bpfUnpinMaps = func(name string) error { return nil }
	return slots
}

// mockStopSwitchWithMeta is like mockStopSwitch but with custom metadata and slot setup.
func mockStopSwitchWithMeta(nPorts uint32, meta *SwitchMetadata, setupSlots func(*MmappedSlots)) *MmappedSlots {
	bpfPinPathExists = func(name string) (bool, error) { return true, nil }
	bpfLoadPinnedMaps = func(name string) (*bpf.Maps, error) { return &bpf.Maps{}, nil }
	getSwitchConfigFn = func(configMap BPFMap) (*SwitchConfig, error) {
		return &SwitchConfig{N_ports: nPorts}, nil
	}
	getSwitchMetadataFn = func(metadataMap BPFMap) (*SwitchMetadata, error) {
		return meta, nil
	}
	slots := newMmappedSlotsForTest(nPorts)
	if setupSlots != nil {
		setupSlots(slots)
	}
	newMmappedSlotsFn = func(slotsMap BPFArrayMap, numSlots uint32) (*MmappedSlots, error) {
		return slots, nil
	}
	newStatsManagerFn = func(statsMap BPFMap, numPorts uint32) *StatsManager {
		return &StatsManager{}
	}
	bpfUnpinMaps = func(name string) error { return nil }
	return slots
}

// --- Stop wrapper tests (existing, moved from core_test.go) ---

func TestStopSwitchNotExist(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	bpfPinPathExists = func(name string) (bool, error) {
		return false, nil
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error for non-existent switch")
	}
	if !IsNotExist(err) {
		t.Errorf("expected ErrSwitchNotExist, got: %v", err)
	}
}

func TestStopLoadPinnedMapsError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	bpfPinPathExists = func(name string) (bool, error) {
		return true, nil
	}
	bpfLoadPinnedMaps = func(name string) (*bpf.Maps, error) {
		return nil, errors.New("load pinned maps failed")
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from LoadPinnedMaps")
	}
	if !IsSwitchCorrupted(err) {
		t.Errorf("expected ErrSwitchCorrupted, got: %v", err)
	}
}

func TestStopGetSwitchConfigError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	bpfPinPathExists = func(name string) (bool, error) {
		return true, nil
	}
	bpfLoadPinnedMaps = func(name string) (*bpf.Maps, error) {
		return &bpf.Maps{}, nil
	}
	getSwitchConfigFn = func(configMap BPFMap) (*SwitchConfig, error) {
		return nil, errors.New("config read failed")
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from GetSwitchConfig")
	}
	if !IsSwitchCorrupted(err) {
		t.Errorf("expected ErrSwitchCorrupted, got: %v", err)
	}
}

func TestSharedStopVerifiesBothNamespacesBeforeDeletion(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()
	var stat syscall.Stat_t
	if err := syscall.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	b := &uplink.Binding{Namespace: stat.Ino, PeerNamespace: stat.Ino + 1}
	meta := &SwitchMetadata{Shared: b, SwitchNetNS: "plane"}
	netnsGetByName = func(string) (*netns.NetNS, error) { return netns.GetCurrent() }
	deletes := 0
	netlinkDelLinkByIndexInNs = func(netlink.NetNS, int) error { deletes++; return nil }
	netlinkDeleteLinkByNameInNs = func(netlink.NetNS, string) error { deletes++; return nil }
	slots := mockStopSwitchWithMeta(1, meta, func(s *MmappedSlots) {
		s.UpdateSlotFields(0, func(slot *SlotItem) { slot.Ifindex = 100; slot.MgmtCidrCount = 1; slot.MgmtCidrs0.Ifindex = 200 })
	})
	bpfUnpinMaps = func(string) error { deletes++; return nil }
	for _, force := range []bool{false, true} {
		if _, err := ReleasePorts("sw", ReleaseOptions{Force: force}); err == nil || deletes != 0 || slots.GetInnerIP(0) != InnerIPFree || slots.GetSlot(0).Ifindex != 100 {
			t.Fatalf("modified a port in the wrong switch namespace, force=%v deletes=%d err=%v", force, deletes, err)
		}
	}
	b.Namespace, b.PeerNamespace = stat.Ino+1, stat.Ino
	if _, err := ReleasePorts("sw", ReleaseOptions{}); err == nil || deletes != 0 || slots.GetSlot(0).Ifindex != 100 {
		t.Fatal("accepted a different owner")
	}
	b.Namespace = stat.Ino
	// Namespace identity alone no longer permits an unmarked port delete.
	if _, err := ReleasePorts("sw", ReleaseOptions{}); err == nil || deletes != 0 || slots.GetSlot(0).Ifindex != 100 {
		t.Fatalf("accepted an unmarked port: %v (%d)", err, deletes)
	}
	// Simulate completed port release and check the second namespace lookup.
	slots.UpdateSlotFields(0, func(slot *SlotItem) { slot.Ifindex = 0 })
	if !slots.TryReserve(0, InnerIPFree) {
		t.Fatal("port was not free")
	}
	// A different handle can be returned between the two stop phases.
	b.PeerNamespace++
	if err := StopReleased("sw"); err == nil || deletes != 0 || slots.GetSlot(0).MgmtCidrs0.Ifindex != 200 {
		t.Fatalf("finalized a replaced namespace: %v (%d)", err, deletes)
	}
	b.PeerNamespace--
	if err := StopReleased("sw"); err == nil || deletes != 0 || slots.GetSlot(0).MgmtCidrs0.Ifindex != 200 {
		t.Fatalf("finalized a shared switch with no link owner: %v (%d)", err, deletes)
	}
}

func TestStopNetNSNotFound(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(4, &SwitchMetadata{
		SwitchNetNS: "test_ns",
		TransitDev:  "eth0",
	}, nil)

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return nil, netns.ErrNotExist
	}
	unpinCalled := false
	bpfUnpinMaps = func(name string) error {
		unpinCalled = true
		return nil
	}

	err := Stop("sw0", StopOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !unpinCalled {
		t.Error("expected bpfUnpinMaps to be called")
	}
}

func TestStopNetNSError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(4, &SwitchMetadata{
		SwitchNetNS: "test_ns",
		TransitDev:  "eth0",
	}, nil)

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return nil, errors.New("permission denied")
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from netnsGetByName")
	}
	if !containsSubstring(err.Error(), "get switch netns") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopUnpinMapsError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(4, &SwitchMetadata{}, nil)

	bpfUnpinMaps = func(name string) error {
		return errors.New("unpin failed")
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from bpfUnpinMaps")
	}
	if !containsSubstring(err.Error(), "unpin failed") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopReleasedLegacyManagementNeedsEvidence(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()
	meta := &SwitchMetadata{SwitchNetNS: "switch", MgmtExtracts: []MgmtExtractMeta{{Dev: "mg0"}}}
	mockStopSwitchWithMeta(2, meta, func(slots *MmappedSlots) {
		for i := uint32(0); i < 2; i++ {
			slots.TryReserve(i, InnerIPFree)
		}
	})
	netnsGetByName = func(string) (*netns.NetNS, error) { return &netns.NetNS{}, nil }
	netnsGetLinkInNs = func(*netns.NetNS, string) (nl.Link, error) { return &nl.Veth{}, nil }
	bpfUnpinMaps = func(string) error { t.Fatal("unpin without evidence"); return nil }
	if err := StopReleased("sw0"); err == nil || !containsSubstring(err.Error(), "legacy management") {
		t.Fatalf("stop: %v", err)
	}
}

func TestStopGetCurrentNSFailure(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{
		SwitchNetNS:  "test_ns",
		TransitDev:   "eth0",
		MgmtExtracts: []MgmtExtractMeta{{}},
	}, nil)

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return nil, netns.ErrNotExist
	}
	bpfUnpinMaps = func(name string) error {
		return nil
	}

	// When namespace doesn't exist, Stop should succeed and jump to unpin maps
	err := Stop("sw0", StopOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStopLegacyManagementCoverage(t *testing.T) {
	for _, count := range []int{3, 2} {
		t.Run(fmt.Sprintf("%d+1", count), func(t *testing.T) {
			defer resetDeps()
			mockStartControlDeps()
			first := MgmtCIDR{Ifindex: 200}
			slots := mockStopSwitchWithMeta(4, &SwitchMetadata{
				SwitchNetNS: "switch_ns", TransitDev: "eth0",
				MgmtExtracts: []MgmtExtractMeta{{Dev: "mg0", ServiceRoutes: make([]string, count)}, {Dev: "mg1", ServiceRoutes: []string{"192.0.2.1"}}},
			}, func(slots *MmappedSlots) {
				for i := uint32(0); i < 4; i++ {
					writeSlotDeviceInfo(slots, i, 100+int(i), []mgmtInfo{
						{cidrs: []MgmtCIDR{first, first, first}[:count]},
						{cidrs: []MgmtCIDR{{Ifindex: 201}}},
					}, 0, 0)
				}
			})
			netnsGetByName = func(string) (*netns.NetNS, error) { return &netns.NetNS{}, nil }
			netnsGetCurrent = func() (*netns.NetNS, error) { return &netns.NetNS{}, nil }
			netnsGetLinkInNs = func(_ *netns.NetNS, dev string) (nl.Link, error) {
				id := map[string]int{"sw0-m0": 200, "sw0-m1": 201}[dev]
				return &nl.Veth{LinkAttrs: nl.LinkAttrs{Index: id, Group: MgmtLinkGroup}}, nil
			}
			checkWorkerPeerFn = func(_ *netns.NetNS, _ nl.Link, _ *netns.NetNS, _ string, _ net.HardwareAddr, _ bool) error {
				return nil
			}
			netnsMoveDevice = func(string, *netns.NetNS, *netns.NetNS) error { return nil }
			var deleted []int
			netlinkDelLinkByIndexInNs = func(_ netlink.NetNS, id int) error { deleted = append(deleted, id); return nil }
			unpinned := false
			bpfUnpinMaps = func(string) error { unpinned = true; return nil }
			err := Stop("sw0", StopOptions{})
			if count == 3 {
				if err == nil || !containsSubstring(err.Error(), "sw0-m1") || len(deleted) != 0 || unpinned || slots.GetInnerIP(0) != InnerIPFree {
					t.Fatalf("incomplete record: err=%v deleted=%v unpinned=%v", err, deleted, unpinned)
				}
			} else if err != nil || len(deleted) != 6 || !unpinned {
				t.Fatalf("complete record: err=%v deleted=%v unpinned=%v", err, deleted, unpinned)
			}
		})
	}
}

func TestStopEmptySwitchNetNS(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(4, &SwitchMetadata{}, nil)

	unpinCalled := false
	bpfUnpinMaps = func(name string) error {
		unpinCalled = true
		return nil
	}

	err := Stop("sw0", StopOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !unpinCalled {
		t.Error("expected bpfUnpinMaps to be called")
	}
}

func TestStopTransitDeviceMoveError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(4, &SwitchMetadata{
		SwitchNetNS: "switch_ns",
		TransitDev:  "eth0",
	}, nil)

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netnsGetCurrent = func() (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netnsMoveDevice = func(devName string, fromNs, toNs *netns.NetNS) error {
		return errors.New("move failed")
	}
	netlinkDelLinkByIndexInNs = func(ns netlink.NetNS, ifindex int) error {
		return nil
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from netnsMoveDevice")
	}
	if !containsSubstring(err.Error(), "move transit device") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopTransitDeviceMoveEEXIST(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{
		SwitchNetNS: "switch_ns",
		TransitDev:  "eth0",
	}, nil)

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netnsGetCurrent = func() (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netnsMoveDevice = func(devName string, fromNs, toNs *netns.NetNS) error {
		return fmt.Errorf("failed to move device %s to netns: %w", devName, syscall.EEXIST)
	}
	netlinkDelLinkByIndexInNs = func(ns netlink.NetNS, ifindex int) error {
		return nil
	}

	unpinned := false
	bpfUnpinMaps = func(string) error { unpinned = true; return nil }
	if err := Stop("sw0", StopOptions{}); !errors.Is(err, syscall.EEXIST) || unpinned {
		t.Fatalf("lost retry after return collision: %v unpinned=%v", err, unpinned)
	}
	netnsMoveDevice = func(string, *netns.NetNS, *netns.NetNS) error { return nil }
	if err := Stop("sw0", StopOptions{}); err != nil || !unpinned {
		t.Fatalf("retry: %v unpinned=%v", err, unpinned)
	}
}

func TestStopVethDeletionError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{
		SwitchNetNS: "switch_ns",
	}, func(slots *MmappedSlots) {
		for i := uint32(0); i < 2; i++ {
			slots.UpdateSlotFields(i, func(s *SlotItem) {
				s.Ifindex = 100 + i
			})
		}
	})

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netlinkDelLinkByIndexInNs = func(ns netlink.NetNS, ifindex int) error {
		return errors.New("delete failed")
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from netlinkDelLinkByIndexInNs")
	}
	if !containsSubstring(err.Error(), "delete port veth ifindex") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopMgmtVethDeletionError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{SwitchNetNS: "switch_ns"}, func(slots *MmappedSlots) {
		for i := uint32(0); i < 2; i++ {
			slots.UpdateSlotFields(i, func(s *SlotItem) {
				s.Ifindex = 0
				s.MgmtCidrCount = 1
				s.MgmtCidrs0.Ifindex = 200
			})
		}
	})

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netlinkDelLinkByIndexInNs = func(ns netlink.NetNS, ifindex int) error {
		if ifindex == 200 {
			return errors.New("mgmt delete failed")
		}
		return nil
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from mgmt link deletion")
	}
	if !containsSubstring(err.Error(), "delete mgmt veth ifindex") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopWithMgmtCIDRsExt(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{}, func(slots *MmappedSlots) {
		for i := uint32(0); i < 2; i++ {
			slots.UpdateSlotFields(i, func(s *SlotItem) {
				s.MgmtCidrCount = 2
				s.MgmtCidrs0.Ifindex = 200
				s.MgmtCidrsExt[0].Ifindex = 201
			})
		}
	})

	var deletedIfindexes []int
	netlinkDelLinkByIndex = func(ifindex int) error {
		deletedIfindexes = append(deletedIfindexes, ifindex)
		return nil
	}

	err := Stop("sw0", StopOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(deletedIfindexes) != 2 {
		t.Errorf("expected 2 mgmt delete calls, got %d: %v", len(deletedIfindexes), deletedIfindexes)
	}
}

func TestStopGetCurrentNSError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{
		SwitchNetNS: "switch_ns",
		TransitDev:  "eth0",
	}, nil)

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netnsGetCurrent = func() (*netns.NetNS, error) {
		return nil, errors.New("get current ns failed")
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error from netnsGetCurrent")
	}
	if !containsSubstring(err.Error(), "get current netns") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopEnsureBPFFSError(t *testing.T) {
	defer resetDeps()

	// bpfEnsureBPFFS is now called inside AcquireControlLock;
	// test via acquireControlLockFn returning the bpffs error
	acquireControlLockFn = func(name string) (*ControlLock, error) {
		return nil, fmt.Errorf("failed to acquire control lock: %w",
			fmt.Errorf("failed to ensure bpffs: %w", errors.New("bpffs not mounted")))
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !containsSubstring(err.Error(), "failed to ensure bpffs") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopAcquireLockError(t *testing.T) {
	defer resetDeps()

	acquireControlLockFn = func(name string) (*ControlLock, error) {
		return nil, errors.New("lock busy")
	}

	err := Stop("sw0", StopOptions{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !containsSubstring(err.Error(), "failed to acquire control lock") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopSafeWithUsedPorts(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	slots := mockStopSwitch(4, map[uint32]uint32{
		2: 0x0A000001,
		3: 0x0A000002,
	})

	err := Stop("sw0", StopOptions{Force: false})
	if err == nil {
		t.Fatal("expected error for used ports")
	}
	if !IsPortsInUse(err) {
		t.Errorf("expected ErrPortsInUse, got: %v", err)
	}

	// Used ports should remain Allocated (no side effects)
	if slots.GetInnerIP(2) != 0x0A000001 {
		t.Errorf("slot 2 should still be allocated, got %#x", slots.GetInnerIP(2))
	}
	if slots.GetInnerIP(3) != 0x0A000002 {
		t.Errorf("slot 3 should still be allocated, got %#x", slots.GetInnerIP(3))
	}
}

func TestStopLegacySwitchWithoutGeneveOptsMap(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitch(4, map[uint32]uint32{})

	err := Stop("sw0", StopOptions{Force: false})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStopForceWithUsedPorts(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	slots := mockStopSwitch(4, map[uint32]uint32{
		1: 0x0A000001,
	})

	var deletedIfindexes []int
	netlinkDelLinkByIndex = func(ifindex int) error {
		deletedIfindexes = append(deletedIfindexes, ifindex)
		return nil
	}

	err := Stop("sw0", StopOptions{Force: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// All slots should be reserved after force stop
	for i := uint32(0); i < 4; i++ {
		if slots.GetInnerIP(i) != InnerIPReserved {
			t.Errorf("slot %d: expected InnerIPReserved, got %#x", i, slots.GetInnerIP(i))
		}
	}

	// The used port's ifindex (101) should have been deleted
	found := false
	for _, idx := range deletedIfindexes {
		if idx == 101 {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected ifindex 101 to be deleted, deleted: %v", deletedIfindexes)
	}
}

// --- ReleasePorts tests ---

func TestReleasePortsConcurrentClaim(t *testing.T) {
	slots := newMmappedSlotsForTest(3)
	for id := range uint32(3) {
		slots.GetSlot(id).Ifindex = 10 + id
	}
	if !slots.TryReserve(0, InnerIPFree) || !slots.TryAllocate(2, 0x01020304) {
		t.Fatal("setup")
	}
	if err := reserveFreeSlots(slots, 3, false); !errors.Is(err, ErrPortsInUse) {
		t.Fatalf("safe release: %v", err)
	}
	if slots.GetInnerIP(0) != InnerIPReserved || slots.GetInnerIP(1) != InnerIPFree || slots.GetInnerIP(2) != 0x01020304 {
		t.Fatal("failed to undo only the new reservations")
	}
	if err := reserveFreeSlots(slots, 3, true); err != nil {
		t.Fatal(err)
	}
	first := collectPortInterfaces(slots, 3, nil)
	if len(first) != 2 || first[0].slotID != 0 || first[1].slotID != 1 {
		t.Fatalf("force included unreserved port: %+v", first)
	}
}

func TestReleasePorts_SafeNoAllocated(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	slots := mockStopSwitchWithMeta(4, &SwitchMetadata{}, func(s *MmappedSlots) {
		// All Free, with ifindexes set (devices exist)
		for i := uint32(0); i < 4; i++ {
			s.UpdateSlotFields(i, func(slot *SlotItem) {
				slot.Ifindex = 100 + i
			})
		}
	})

	var deletedIfindexes []int
	netlinkDelLinkByIndex = func(ifindex int) error {
		deletedIfindexes = append(deletedIfindexes, ifindex)
		return nil
	}

	out, err := ReleasePorts("sw0", ReleaseOptions{Force: false})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Released != 4 {
		t.Errorf("expected Released=4, got %d", out.Released)
	}
	if out.Total != 4 {
		t.Errorf("expected Total=4, got %d", out.Total)
	}
	if out.Remaining != 0 {
		t.Errorf("expected Remaining=0, got %d", out.Remaining)
	}

	// All slots should be reserved with ifindex=0
	for i := uint32(0); i < 4; i++ {
		if slots.GetInnerIP(i) != InnerIPReserved {
			t.Errorf("slot %d: expected InnerIPReserved, got %#x", i, slots.GetInnerIP(i))
		}
		if slots.GetSlot(i).Ifindex != 0 {
			t.Errorf("slot %d: expected ifindex=0, got %d", i, slots.GetSlot(i).Ifindex)
		}
	}
	if len(deletedIfindexes) != 4 {
		t.Errorf("expected 4 deletes, got %d", len(deletedIfindexes))
	}
}

func TestReleasePorts_SafeWithAllocated(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitch(4, map[uint32]uint32{
		1: 0x0A000001,
	})

	_, err := ReleasePorts("sw0", ReleaseOptions{Force: false})
	if err == nil {
		t.Fatal("expected error for allocated ports")
	}
	if !IsPortsInUse(err) {
		t.Errorf("expected ErrPortsInUse, got: %v", err)
	}
}

func TestReleasePorts_Force(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	slots := mockStopSwitch(4, map[uint32]uint32{
		1: 0x0A000001,
		3: 0x0A000002,
	})

	var deletedIfindexes []int
	netlinkDelLinkByIndex = func(ifindex int) error {
		deletedIfindexes = append(deletedIfindexes, ifindex)
		return nil
	}

	out, err := ReleasePorts("sw0", ReleaseOptions{Force: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Released != 2 {
		t.Errorf("expected Released=2, got %d", out.Released)
	}
	if out.Remaining != 0 {
		t.Errorf("expected Remaining=0, got %d", out.Remaining)
	}

	// All slots should be reserved with ifindex=0
	for i := uint32(0); i < 4; i++ {
		if slots.GetInnerIP(i) != InnerIPReserved {
			t.Errorf("slot %d: expected InnerIPReserved, got %#x", i, slots.GetInnerIP(i))
		}
	}
}

func TestReleasePorts_Idempotent(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(4, &SwitchMetadata{}, func(s *MmappedSlots) {
		for i := uint32(0); i < 4; i++ {
			s.UpdateSlotFields(i, func(slot *SlotItem) {
				slot.Ifindex = 100 + i
			})
		}
	})

	netlinkDelLinkByIndex = func(ifindex int) error { return nil }

	out1, err := ReleasePorts("sw0", ReleaseOptions{Force: false})
	if err != nil {
		t.Fatalf("first call: unexpected error: %v", err)
	}
	if out1.Released != 4 {
		t.Errorf("first call: expected Released=4, got %d", out1.Released)
	}

	// Second call: all already reserved, no devices to delete
	out2, err := ReleasePorts("sw0", ReleaseOptions{Force: false})
	if err != nil {
		t.Fatalf("second call: unexpected error: %v", err)
	}
	if out2.Released != 0 {
		t.Errorf("second call: expected Released=0, got %d", out2.Released)
	}
}

func TestReleasePorts_DeletePortError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{SwitchNetNS: "switch_ns"}, func(s *MmappedSlots) {
		for i := uint32(0); i < 2; i++ {
			s.UpdateSlotFields(i, func(slot *SlotItem) {
				slot.Ifindex = 100 + i
			})
		}
	})

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netlinkDelLinkByIndexInNs = func(ns netlink.NetNS, ifindex int) error {
		return errors.New("device busy")
	}

	_, err := ReleasePorts("sw0", ReleaseOptions{Force: false})
	if err == nil {
		t.Fatal("expected error from port deletion")
	}
	if !containsSubstring(err.Error(), "delete port veth ifindex") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestReleasePorts_SwitchNotExist(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	bpfPinPathExists = func(name string) (bool, error) { return false, nil }

	_, err := ReleasePorts("sw0", ReleaseOptions{})
	if err == nil {
		t.Fatal("expected error for non-existent switch")
	}
	if !IsNotExist(err) {
		t.Errorf("expected ErrSwitchNotExist, got: %v", err)
	}
}

// --- StopReleased tests ---

func TestStopReleased_Success(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	// All slots Reserved with ifindex=0 (already released)
	mockStopSwitchWithMeta(4, &SwitchMetadata{}, func(s *MmappedSlots) {
		for i := uint32(0); i < 4; i++ {
			s.TryReserve(i, InnerIPFree)
		}
	})

	unpinCalled := false
	bpfUnpinMaps = func(name string) error {
		unpinCalled = true
		return nil
	}

	err := StopReleased("sw0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !unpinCalled {
		t.Error("expected bpfUnpinMaps to be called")
	}
}

func TestStopReleased_PortsNotReleased_Ifindex(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	// Slots are Reserved but have ifindex != 0
	mockStopSwitchWithMeta(4, &SwitchMetadata{}, func(s *MmappedSlots) {
		for i := uint32(0); i < 4; i++ {
			s.TryReserve(i, InnerIPFree)
		}
		s.UpdateSlotFields(0, func(slot *SlotItem) {
			slot.Ifindex = 100 // device still present
		})
	})

	err := StopReleased("sw0")
	if err == nil {
		t.Fatal("expected error for unreleased ports")
	}
	if !IsPortsNotReleased(err) {
		t.Errorf("expected ErrPortsNotReleased, got: %v", err)
	}
}

func TestStopReleased_PortsNotReleased_Allocated(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	// Slot 1 is Allocated (not Reserved) — set innerIP directly via UpdateSlotFields
	mockStopSwitchWithMeta(4, &SwitchMetadata{}, func(s *MmappedSlots) {
		for i := uint32(0); i < 4; i++ {
			s.TryReserve(i, InnerIPFree)
		}
		// Override slot 1 to Allocated by writing innerIP directly
		s.UpdateSlotFields(1, func(slot *SlotItem) {
			slot.InnerIp = 0x0A000001
		})
	})

	err := StopReleased("sw0")
	if err == nil {
		t.Fatal("expected error for allocated ports")
	}
	if !IsPortsNotReleased(err) {
		t.Errorf("expected ErrPortsNotReleased, got: %v", err)
	}
}

func TestStopReleased_UnpinError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{}, func(s *MmappedSlots) {
		for i := uint32(0); i < 2; i++ {
			s.TryReserve(i, InnerIPFree)
		}
	})

	bpfUnpinMaps = func(name string) error {
		return errors.New("unpin failed")
	}

	err := StopReleased("sw0")
	if err == nil {
		t.Fatal("expected error from bpfUnpinMaps")
	}
	if !containsSubstring(err.Error(), "unpin failed") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopReleased_MgmtDeleteError(t *testing.T) {
	defer resetDeps()
	mockStartControlDeps()

	mockStopSwitchWithMeta(2, &SwitchMetadata{SwitchNetNS: "switch_ns"}, func(s *MmappedSlots) {
		for i := uint32(0); i < 2; i++ {
			s.TryReserve(i, InnerIPFree)
			s.UpdateSlotFields(i, func(slot *SlotItem) {
				slot.Ifindex = 0 // port device already deleted
				slot.MgmtCidrCount = 1
				slot.MgmtCidrs0.Ifindex = 200
			})
		}
	})

	netnsGetByName = func(name string) (*netns.NetNS, error) {
		return &netns.NetNS{}, nil
	}
	netlinkDelLinkByIndexInNs = func(ns netlink.NetNS, ifindex int) error {
		if ifindex == 200 {
			return errors.New("mgmt delete failed")
		}
		return nil
	}

	err := StopReleased("sw0")
	if err == nil {
		t.Fatal("expected error from mgmt deletion")
	}
	if !containsSubstring(err.Error(), "delete mgmt veth ifindex") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestSharedAnchorBeforeAndAfterActivation(t *testing.T) {
	defer resetDeps()
	ns := &netns.NetNS{}
	meta := &SwitchMetadata{Shared: &uplink.Binding{Activating: true}, LinkOwner: []byte{2, 1, 2, 3, 4, 5}}
	anchor := &nl.Dummy{LinkAttrs: nl.LinkAttrs{Name: "sw-dummy", Index: 7, HardwareAddr: []byte{2, 3, 4, 5, 6, 7}}}
	netnsGetLinkInNs = func(_ *netns.NetNS, name string) (nl.Link, error) {
		if name != anchor.Name {
			t.Fatal(name)
		}
		return anchor, nil
	}
	check := func() error { return meta.checkWorkerLinks(ns, "sw", &SwitchConfig{}, checkRemoval) }
	if err := check(); err != nil {
		t.Fatal("unrelated name before LinkAdd blocked rollback", err)
	}
	meta.Shared.Activating = false
	if err := check(); err == nil {
		t.Fatal("legacy activation accepted a different MAC")
	}
	anchor.HardwareAddr = meta.LinkOwner
	if err := check(); err != nil {
		t.Fatal(err)
	}
	meta.WorkerLinks = []workerLink{{Index: 9}}
	if err := check(); err == nil {
		t.Fatal("accepted a replacement with the planned MAC")
	}
	anchor.Index = 9
	if err := check(); err != nil {
		t.Fatal(err)
	}
}
