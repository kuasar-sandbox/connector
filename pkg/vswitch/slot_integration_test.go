//go:build integration

package vswitch

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
)

func skipIfNotRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}
}

// TestVerifyCurrentSwitchWithRealPinnedMaps verifies that an open map fd is
// accepted while it is current and rejected after the same switch name is
// unpinned and recreated with a different map set.
func TestVerifyCurrentSwitchWithRealPinnedMaps(t *testing.T) {
	skipIfNotRoot(t)
	if err := bpf.EnsureBPFFS(); err != nil {
		t.Fatalf("EnsureBPFFS: %v", err)
	}

	switchName := fmt.Sprintf("test-verify-current-%d", os.Getpid())
	pinPath := filepath.Join(bpf.BPFPath, switchName)
	_ = bpf.UnpinMaps(switchName)
	t.Cleanup(func() { _ = bpf.UnpinMaps(switchName) })

	oldObjects, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects old switch: %v", err)
	}
	defer oldObjects.Close()
	if err := os.Mkdir(pinPath, 0755); err != nil {
		t.Fatalf("create old pin directory: %v", err)
	}
	if err := oldObjects.PinMaps(switchName); err != nil {
		t.Fatalf("pin old switch maps: %v", err)
	}
	oldContext := &switchContext{name: switchName, maps: oldObjects.Maps}
	if err := verifyCurrentSwitch(oldContext); err != nil {
		t.Fatalf("verify current old switch: %v", err)
	}

	if err := bpf.UnpinMaps(switchName); err != nil {
		t.Fatalf("unpin old switch: %v", err)
	}
	newObjects, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects replacement switch: %v", err)
	}
	defer newObjects.Close()
	if err := os.Mkdir(pinPath, 0755); err != nil {
		t.Fatalf("create replacement pin directory: %v", err)
	}
	if err := newObjects.PinMaps(switchName); err != nil {
		t.Fatalf("pin replacement switch maps: %v", err)
	}

	if err := verifyCurrentSwitch(oldContext); err == nil || !strings.Contains(err.Error(), "was replaced") {
		t.Fatalf("stale context verification error = %v", err)
	}
	newContext := &switchContext{name: switchName, maps: newObjects.Maps}
	if err := verifyCurrentSwitch(newContext); err != nil {
		t.Fatalf("verify replacement switch: %v", err)
	}
}

// TestMmappedSlotsWithRealMap tests MmappedSlots with actual BPF map mmap.
func TestMmappedSlotsWithRealMap(t *testing.T) {
	skipIfNotRoot(t)

	objs, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	defer objs.Close()

	numSlots := uint32(16)

	// Create mmap'd slots
	mmapSlots, err := NewMmappedSlots(objs.Maps.Slots, numSlots)
	if err != nil {
		t.Fatalf("NewMmappedSlots: %v", err)
	}
	defer mmapSlots.Close()

	// Verify initial state (all slots should be empty)
	for i := uint32(0); i < numSlots; i++ {
		if ip := mmapSlots.GetInnerIP(i); ip != 0 {
			t.Errorf("slot %d: initial InnerIP = %#x, want 0", i, ip)
		}
	}
}

// TestMmappedSlotsCASWithRealMap tests atomic CAS operations with real BPF map.
func TestMmappedSlotsCASWithRealMap(t *testing.T) {
	skipIfNotRoot(t)

	objs, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	defer objs.Close()

	numSlots := uint32(16)

	mmapSlots, err := NewMmappedSlots(objs.Maps.Slots, numSlots)
	if err != nil {
		t.Fatalf("NewMmappedSlots: %v", err)
	}
	defer mmapSlots.Close()

	// TryAllocate on empty slot should succeed
	if !mmapSlots.TryAllocate(0, 0x0a000001) {
		t.Error("TryAllocate on empty slot should succeed")
	}

	// Verify InnerIP was set
	if ip := mmapSlots.GetInnerIP(0); ip != 0x0a000001 {
		t.Errorf("InnerIP = %#x, want %#x", ip, 0x0a000001)
	}

	// TryAllocate on occupied slot should fail
	if mmapSlots.TryAllocate(0, 0x0a000002) {
		t.Error("TryAllocate on occupied slot should fail")
	}

	// TryRelease with correct IP should succeed
	if !mmapSlots.TryRelease(0, 0x0a000001) {
		t.Error("TryRelease with correct IP should succeed")
	}

	// Verify slot is now free
	if ip := mmapSlots.GetInnerIP(0); ip != 0 {
		t.Errorf("InnerIP after release = %#x, want 0", ip)
	}

	// TryRelease on empty slot should fail
	if mmapSlots.TryRelease(0, 0x0a000001) {
		t.Error("TryRelease on empty slot should fail")
	}
}

// TestMmappedSlotsFindFreeSlotWithRealMap tests FindFreeSlot with real BPF map.
func TestMmappedSlotsFindFreeSlotWithRealMap(t *testing.T) {
	skipIfNotRoot(t)

	objs, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	defer objs.Close()

	numSlots := uint32(8)

	mmapSlots, err := NewMmappedSlots(objs.Maps.Slots, numSlots)
	if err != nil {
		t.Fatalf("NewMmappedSlots: %v", err)
	}
	defer mmapSlots.Close()

	// Allocate several slots
	for i := uint32(0); i < 4; i++ {
		ip := 0x0a000001 + i
		slotID, err := mmapSlots.FindFreeSlot(ip)
		if err != nil {
			t.Fatalf("FindFreeSlot %d: %v", i, err)
		}
		if slotID != i {
			t.Errorf("FindFreeSlot %d: got slotID %d, want %d", i, slotID, i)
		}
	}

	// Release slot 2
	if !mmapSlots.TryRelease(2, 0x0a000003) {
		t.Fatal("TryRelease slot 2 failed")
	}

	// FindFreeSlot should return slot 2
	slotID, err := mmapSlots.FindFreeSlot(0x0a000010)
	if err != nil {
		t.Fatalf("FindFreeSlot after release: %v", err)
	}
	if slotID != 2 {
		t.Errorf("FindFreeSlot after release: got %d, want 2", slotID)
	}

	// Cleanup: release all allocated slots
	for i := uint32(0); i < numSlots; i++ {
		ip := mmapSlots.GetInnerIP(i)
		if ip != 0 {
			mmapSlots.TryRelease(i, ip)
		}
	}
}

// TestMmappedSlotsUpdateFieldsWithRealMap tests updating slot fields via mmap.
func TestMmappedSlotsUpdateFieldsWithRealMap(t *testing.T) {
	skipIfNotRoot(t)

	objs, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	defer objs.Close()

	numSlots := uint32(4)

	mmapSlots, err := NewMmappedSlots(objs.Maps.Slots, numSlots)
	if err != nil {
		t.Fatalf("NewMmappedSlots: %v", err)
	}
	defer mmapSlots.Close()

	// Allocate slot
	if !mmapSlots.TryAllocate(0, 0x0a000001) {
		t.Fatal("TryAllocate failed")
	}
	defer mmapSlots.TryRelease(0, 0x0a000001)

	// Update fields
	mmapSlots.UpdateSlotFields(0, func(slot *SlotItem) {
		slot.Ifindex = 42
		slot.TransitGatewayIp = 0xc0a80101
		slot.TransitGeneveVni = 12345
		slot.TransitMac = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
		slot.MgmtCidrCount = 1
		slot.MgmtCidrs0 = MgmtCIDR{
			Ip:      0x0a000000,
			Mask:    0xff000000,
			Ifindex: 5,
			MgmtMac: [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		}
	})

	// Verify fields via GetSlot
	slot := mmapSlots.GetSlot(0)
	if slot.Ifindex != 42 {
		t.Errorf("Ifindex = %d, want 42", slot.Ifindex)
	}
	if slot.TransitGatewayIp != 0xc0a80101 {
		t.Errorf("TransitGatewayIp = %#x, want %#x", slot.TransitGatewayIp, 0xc0a80101)
	}
	if slot.TransitGeneveVni != 12345 {
		t.Errorf("TransitGeneveVni = %d, want 12345", slot.TransitGeneveVni)
	}
	expectedMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	if slot.TransitMac != expectedMAC {
		t.Errorf("TransitMac = %v, want %v", slot.TransitMac, expectedMAC)
	}
	if slot.MgmtCidrCount != 1 {
		t.Errorf("MgmtCidrCount = %d, want 1", slot.MgmtCidrCount)
	}
	if slot.MgmtCidrs0.Ip != 0x0a000000 {
		t.Errorf("MgmtCidrs0.Ip = %#x, want %#x", slot.MgmtCidrs0.Ip, 0x0a000000)
	}
}

// TestMmappedSlotsConcurrentWithRealMap tests concurrent access with real BPF map.
func TestMmappedSlotsConcurrentWithRealMap(t *testing.T) {
	skipIfNotRoot(t)

	objs, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	defer objs.Close()

	numSlots := uint32(64)

	mmapSlots, err := NewMmappedSlots(objs.Maps.Slots, numSlots)
	if err != nil {
		t.Fatalf("NewMmappedSlots: %v", err)
	}
	defer mmapSlots.Close()

	// Multiple goroutines compete for slots
	const numGoroutines = 8
	const numIterations = 50

	var wg sync.WaitGroup
	allocCount := make([]int, numGoroutines)

	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			ip := uint32(0x0a000001 + gid)
			for i := 0; i < numIterations; i++ {
				// Find and allocate a free slot
				for s := uint32(0); s < numSlots; s++ {
					if mmapSlots.TryAllocate(s, ip) {
						allocCount[gid]++
						// Immediately release
						mmapSlots.TryRelease(s, ip)
						break
					}
				}
			}
		}(g)
	}

	wg.Wait()

	// Verify all slots are free
	for i := uint32(0); i < numSlots; i++ {
		if ip := mmapSlots.GetInnerIP(i); ip != 0 {
			t.Errorf("slot %d still allocated: %#x", i, ip)
		}
	}

	// Verify some allocations succeeded
	total := 0
	for _, c := range allocCount {
		total += c
	}
	if total == 0 {
		t.Error("no allocations succeeded in concurrent test")
	}
	t.Logf("total allocations across %d goroutines: %d", numGoroutines, total)
}

// TestMmappedSlotsSingleSlotContention tests contention on a single slot.
func TestMmappedSlotsSingleSlotContention(t *testing.T) {
	skipIfNotRoot(t)

	objs, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	defer objs.Close()

	mmapSlots, err := NewMmappedSlots(objs.Maps.Slots, 1)
	if err != nil {
		t.Fatalf("NewMmappedSlots: %v", err)
	}
	defer mmapSlots.Close()

	// Multiple goroutines compete for the same slot
	const numGoroutines = 10
	winners := make(chan int, numGoroutines)

	var wg sync.WaitGroup
	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			ip := uint32(0x0a000001 + gid)
			if mmapSlots.TryAllocate(0, ip) {
				winners <- gid
			}
		}(g)
	}

	wg.Wait()
	close(winners)

	// Exactly one should win
	count := 0
	var winner int
	for gid := range winners {
		count++
		winner = gid
	}
	if count != 1 {
		t.Errorf("expected exactly 1 winner, got %d", count)
	}

	// Verify winner's IP is in the slot
	expectedIP := uint32(0x0a000001 + winner)
	if ip := mmapSlots.GetInnerIP(0); ip != expectedIP {
		t.Errorf("InnerIP = %#x, want %#x", ip, expectedIP)
	}

	// Cleanup
	mmapSlots.TryRelease(0, expectedIP)
}

// TestMmappedSlotsMapConsistency verifies mmap writes are visible via map lookup.
func TestMmappedSlotsMapConsistency(t *testing.T) {
	skipIfNotRoot(t)

	objs, err := bpf.LoadObjects()
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	defer objs.Close()

	numSlots := uint32(4)

	mmapSlots, err := NewMmappedSlots(objs.Maps.Slots, numSlots)
	if err != nil {
		t.Fatalf("NewMmappedSlots: %v", err)
	}
	defer mmapSlots.Close()

	// Write via mmap
	if !mmapSlots.TryAllocate(0, 0x0a000001) {
		t.Fatal("TryAllocate failed")
	}
	mmapSlots.UpdateSlotFields(0, func(slot *SlotItem) {
		slot.Ifindex = 123
		slot.TransitGeneveVni = 9999
	})

	// Read via map lookup (not mmap)
	var slot SlotItem
	key := uint32(0)
	if err := objs.Maps.Slots.Lookup(key, &slot); err != nil {
		t.Fatalf("Slots.Lookup: %v", err)
	}

	// Verify consistency
	if slot.InnerIp != 0x0a000001 {
		t.Errorf("InnerIp via lookup = %#x, want %#x", slot.InnerIp, 0x0a000001)
	}
	if slot.Ifindex != 123 {
		t.Errorf("Ifindex via lookup = %d, want 123", slot.Ifindex)
	}
	if slot.TransitGeneveVni != 9999 {
		t.Errorf("TransitGeneveVni via lookup = %d, want 9999", slot.TransitGeneveVni)
	}

	// Cleanup
	mmapSlots.TryRelease(0, 0x0a000001)
}

// The API can exit after updating the Slot, leaving the original persistent
// TAP in place. A real one-entry map forces the first insertion to fail.
func TestProvisionReverseIndexRetry(t *testing.T) {
	skipIfNotRoot(t)
	defer resetDeps()
	reverse, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer reverse.Close()
	const idx = uint32(25)
	sw := newProvisionTestSwitch("sw", []uint32{InnerIPReserved})
	mockProvisionDeps(sw, nil, nil)
	// The first pass creates the TAP. Only a retry can reuse its
	// published identity, even if its reverse mapping is still absent.
	var tap *nl.Tuntap
	netlinkCreateTapInNs = func(_ netlink.NetNS, spec netlink.TapSpec) (int, error) {
		if tap != nil {
			t.Fatal("unexpected second TAP creation")
		}
		tap = &nl.Tuntap{LinkAttrs: nl.LinkAttrs{Name: spec.Name, HardwareAddr: spec.MACAddr, Group: spec.Group, Index: int(idx)}, Mode: nl.TUNTAP_MODE_TAP}
		return int(idx), nil
	}
	netlinkGetLinkIndexInNs = func(netlink.NetNS, string) (int, error) {
		if tap == nil {
			return 0, syscall.ENOENT
		}
		return int(idx), nil
	}
	netnsGetLinkInNs = func(_ *netns.NetNS, name string) (nl.Link, error) {
		if tap == nil || tap.Name != name {
			return nil, syscall.ENODEV
		}
		return tap, nil
	}
	upCalls := 0
	netlinkSetPortUp = func(l netlink.Link) error {
		if l != tap {
			t.Fatal("changed a different device")
		}
		upCalls++
		if upCalls == 1 {
			return syscall.EIO
		}
		tap.LinkAttrs.Flags |= net.FlagUp
		return nil
	}
	provision := func(want uint32) {
		t.Helper()
		sw.maps.IfindexToSlot, err = reverse.Clone()
		if err != nil {
			t.Fatal(err)
		}
		_, err = ProvisionPorts("sw", ProvisionOptions{Mode: PortKindTap, Port: 1})
		if (err == nil) != (want == InnerIPFree) || sw.mmapSlots.GetInnerIP(0) != want || sw.mmapSlots.GetSlot(0).Ifindex != idx || SlotPortKind(sw.mmapSlots.GetSlot(0)) != PortKindTap {
			t.Fatalf("expected %#x, got %+v, err=%v", want, sw.mmapSlots.GetSlot(0), err)
		}
	}
	if err := reverse.Put(uint32(99), uint32(2)); err != nil {
		t.Fatal(err)
	}
	provision(InnerIPReserved)
	if err := requireReverseSlot(reverse, idx, 0); err == nil {
		t.Fatal("missing mapping accepted")
	}
	if err := reverse.Delete(uint32(99)); err != nil {
		t.Fatal(err)
	}
	if err := reverse.Put(idx, uint32(2)); err != nil {
		t.Fatal(err)
	}
	provision(InnerIPReserved)
	if err := requireReverseSlot(reverse, idx, 2); err != nil {
		t.Fatal("conflicting entry was overwritten", err)
	}
	if err := reverse.Delete(idx); err != nil {
		t.Fatal(err)
	}
	// A failed LinkSetUp must not expose a reserved port or its mapping.
	provision(InnerIPReserved)
	if upCalls != 1 || tap.Attrs().Flags&net.FlagUp != 0 || requireReverseSlot(reverse, idx, 0) == nil {
		t.Fatal("published a DOWN port")
	}
	provision(InnerIPFree)
	if upCalls != 2 || tap.Attrs().Flags&net.FlagUp == 0 {
		t.Fatal("did not retry LinkSetUp")
	}
	if err := requireReverseSlot(reverse, idx, 0); err != nil {
		t.Fatal(err)
	}
}
