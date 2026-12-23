package vswitch

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	connectornetlink "github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
)

func newGeneveAttachTestContext(cfg *SwitchConfig, withOptionsMap bool) (*switchContext, *MmappedSlots) {
	if cfg.N_ports == 0 {
		cfg.N_ports = 2
	}
	if cfg.GenevePortBase == 0 {
		cfg.GenevePortBase = uint32(DefaultGenevePortBase)
	}
	slots := newMmappedSlotsForTest(cfg.N_ports)
	maps := &bpf.Maps{}
	if withOptionsMap {
		cfg.Features |= SwitchFPortUp
		maps.GeneveOpts = &ebpf.Map{}
		acquireControlLockFn = func(string) (*ControlLock, error) { return &ControlLock{}, nil }
		verifyCurrentSwitchFn = func(*switchContext) error { return nil }
	}
	return &switchContext{
		name:      "sw0",
		maps:      maps,
		cfg:       cfg,
		meta:      &SwitchMetadata{},
		mmapSlots: slots,
		statsMgr:  NewStatsManager(&mockBPFMapWithSlot{}, cfg.N_ports),
	}, slots
}

func TestAttachFixedLocatorRequiresGeneveOptsMap(t *testing.T) {
	for _, locator := range []GeneveLocator{GeneveLocatorVNI, GeneveLocatorTLV} {
		t.Run(locator.String(), func(t *testing.T) {
			cfg := &SwitchConfig{GeneveLocator: uint8(locator)}
			s, slots := newGeneveAttachTestContext(cfg, false)
			_, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true})
			if err == nil || !strings.Contains(err.Error(), "rebuild the switch") {
				t.Fatalf("error = %v", err)
			}
			if slots.GetInnerIP(0) != 0 {
				t.Fatal("capability validation happened after CAS")
			}
		})
	}
}

func TestAttachGeneveOptionsMapFailureRollsBack(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error {
		return errors.New("injected update failure")
	}
	_, err := s.Attach(AttachOptions{
		InnerIP:           net.ParseIP("10.0.0.1"),
		SkipDevice:        true,
		TransitGeneveOpts: []GeneveOption{{Class: 1, Type: 2}},
	})
	if err == nil || !strings.Contains(err.Error(), "injected update failure") {
		t.Fatalf("error = %v", err)
	}
	if slots.GetInnerIP(0) != 0 || slots.GetSlot(0).GeneveOptsLen != 0 {
		t.Fatalf("rollback state: inner=%#x hint=%d", slots.GetInnerIP(0), slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestCurrentAttachDetachDoNotUseLifecycleLock(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	acquireControlLockFn = func(string) (*ControlLock, error) { t.Fatal("exclusive lifecycle lock used"); return nil, nil }
	syscallFlock = func(int, int) error {
		t.Error("flock used on attachment fast path")
		return errors.New("unexpected flock")
	}
	verifyCurrentSwitchFn = func(*switchContext) error { t.Fatal("switch verification used"); return nil }
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	if _, err := s.Attach(AttachOptions{Port: 1, InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Detach(DetachOptions{Port: 1, SkipDevice: true}); err != nil {
		t.Fatal(err)
	}
	if slots.GetInnerIP(0) != InnerIPFree {
		t.Fatalf("inner=%#x", slots.GetInnerIP(0))
	}
}

func TestAttachEmptyOptionsOverwritesOldMapValue(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	slots.GetSlot(0).GeneveOptsLen = 12
	var written GeneveOptsValue
	writeGeneveOptsFn = func(_ BPFMap, slotID uint32, value *GeneveOptsValue) error {
		if slotID != 0 {
			t.Fatalf("slotID = %d", slotID)
		}
		written = *value
		return nil
	}
	if _, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true}); err != nil {
		t.Fatal(err)
	}
	if written.Len != 0 || written.Critical != 0 || written.Data != [64]uint8{} {
		t.Fatalf("empty overwrite = %#v", written)
	}
	if slots.GetSlot(0).GeneveOptsLen != 0 {
		t.Fatalf("empty attach hint = %d", slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestAttachSlotReuseDoesNotInheritOptions(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	var writes []GeneveOptsValue
	writeGeneveOptsFn = func(_ BPFMap, _ uint32, value *GeneveOptsValue) error {
		writes = append(writes, *value)
		return nil
	}
	first := AttachOptions{
		InnerIP:           net.ParseIP("10.0.0.1"),
		SkipDevice:        true,
		TransitGeneveOpts: []GeneveOption{{Class: 0x0102, Type: 2, Data: []byte{0, 0, 0, 1}}},
	}
	if _, err := s.Attach(first); err != nil {
		t.Fatal(err)
	}
	if slots.GetSlot(0).GeneveOptsLen != 8 {
		t.Fatalf("first hint = %d", slots.GetSlot(0).GeneveOptsLen)
	}
	if err := s.Detach(DetachOptions{Port: 1, SkipDevice: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.2"), SkipDevice: true}); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 2 || writes[0].Len != 8 || writes[1].Len != 0 || writes[1].Data != [64]uint8{} {
		t.Fatalf("map writes = %#v", writes)
	}
	if slots.GetSlot(0).GeneveOptsLen != 0 {
		t.Fatalf("second hint = %d", slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestAttachMTUFailureRollsBackWithHintZero(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	validateAttachMTUFn = func(*switchContext, uint32, PortKind, int) error {
		return errors.New("MTU too small")
	}
	_, err := s.Attach(AttachOptions{
		InnerIP:           net.ParseIP("10.0.0.1"),
		SkipDevice:        true,
		TransitGeneveOpts: []GeneveOption{{Class: 1, Type: 2}},
	})
	if err == nil || !strings.Contains(err.Error(), "MTU too small") {
		t.Fatalf("error = %v", err)
	}
	if slots.GetInnerIP(0) != 0 || slots.GetSlot(0).GeneveOptsLen != 0 {
		t.Fatalf("rollback state: inner=%#x hint=%d", slots.GetInnerIP(0), slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestAttachOverwritesTransitBeforeMTUValidation(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	slot := slots.GetSlot(0)
	slot.TransitGatewayIp = 0xc0000201
	slot.TransitGeneveVni = 0x00ffffff
	slot.SetTransitMacAddr(net.HardwareAddr{0, 1, 2, 3, 4, 5})
	slot.GeneveOptsLen = 12

	innerIP := net.ParseIP("10.0.0.1")
	wantInnerIP := bpf.IPToUint32(innerIP)
	wantGateway := bpf.IPToUint32(net.ParseIP("192.0.2.2"))
	wantMAC := net.HardwareAddr{6, 7, 8, 9, 10, 11}
	assertInitialized := func(stage string) {
		if got := slots.GetInnerIP(0); got != wantInnerIP || got == InnerIPReserved {
			t.Fatalf("inner IP during %s = %#x, want allocated %#x", stage, got, wantInnerIP)
		}
		got := slots.GetSlot(0)
		if got.GeneveOptsLen != 0 {
			t.Fatalf("options hint during %s = %d, want 0", stage, got.GeneveOptsLen)
		}
		if got.TransitGatewayIp != wantGateway || got.TransitGeneveVni != 0x123 {
			t.Fatalf("transit fields during %s = gateway %#x VNI %#x", stage, got.TransitGatewayIp, got.TransitGeneveVni)
		}
		if mac := net.HardwareAddr(got.TransitMac[:]); !bytes.Equal(mac, wantMAC) {
			t.Fatalf("transit MAC during %s = %s, want %s", stage, mac, wantMAC)
		}
	}
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error {
		assertInitialized("options map update")
		return nil
	}
	validateAttachMTUFn = func(*switchContext, uint32, PortKind, int) error {
		assertInitialized("MTU validation")
		return errors.New("MTU too small")
	}

	_, err := s.Attach(AttachOptions{
		InnerIP:           innerIP,
		TransitGatewayIP:  net.ParseIP("192.0.2.2"),
		TransitGeneveVNI:  0x123,
		TransitMAC:        wantMAC,
		SkipDevice:        true,
		TransitGeneveOpts: []GeneveOption{{Class: 1, Type: 2}},
	})
	if err == nil || !strings.Contains(err.Error(), "MTU too small") {
		t.Fatalf("error = %v", err)
	}
	if slots.GetInnerIP(0) != InnerIPFree || slots.GetSlot(0).GeneveOptsLen != 0 {
		t.Fatalf("rollback state: inner=%#x hint=%d", slots.GetInnerIP(0), slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestAttachDeviceMoveFailureRollsBackWithoutReserved(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	s.meta.PortNetNS = "port-ns"
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	validateAttachMTUFn = func(*switchContext, uint32, PortKind, int) error { return nil }
	netnsGetByName = func(string) (*netns.NetNS, error) { return &netns.NetNS{}, nil }
	wantInnerIP := bpf.IPToUint32(net.ParseIP("10.0.0.1"))
	movePortFn = func(_ *switchContext, _ uint32, _, _, _ *netns.NetNS, _, _ bool) error {
		if got := slots.GetInnerIP(0); got != wantInnerIP || got == InnerIPReserved {
			t.Fatalf("inner IP during device move = %#x, want allocated %#x", got, wantInnerIP)
		}
		if got := slots.GetSlot(0).GeneveOptsLen; got != 0 {
			t.Fatalf("options hint during device move = %d, want 0", got)
		}
		return errors.New("injected move failure")
	}

	_, err := s.Attach(AttachOptions{
		InnerIP:           net.ParseIP("10.0.0.1"),
		ToNetNS:           "sandbox-ns",
		TransitGeneveOpts: []GeneveOption{{Class: 1, Type: 2}},
	})
	if err == nil || !strings.Contains(err.Error(), "injected move failure") {
		t.Fatalf("error = %v", err)
	}
	if slots.GetInnerIP(0) != InnerIPFree || slots.GetSlot(0).GeneveOptsLen != 0 {
		t.Fatalf("rollback state: inner=%#x hint=%d", slots.GetInnerIP(0), slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestValidateAttachMTUErrorDetails(t *testing.T) {
	defer resetDeps()
	s, _ := newGeneveAttachTestContext(&SwitchConfig{GeneveEncapEth: 1}, true)
	s.meta = &SwitchMetadata{SwitchNetNS: "sw-ns", TransitDev: "transit0"}
	netnsGetByName = func(name string) (*netns.NetNS, error) {
		if name != "sw-ns" {
			t.Fatalf("netns name = %q", name)
		}
		return &netns.NetNS{}, nil
	}
	netlinkGetMTUInNs = func(_ connectornetlink.NetNS, name string) (int, error) {
		switch name {
		case "sw0-n1":
			return 1500, nil
		case "transit0":
			return 1570, nil
		default:
			t.Fatalf("MTU lookup for %q", name)
			return 0, nil
		}
	}

	err := validateAttachMTU(s, 0, PortKindVeth, 12)
	if err == nil {
		t.Fatal("expected MTU error")
	}
	for _, fragment := range []string{
		"transit0 MTU 1570", "port sw0-n1", "port MTU 1500",
		"base GENEVE overhead 64", "options overhead 12", "required MTU 1576",
	} {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("error %q missing %q", err, fragment)
		}
	}
}

func TestAttachLocatorOutputs(t *testing.T) {
	defer resetDeps()
	validateAttachMTUFn = func(*switchContext, uint32, PortKind, int) error { return nil }
	for _, tt := range []struct {
		name       string
		locator    GeneveLocator
		tlvClass   uint16
		tlvType    uint8
		wantPort   uint16
		wantVNI    uint32
		wantOptLen uint8
	}{
		{name: "port", locator: GeneveLocatorPort, wantPort: 50000, wantVNI: 0x123, wantOptLen: 0},
		{name: "vni", locator: GeneveLocatorVNI, wantPort: GeneveStandardPort, wantVNI: 0x123, wantOptLen: 0},
		{name: "tlv", locator: GeneveLocatorTLV, tlvClass: 0x0102, tlvType: 0x81, wantPort: GeneveStandardPort, wantVNI: 0x123, wantOptLen: 8},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &SwitchConfig{
				GeneveLocator:  uint8(tt.locator),
				GeneveTlvClass: tt.tlvClass,
				GeneveTlvType:  tt.tlvType,
			}
			s, _ := newGeneveAttachTestContext(cfg, true)
			s.meta.TransitDev = "eth0"
			writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
			out, err := s.Attach(AttachOptions{
				InnerIP:          net.ParseIP("10.0.0.1"),
				TransitGatewayIP: net.ParseIP("192.0.2.1"),
				TransitGeneveVNI: 0x123,
				SkipDevice:       true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if out.GeneveLocator != tt.locator.String() || out.GenevePort != tt.wantPort ||
				out.WireGeneveVNI != tt.wantVNI || out.GeneveOptsLen != tt.wantOptLen {
				t.Fatalf("output = %#v", out)
			}
		})
	}
}

func TestAttachTLVLocatorChecksActualMTU(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{
		GeneveLocator:  uint8(GeneveLocatorTLV),
		GeneveTlvClass: 0x0102,
		GeneveTlvType:  0x81,
	}, true)
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	var gotOverhead int
	validateAttachMTUFn = func(_ *switchContext, _ uint32, _ PortKind, overhead int) error {
		gotOverhead = overhead
		return errors.New("fixed locator MTU too small")
	}

	_, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true})
	if err == nil || !strings.Contains(err.Error(), "fixed locator MTU too small") {
		t.Fatalf("error = %v", err)
	}
	if gotOverhead != geneveTLVLocatorWireLen {
		t.Fatalf("TLV options overhead = %d", gotOverhead)
	}
	if slots.GetInnerIP(0) != InnerIPFree || slots.GetSlot(0).GeneveOptsLen != 0 {
		t.Fatalf("rollback state: inner=%#x hint=%d", slots.GetInnerIP(0), slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestAttachVNIValidationBeforeCAS(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{GeneveLocator: uint8(GeneveLocatorVNI)}, true)
	_, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.1"), TransitGeneveVNI: 0x1000, SkipDevice: true})
	if err == nil {
		t.Fatal("expected VNI range error")
	}
	if slots.GetInnerIP(0) != 0 {
		t.Fatal("VNI validation happened after CAS")
	}
}

func TestDetachReleasesDirectlyAndClearsHint(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	innerIP := bpf.IPToUint32(net.ParseIP("10.0.0.1"))
	if !slots.TryAllocate(0, innerIP) {
		t.Fatal("allocate slot")
	}
	slots.GetSlot(0).GeneveOptsLen = 12
	slots.GetSlot(0).Flags = PortFUp

	if err := s.Detach(DetachOptions{Port: 1, SkipDevice: true}); err != nil {
		t.Fatal(err)
	}
	if slots.GetInnerIP(0) != InnerIPFree || slots.GetSlot(0).GeneveOptsLen != 0 || slots.GetSlot(0).Flags != 0 {
		t.Fatalf("detach state: inner=%#x hint=%d", slots.GetInnerIP(0), slots.GetSlot(0).GeneveOptsLen)
	}
}

func TestReserveGeneveControlLockFailurePreservesFreeSlot(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	acquireControlLockFn = func(string) (*ControlLock, error) {
		return nil, errors.New("injected lock failure")
	}

	_, err := s.Reserve(ReserveOptions{Port: 1})
	if err == nil || !strings.Contains(err.Error(), "injected lock failure") {
		t.Fatalf("error = %v", err)
	}
	if slots.GetInnerIP(0) != InnerIPFree {
		t.Fatalf("lock failure reserved slot: inner=%#x", slots.GetInnerIP(0))
	}
}

func TestReserveGeneveSwitchVerificationFailurePreservesFreeSlot(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	verifyCurrentSwitchFn = func(*switchContext) error {
		return errors.New("injected stale switch")
	}

	_, err := s.Reserve(ReserveOptions{Port: 1, Force: true})
	if err == nil || !strings.Contains(err.Error(), "injected stale switch") {
		t.Fatalf("error = %v", err)
	}
	if slots.GetInnerIP(0) != InnerIPFree {
		t.Fatalf("switch verification failure reserved slot: inner=%#x", slots.GetInnerIP(0))
	}
}

func TestAttachPublishesDataplaneUpLast(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error {
		if got := slots.GetSlot(0).Flags; got != 0 {
			t.Fatalf("flags during options write=%#x", got)
		}
		return nil
	}
	validateAttachMTUFn = func(*switchContext, uint32, PortKind, int) error {
		if got := slots.GetSlot(0).Flags; got != 0 {
			t.Fatalf("flags during MTU validation=%#x", got)
		}
		return nil
	}
	out, err := s.Attach(AttachOptions{
		InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true,
		TransitGeneveOpts: []GeneveOption{{Class: 1, Type: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Port != 1 {
		t.Fatalf("port=%d", out.Port)
	}
	if got := slots.GetSlot(0).Flags; got != PortFUp {
		t.Fatalf("final flags=%#x want=%#x", got, PortFUp)
	}
}

func TestAttachRequiresAvailableTap(t *testing.T) {
	defer resetDeps()
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	for _, tap := range []uint32{0, 1} {
		s, slots := newGeneveAttachTestContext(&SwitchConfig{N_ports: 2}, true)
		veth := 1 - tap
		slots.UpdateSlotFields(veth, func(item *SlotItem) {
			item.Mode = uint8(PortKindVeth)
			item.Generation = 42
			item.TransitGeneveVni = 77
		})
		slots.UpdateSlotFields(tap, func(item *SlotItem) { item.Mode = uint8(PortKindTap); item.Ifindex = 5 })
		saved := *slots.GetSlot(veth)
		req := AttachOptions{InnerIP: net.ParseIP("10.0.0.2"), RequireTap: true, SkipDevice: true}
		for range 100 {
			out, err := s.Attach(req)
			if err != nil || out.Port != tap+1 {
				t.Fatalf("auto TAP slot %d: %+v %v", tap, out, err)
			}
			if _, err = s.Attach(req); !errors.Is(err, ErrTapRequired) {
				t.Fatalf("only veth remains free: %v", err)
			}
			if !slots.TryRelease(tap, slots.GetInnerIP(tap)) {
				t.Fatal("release tap")
			}
		}
		req.Port = int(veth + 1)
		if _, err := s.Attach(req); !errors.Is(err, ErrTapRequired) {
			t.Fatalf("explicit veth: %v", err)
		}
		if saved != *slots.GetSlot(veth) {
			t.Fatal("unselected veth fields changed")
		}
		req.RequireTap = false
		if _, err := s.Attach(req); err != nil {
			t.Fatal(err)
		}
		req.RequireTap = true
		req.Port = 0
		if _, err := s.Attach(req); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Attach(req); err == nil || !strings.Contains(err.Error(), "no free slots available") {
			t.Fatalf("expected full switch: %v", err)
		}
	}
}

// Race coverage: concurrent automatic TAP requests skip a free veth and claim distinct TAPs.
func TestRaceAutomaticTapSelection(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{N_ports: 3}, true)
	for id := uint32(1); id < 3; id++ {
		slots.UpdateSlotFields(id, func(item *SlotItem) { item.Mode = uint8(PortKindTap); item.Ifindex = id + 10 })
	}
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	results := make(chan error, 2)
	for i := range 2 {
		go func() {
			_, err := s.Attach(AttachOptions{InnerIP: net.IPv4(10, 0, 0, byte(i+1)), RequireTap: true, SkipDevice: true})
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if slots.GetInnerIP(0) != 0 || slots.CountAllocatedSlots() != 2 {
		t.Fatal("incorrect mixed-port allocation")
	}
}

// Race coverage: concurrent attachments share switch control and slot publication state.
func TestRaceConcurrentAttachDifferentSlotsOverlapWithoutControlLock(t *testing.T) {
	defer resetDeps()
	s, _ := newGeneveAttachTestContext(&SwitchConfig{N_ports: 2}, true)
	acquireControlLockFn = func(string) (*ControlLock, error) {
		t.Fatal("Attach must not acquire the exclusive switch control lock")
		return nil, errors.New("unexpected exclusive lock")
	}

	entered := make(chan uint32, 2)
	release := make(chan struct{})
	writeGeneveOptsFn = func(_ BPFMap, slotID uint32, _ *GeneveOptsValue) error {
		entered <- slotID
		<-release
		return nil
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := s.Attach(AttachOptions{Port: 1, InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true})
		errCh <- err
	}()
	go func() {
		_, err := s.Attach(AttachOptions{Port: 2, InnerIP: net.ParseIP("10.0.0.2"), SkipDevice: true})
		errCh <- err
	}()

	first := <-entered
	second := <-entered
	if first == second {
		t.Fatalf("both attaches entered slot %d", first)
	}
	close(release)
	for range 2 {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
}

// Race coverage: competing attachments mutate one shared slot and its allocation state.
func TestRaceConcurrentAttachSameSlotSingleCASWinner(t *testing.T) {
	defer resetDeps()
	s, _ := newGeneveAttachTestContext(&SwitchConfig{N_ports: 1}, true)
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	start := make(chan struct{})
	errCh := make(chan error, 2)
	for i := range 2 {
		i := i
		go func() {
			<-start
			_, err := s.Attach(AttachOptions{Port: 1, InnerIP: net.ParseIP(fmt.Sprintf("10.0.0.%d", i+1)), SkipDevice: true})
			errCh <- err
		}()
	}
	close(start)
	var success, allocated int
	for range 2 {
		err := <-errCh
		if err == nil {
			success++
			continue
		}
		if errors.Is(err, ErrPortAllocated) {
			allocated++
			continue
		}
		t.Fatalf("unexpected error: %v", err)
	}
	if success != 1 || allocated != 1 {
		t.Fatalf("success=%d allocated=%d", success, allocated)
	}
}

func TestAttachGenerationPublishesOnlyAfterFalliblePreparation(t *testing.T) {
	defer resetDeps()
	cfg := &SwitchConfig{GenerationBits: 4, FloatingIpBase: 0x64640000}
	s, slots := newGeneveAttachTestContext(cfg, true)
	const unpublished = ^uint32(0)
	observed := false
	writeGeneveOptsFn = func(_ BPFMap, slotID uint32, _ *GeneveOptsValue) error {
		observed = true
		if got := slots.GetInnerIP(slotID); got != 0x0a000001 {
			t.Fatalf("claim inner_ip=%#x", got)
		}
		if got := slots.GetSlot(slotID).Generation; got != unpublished {
			t.Fatalf("generation published before fallible preparation: %d", got)
		}
		return errors.New("stop before publication")
	}
	_, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.1"), Generation: 3, SkipDevice: true})
	if err == nil || !strings.Contains(err.Error(), "stop before publication") || !observed {
		t.Fatalf("Attach err=%v observed=%v", err, observed)
	}
	if got := slots.GetInnerIP(0); got != InnerIPFree {
		t.Fatalf("rollback inner_ip=%#x", got)
	}

	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	out, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.2"), Generation: 4, SkipDevice: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Generation != 4 || slots.GetSlot(0).Generation != 4 {
		t.Fatalf("final generation output=%d slot=%d", out.Generation, slots.GetSlot(0).Generation)
	}
}

func TestAttachRejectsMissingPublicationMap(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{Features: SwitchFPortUp}, false)
	out, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("169.254.0.21"), SkipDevice: true})
	if err == nil || out != nil || slots.GetInnerIP(0) != InnerIPFree {
		t.Fatalf("missing map accepted: out=%+v err=%v", out, err)
	}
}

// Rejecting an unsupported ABI is not a fallback execution path. No lock,
// device operation, map update or slot mutation is allowed on either method.
func TestAttachmentRejectsUnsupportedSwitchBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		features   uint8
		optionsMap bool
	}{
		{"old-with-options", 0, true},
		{"old-without-options", 0, false},
		{"missing-required-options", SwitchFPortUp, false},
	} {
		for _, detach := range []bool{false, true} {
			op := "attach"
			if detach {
				op = "detach"
			}
			t.Run(tc.name+"/"+op, func(t *testing.T) {
				defer resetDeps()
				s, slots := newGeneveAttachTestContext(&SwitchConfig{}, tc.optionsMap)
				s.cfg.Features = tc.features
				if detach && !slots.TryAllocate(0, 0x0a000001) {
					t.Fatal("seed old attachment")
				}
				slot := slots.GetSlot(0)
				slot.Generation, slot.StatsReady, slot.Flags, slot.GeneveOptsLen = 3, 1, PortFUp, 12
				before := *slot
				calls := 0
				unexpected := errors.New("unexpected attachment side effect")
				acquireControlLockFn = func(string) (*ControlLock, error) { calls++; return nil, unexpected }
				syscallFlock = func(int, int) error { calls++; return unexpected }
				verifyCurrentSwitchFn = func(*switchContext) error { calls++; return unexpected }
				writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { calls++; return unexpected }
				netnsGetByName = func(string) (*netns.NetNS, error) { calls++; return nil, unexpected }
				var err error
				if detach {
					err = s.Detach(DetachOptions{Port: 1, FromNetNS: "sandbox"})
				} else {
					var out *AttachOutput
					out, err = s.Attach(AttachOptions{Port: 1, InnerIP: net.ParseIP("10.0.0.1"), ToNetNS: "sandbox"})
					if out != nil {
						t.Fatalf("unsupported Attach returned success: %+v", out)
					}
				}
				if err == nil || !strings.Contains(err.Error(), "rebuild the switch") {
					t.Fatalf("error=%v", err)
				}
				if calls != 0 || *slot != before {
					t.Fatalf("unsupported %s changed state or used fallback: calls=%d before=%+v after=%+v", op, calls, before, *slot)
				}
			})
		}
	}
}

func TestRejectInvalidPortBeforeSlotAccess(t *testing.T) {
	defer resetDeps()
	s, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	defer slots.Close()
	for _, port := range []int{-1, 3, 1<<32 + 1} {
		if _, err := s.Attach(AttachOptions{Port: port, InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true}); !errors.Is(err, ErrPortOutOfRange) {
			t.Errorf("attach %d: %v", port, err)
		}
		if _, err := s.Reserve(ReserveOptions{Port: port, Force: true}); err == nil {
			t.Errorf("reserved %d", port)
		}
		for i := uint32(0); i < 2; i++ {
			if slots.GetInnerIP(i) != InnerIPFree {
				t.Fatalf("slot %d changed", i)
			}
		}
	}
	for i := uint32(0); i < 2; i++ {
		slots.GetSlot(i).InnerIp = 100 + i
		slots.GetSlot(i).Mode = uint8(PortKindTap)
	}
	for _, port := range []int{-1, 3, 1<<32 + 1} {
		if err := s.Detach(DetachOptions{Port: port}); err == nil {
			t.Errorf("detached %d", port)
		}
		for i := uint32(0); i < 2; i++ {
			if slots.GetInnerIP(i) != 100+i {
				t.Fatalf("slot %d changed", i)
			}
		}
	}
}

func TestManagedActivationAdmission(t *testing.T) {
	defer resetDeps()
	static := initialMetadata(&Config{TransitDev: "egress-tx", TransitAddr: &net.IPNet{IP: net.ParseIP("198.18.0.2"), Mask: net.CIDRMask(24, 32)}})
	if !static.ManagedStarting || static.checkManagedStart() == nil {
		t.Error("static Transit was published before activation")
	}
	sw, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	opts := AttachOptions{Port: 1, InnerIP: net.IPv4(10, 0, 0, 2)}
	sw.meta = &SwitchMetadata{ManagedStarting: true, SwitchNetNS: "sw"}
	sw.maps.Metadata = &ebpf.Map{}
	current := *sw.meta
	getSwitchMetadataFn = func(BPFMap) (*SwitchMetadata, error) { return &current, nil }
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	if _, err := sw.Attach(opts); err == nil || slots.CountAllocatedSlots() != 0 {
		t.Fatalf("claimed uninitialized slot: %v allocated=%d", err, slots.CountAllocatedSlots())
	}
	if _, err := sw.Reserve(ReserveOptions{Port: 1}); err == nil || slots.CountReservedSlots() != 0 {
		t.Fatal("reserved uninitialized slot")
	}
	current.ManagedStarting = false
	current.SwitchNetNS = "other"
	if _, err := sw.Attach(opts); err == nil || slots.CountAllocatedSlots() != 0 {
		t.Fatal("accepted changed identity")
	}
	current.SwitchNetNS = "sw"
	slots.GetSlot(0).Ifindex = 42
	if _, err := sw.Attach(opts); err != nil {
		t.Fatalf("handle opened during startup: %v", err)
	}
	if !sw.meta.ManagedStarting {
		t.Fatal("changed cached metadata")
	}
}

func TestAutoMovePreservesLookupFailures(t *testing.T) {
	defer resetDeps()
	sw, slots := newGeneveAttachTestContext(&SwitchConfig{}, true)
	sw.meta.PortNetNS = "ports"
	writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
	netnsGetByName = func(string) (*netns.NetNS, error) { return &netns.NetNS{}, nil }
	opts := AttachOptions{InnerIP: net.ParseIP("10.0.0.1"), ToNetNS: "sandbox"}
	for _, tc := range []struct {
		lookup, move, want error
		attempts           int
	}{
		{syscall.EPERM, nil, syscall.EPERM, 1},
		{nil, syscall.ENODEV, syscall.ENODEV, 1},
		{syscall.EIO, nil, syscall.EIO, 1},
		{syscall.ENODEV, nil, syscall.ENODEV, 2},
	} {
		attempts := 0
		netnsGetLinkInNs = func(*netns.NetNS, string) (connectornetlink.Link, error) { attempts++; return nil, tc.lookup }
		movePortFn = func(s *switchContext, id uint32, _, source, _ *netns.NetNS, _, auto bool) error {
			if _, err := lookupPortPeer(source, PortDeviceName(s.name, id), auto); err != nil {
				return err
			}
			return tc.move
		}
		if _, err := sw.Attach(opts); !errors.Is(err, tc.want) || attempts != tc.attempts || slots.CountFreeSlots() != 2 {
			t.Errorf("move=%v lookup=%v: err=%v attempts=%d free=%d", tc.move, tc.lookup, err, attempts, slots.CountFreeSlots())
		}
	}
}

func TestRetainedTransitMTU(t *testing.T) {
	defer resetDeps()
	req, current, meta := testRequestedConfig(), testSwitchConfig(), testSwitchMetadata()
	req.NumPorts, current.N_ports = 1, 1
	retained := newMmappedSlotsForTest(req.NumPorts)
	defer retained.Close()
	retained.GetSlot(0).Ifindex = 9
	ns := &netns.NetNS{}
	meta.TransitDevAddr, meta.TransitDevNexthop = "192.0.2.1/24", "192.0.2.2"
	netnsGetByName = func(name string) (*netns.NetNS, error) {
		if name != meta.SwitchNetNS {
			t.Fatalf("wrong namespace %s", name)
		}
		return &netns.NetNS{}, nil
	}
	netnsDoFn = func(_ *netns.NetNS, fn func() error) error { return fn() }
	netlinkSetMTU = func(string, int) error { t.Fatal("changed retained MTU"); return nil }
	port, transit := 1500, 1550
	netlinkLinkList = func() ([]nl.Link, error) {
		return []nl.Link{
			&nl.Dummy{LinkAttrs: nl.LinkAttrs{Name: meta.TransitDev, MTU: transit}},
			&nl.Dummy{LinkAttrs: nl.LinkAttrs{Name: req.TapDeviceName(0), Index: 9, MTU: port}},
		}, nil
	}
	netlinkGetMTUInNs = func(_ connectornetlink.NetNS, name string) (int, error) {
		if name == meta.TransitDev {
			return transit, nil
		}
		return port, nil
	}
	for _, mtu := range []int{1550, 1614} {
		transit = mtu
		for _, request := range []int{1550, 1614, -1} {
			req.TransitDevMTU, req.TransitDevMTUAuto = max(0, request), request == -1
			err := checkRetainedTransitMTU(*req, ns, retained)
			mismatch := request != mtu && !(request == -1 && mtu == 1614)
			if mismatch && (!IsConfigMismatch(err) || !strings.Contains(err.Error(), "drain")) || !mismatch && err != nil {
				t.Errorf("retained %d, request %d: %v", mtu, request, err)
			}
		}
		s, slots := newGeneveAttachTestContext(current, true)
		s.meta = meta
		writeGeneveOptsFn = func(BPFMap, uint32, *GeneveOptsValue) error { return nil }
		_, err := s.Attach(AttachOptions{InnerIP: net.ParseIP("10.0.0.1"), SkipDevice: true, TransitGeneveOpts: []GeneveOption{{Class: 1, Type: 2, Data: make([]byte, 4)}}})
		if mtu == 1550 && (err == nil || !strings.Contains(err.Error(), "1558")) || mtu == 1614 && err != nil {
			t.Errorf("attach with 8 option bytes, MTU %d: %v", mtu, err)
		}
		slots.Close()
	}
	port = 1550
	if !IsConfigMismatch(checkRetainedTransitMTU(*req, ns, retained)) {
		t.Error("auto ignored the actual TAP MTU")
	}
}
