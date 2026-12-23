//go:build integration

package vswitch

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	nl "github.com/vishvananda/netlink"
)

// Exercise actual pinned maps and device moves. The hooks only control
// the ordering of otherwise synchronous calls.
func TestSharedWorkerLifecycle(t *testing.T) {
	skipIfNotRoot(t)
	if os.Getenv("CONNECTOR_WORKER_FIXTURE") != "1" {
		cmd := exec.Command("unshare", "--net", "--mount", "--pid", "--fork", "--mount-proc", os.Args[0], "-test.run=^TestSharedWorkerLifecycle$", "-test.v", "-test.timeout=45s")
		cmd.Env = append(os.Environ(), "CONNECTOR_WORKER_FIXTURE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated worker: %v\n%s", err, out)
		}
		return
	}
	if os.Getpid() != 1 {
		t.Fatal("worker fixture requires a private PID namespace")
	}
	defer resetDeps()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	run := func(cmd string, args ...string) {
		t.Helper()
		if out, err := exec.Command(cmd, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", cmd, args, err, out)
		}
	}
	run("mount", "--make-rprivate", "/")
	run("mount", "-t", "tmpfs", "tmpfs", "/run")
	run("mount", "-t", "bpf", "bpf", "/sys/fs/bpf")
	for _, name := range []string{"plane", "ports", "guest"} {
		run("ip", "netns", "add", name)
	}
	testManagedModeRetry(t)
	testManagedTransitReadiness(t, run)
	run("ip", "link", "add", "pub0", "type", "veth", "peer", "name", "ext0")
	for _, name := range []string{"ext0", "pub0"} {
		run("ip", "link", "set", name, "mtu", "1700", "up")
	}
	run("ip", "addr", "add", "198.18.0.1/24", "dev", "pub0")
	cfg := &Config{Name: "sw", SwitchNetNS: "plane", PortNetNS: "ports", NumPorts: 4, MACAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, FloatingIPBase: net.ParseIP("100.100.96.0"), TransitDevMode: "shared", TransitDev: "pub0", DefaultMode: PortKindTap}
	start := func() Interface {
		t.Helper()
		_, err := StartReserved(cfg)
		must(err)
		sw, err := Open(cfg.Name)
		must(err)
		t.Cleanup(func() { sw.Close() })
		return sw
	}
	provision := func(kind PortKind) {
		t.Helper()
		_, err := ProvisionPorts(cfg.Name, ProvisionOptions{Mode: kind, Port: 1})
		must(err)
	}
	attach := AttachOptions{Port: 3, InnerIP: net.ParseIP("10.1.0.1")}
	sw := start()
	// With every port Reserved, the shared classifier is already required.
	st, err := Status(cfg.Name)
	must(err)
	if !st.IsReady() {
		t.Fatalf("healthy reserved switch: %+v", st.Conditions)
	}
	run("tc", "-n", "plane", "filter", "del", "block", "100")
	for _, wrong := range []bool{false, true} {
		if wrong {
			other, e := ebpf.NewProgramFromID(ebpf.ProgramID(sw.Metadata().Shared.TransitIngress))
			must(e)
			ns, e := netnsGetByName("plane")
			must(e)
			must(ns.Do(func() error { return netlink.AddBlockFilter(PortIngressBlockID, other) }))
			ns.Close()
			other.Close()
		}
		st, err = Status(cfg.Name)
		must(err)
		missing := false
		for _, c := range st.Conditions {
			if c.Type == ConditionPortDevicesReady && c.Status == ConditionFalse && c.Reason == "TCFilterMissing" {
				missing = true
			}
		}
		if st.IsReady() || !missing {
			t.Errorf("reserved switch ignored broken classifier (wrong=%v): %+v", wrong, st.Conditions)
		}
		if _, e := ProvisionPorts(cfg.Name, ProvisionOptions{Port: 1, Mode: PortKindTap}); e == nil || sw.MmapSlots().GetInnerIP(0) != InnerIPReserved {
			t.Fatal("published a port with a broken classifier")
		}
	}
	must(Stop(cfg.Name, StopOptions{}))

	sw = start()
	var indices [4]uint32
	for i := range indices {
		_, err := ProvisionPorts(cfg.Name, ProvisionOptions{Port: i + 1, Mode: PortKindTap})
		must(err)
		indices[i] = sw.MmapSlots().GetSlot(uint32(i)).Ifindex
	}
	ready := func(want bool) {
		t.Helper()
		st, err := Status(cfg.Name)
		must(err)
		if st.IsReady() != want {
			t.Fatalf("ready want %v: %+v", want, st.Conditions)
		}
	}
	ready(true)
	// A working port and a healthy Linux uplink do not prove the
	// switch-side Transit receiver can accept redirected frames.
	gateway := net.ParseIP("198.18.0.2")
	receiver := sw.Metadata().Shared.Private.Name
	immediate := AttachOptions{Port: 2, InnerIP: net.ParseIP("10.1.0.2"), TransitGatewayIP: gateway}
	deferred := AttachOptions{Port: 3, InnerIP: attach.InnerIP, TransitGatewayIP: gateway, AdminDown: true}
	up := PortUpOptions{Port: 3, InnerIP: attach.InnerIP, TransitGatewayIP: gateway}
	_, err = sw.Attach(deferred)
	must(err)
	_, err = sw.Reserve(ReserveOptions{Port: 1})
	must(err)
	run("ip", "-n", "plane", "link", "set", receiver, "down")
	ready(false)
	if _, e := sw.Attach(immediate); e == nil || sw.MmapSlots().GetInnerIP(1) != InnerIPFree {
		t.Fatalf("attached with Transit receiver down: %v", e)
	}
	if e := sw.SetPortUp(up); e == nil || sw.MmapSlots().GetSlot(2).Flags != 0 {
		t.Fatalf("published deferred attachment with Transit receiver down: %v", e)
	}
	if _, e := ProvisionPorts(cfg.Name, ProvisionOptions{Port: 1, Mode: PortKindTap}); e == nil || sw.MmapSlots().GetInnerIP(0) != InnerIPReserved {
		t.Fatalf("provisioned with Transit receiver down: %v", e)
	}
	_, err = sw.Attach(AttachOptions{Port: 4, InnerIP: net.ParseIP("10.1.0.4")})
	must(err)
	must(sw.Detach(DetachOptions{Port: 4}))
	run("ip", "-n", "plane", "link", "set", receiver, "up")
	provision(PortKindTap)
	_, err = sw.Attach(immediate)
	must(err)
	must(sw.SetPortUp(up))
	ready(true)
	must(sw.Detach(DetachOptions{Port: 2}))
	must(sw.Detach(DetachOptions{Port: 3}))
	_, err = sw.Reserve(ReserveOptions{Port: 1})
	must(err)
	list := netlinkLinkList
	// Release owns the management lock and saw no users. Complete a real
	// Attach in the owner namespace while inventory runs in the switch.
	netlinkLinkList = func() ([]nl.Link, error) {
		links, err := list()
		done := make(chan error, 1)
		go func() { _, e := sw.Attach(attach); done <- e }()
		if e := <-done; e != nil {
			return nil, e
		}
		return links, err
	}
	_, err = ReleasePorts(cfg.Name, ReleaseOptions{})
	netlinkLinkList = list
	if !errors.Is(err, ErrPortsInUse) || !IsSlotAllocated(sw.MmapSlots().GetInnerIP(2)) {
		t.Fatalf("lost concurrent Attach: %v", err)
	}
	// An existing reservation, a rolled-back claim, a new user and an
	// untouched Free port must all retain their devices and reverse entries.
	for i, index := range indices {
		id := uint32(i)
		state := sw.MmapSlots().GetInnerIP(id)
		if (i == 0 && state != InnerIPReserved) || ((i == 1 || i == 3) && state != InnerIPFree) || sw.MmapSlots().GetSlot(id).Ifindex != index {
			t.Fatalf("changed port %d during release: %+v", i+1, *sw.MmapSlots().GetSlot(id))
		}
		must(requireReverseSlot(sw.Maps().IfindexToSlot, index, id))
	}
	run("ip", "-n", "plane", "link", "show", "sw-t3")
	must(sw.Detach(DetachOptions{Port: 3}))
	attach.AdminDown = true
	_, err = sw.Attach(attach)
	must(err)
	// Exercise both immediate and deferred admission against the same
	// damaged switch, without relying on a cached status result.
	reject := func() {
		t.Helper()
		ready(false)
		if _, err := sw.Attach(AttachOptions{Port: 2, InnerIP: net.ParseIP("10.1.0.2")}); err == nil || sw.MmapSlots().GetInnerIP(1) != InnerIPFree {
			t.Fatal("attached through damaged ingress")
		}
		if sw.SetPortUp(PortUpOptions{Port: 3, InnerIP: attach.InnerIP}) == nil || sw.MmapSlots().GetSlot(2).Flags != 0 {
			t.Fatal("published through damaged ingress")
		}
	}
	for _, dev := range []string{"sw-t2", "sw-t3"} {
		run("ip", "-n", "plane", "link", "set", dev, "down")
	}
	reject()
	for _, dev := range []string{"sw-t2", "sw-t3"} {
		run("ip", "-n", "plane", "link", "set", dev, "up")
	}
	ready(true)
	run("tc", "-n", "plane", "qdisc", "del", "dev", "sw-t3", "clsact")
	if sw.SetPortUp(PortUpOptions{Port: 3, InnerIP: attach.InnerIP}) == nil || sw.MmapSlots().GetSlot(2).Flags != 0 {
		t.Fatal("published a deferred port after loss of its ingress block")
	}
	must(sw.Detach(DetachOptions{Port: 3}))
	must(Stop(cfg.Name, StopOptions{}))

	sw = start()
	_, err = ProvisionPorts(cfg.Name, ProvisionOptions{Mode: PortKindTap})
	must(err)
	_, err = sw.Reserve(ReserveOptions{Port: 1})
	must(err)
	_, err = sw.Attach(attach)
	must(err)
	ready(true)
	ns, err := netnsGetByName("plane")
	must(err)
	defer ns.Close()
	run("tc", "-n", "plane", "filter", "del", "block", "100")
	reject()
	if _, err := ProvisionPorts(cfg.Name, ProvisionOptions{Port: 1, Mode: PortKindTap}); err == nil {
		t.Fatal("provisioned with empty ingress block")
	}
	// Another real classifier, even at the right priority, cannot stand
	// in for the port ingress program. Cleanup must leave it untouched.
	other, err := ebpf.NewProgramFromID(ebpf.ProgramID(sw.Metadata().Shared.TransitIngress))
	must(err)
	defer other.Close()
	must(ns.Do(func() error { return netlink.AddBlockFilter(PortIngressBlockID, other) }))
	reject()
	if _, err := ProvisionPorts(cfg.Name, ProvisionOptions{Port: 1, Mode: PortKindTap}); err == nil {
		t.Fatal("provisioned with unrelated classifier")
	}
	must(sw.Detach(DetachOptions{Port: 3}))
	must(ns.Do(func() error {
		if !netlink.HasBlockFilter(PortIngressBlockID) {
			return errors.New("removed unrelated classifier during return")
		}
		return nil
	}))
	must(Stop(cfg.Name, StopOptions{}))

	// Move the first free peer after the switch dump. The ports dump
	// must not report the guest-owned endpoint as missing.
	sw = start()
	provision(PortKindVeth)
	_, err = ProvisionPorts(cfg.Name, ProvisionOptions{Mode: PortKindVeth, Port: 2})
	must(err)
	checkRetained := func() {
		t.Helper()
		retained, err := sw.Status()
		must(err)
		if !retained.IsReady() {
			t.Errorf("retained handle: %+v", retained.Conditions)
		}
	}
	checkRetained()
	moved := false
	dumps := 0
	netlinkLinkList = func() ([]nl.Link, error) {
		links, err := list()
		dumps++
		if dumps == 2 {
			// Require a fresh lookup of the missing second peer.
			return nil, netlink.ErrDumpInterrupted
		}
		if !moved {
			moved = true
			done := make(chan error, 1)
			go func() {
				_, e := sw.Attach(AttachOptions{Port: 1, InnerIP: attach.InnerIP, ToNetNS: "guest"})
				done <- e
			}()
			err = errors.Join(err, <-done)
		}
		return links, err
	}
	st, err = Status(cfg.Name)
	netlinkLinkList = list
	must(err)
	if !moved || dumps < 2 || !st.IsReady() {
		t.Errorf("concurrent handoff, dumps=%d: %+v", dumps, st.Conditions)
	}
	must(sw.Detach(DetachOptions{Port: 1, FromNetNS: "guest"}))
	st, err = Status(cfg.Name)
	must(err)
	if !st.IsReady() {
		t.Fatalf("after return: %+v", st.Conditions)
	}
	checkRetained()
	for _, failure := range []error{netlink.ErrDumpInterrupted, errors.New("peer inventory unavailable")} {
		dumps = 0
		netlinkLinkList = func() ([]nl.Link, error) {
			rows, err := list()
			dumps++
			if dumps == 2 {
				return rows, failure
			}
			return rows, err
		}
		st, err = Status(cfg.Name)
		netlinkLinkList = list
		must(err)
		if dumps < 2 || st.IsReady() != errors.Is(failure, netlink.ErrDumpInterrupted) {
			t.Errorf("peer dump %v: %+v", failure, st.Conditions)
		}
	}
	must(Stop(cfg.Name, StopOptions{}))

	// LinkList sees a switch endpoint whose peer has moved after the
	// initial usage check. The owner must see the same busy error as for TAP.
	sw = start()
	provision(PortKindVeth)
	slot := sw.MmapSlots().GetSlot(0)
	index := slot.Ifindex
	netlinkLinkList = func() ([]nl.Link, error) {
		links, err := list()
		done := make(chan error, 1)
		go func() {
			_, e := sw.Attach(AttachOptions{Port: 1, InnerIP: attach.InnerIP, ToNetNS: "guest"})
			done <- e
		}()
		return links, errors.Join(err, <-done)
	}
	err = Stop(cfg.Name, StopOptions{})
	netlinkLinkList = list
	if !errors.Is(err, ErrPortsInUse) || !IsSlotAllocated(sw.MmapSlots().GetInnerIP(0)) || slot.Ifindex != index {
		t.Errorf("veth takeover did not report busy: %v", err)
	}
	must(requireReverseSlot(sw.Maps().IfindexToSlot, index, 0))
	run("ip", "-n", "guest", "link", "show", "sw-p1")
	must(sw.Detach(DetachOptions{Port: 1, FromNetNS: "guest"}))
	must(Stop(cfg.Name, StopOptions{}))

	attach.AdminDown = false
	attach.Port = 1
	attach.ToNetNS = "guest"
	ret := DetachOptions{Port: 1, FromNetNS: "guest"}
	for _, tapFirst := range []bool{false, true} {
		sw := start()
		if tapFirst {
			provision(PortKindTap)
			_, err := sw.Reserve(ReserveOptions{Port: 1})
			must(err)
		}
		// Fail immediately after creating the owned endpoints, before
		// setting IFF_UP on the switch end. A retry must reuse this index.
		create := netlinkCreateVethPairs
		var index uint32
		interrupted := errors.New("interrupted before link up")
		netlinkCreateVethPairs = func(specs []netlink.VethSpec) error {
			spec := specs[0]
			attrs := nl.NewLinkAttrs()
			attrs.Name, attrs.Group, attrs.HardwareAddr = spec.Name, spec.Group, spec.MACAddr
			link := &nl.Veth{LinkAttrs: attrs, PeerName: spec.PeerName, PeerNamespace: nl.NsFd(spec.PeerNsFd), PeerHardwareAddr: spec.PeerMACAddr}
			if err := nl.LinkAdd(link); err != nil {
				return err
			}
			index = uint32(link.Index)
			return interrupted
		}
		_, err := ProvisionPorts(cfg.Name, ProvisionOptions{Mode: PortKindVeth, Port: 1})
		netlinkCreateVethPairs = create
		if !errors.Is(err, interrupted) || index == 0 || sw.MmapSlots().GetInnerIP(0) != InnerIPReserved {
			t.Fatalf("unexpected interrupted provision: %v, index=%d", err, index)
		}
		provision(PortKindVeth)
		if got := sw.MmapSlots().GetSlot(0).Ifindex; got != index {
			t.Fatalf("retry replaced port %d with %d", index, got)
		}
		ready(true)
		_, err = sw.Attach(attach)
		must(err)
		run("ip", "-n", "guest", "link", "show", "sw-p1")
		must(sw.Detach(ret))
		move := movePortFn
		movePortFn = func(s *switchContext, id uint32, ports, from, to *netns.NetNS, returning, automatic bool) error {
			if err := move(s, id, ports, from, to, returning, automatic); err != nil {
				return err
			}
			_, err := sw.Reserve(ReserveOptions{Port: 1, Force: true})
			return err
		}
		_, err = sw.Attach(attach)
		movePortFn = move
		if err == nil || !strings.Contains(err.Error(), "taken over") {
			t.Fatalf("takeover: %v", err)
		}
		run("ip", "-n", "ports", "link", "add", "sw-p1", "type", "dummy")
		if sw.Detach(ret) == nil {
			t.Fatal("returned peer through a conflicting device")
		}
		run("ip", "-n", "guest", "link", "show", "sw-p1")
		run("ip", "-n", "ports", "link", "del", "sw-p1")
		m := sw.Maps().IfindexToSlot
		must(m.Update(index, uint32(1), ebpf.UpdateExist))
		if sw.Detach(ret) == nil {
			t.Fatal("returned peer despite a conflicting reverse entry")
		}
		run("ip", "-n", "guest", "link", "show", "sw-p1")
		must(m.Delete(index))
		run("ip", "-n", "plane", "link", "set", "sw-n1", "down")
		must(sw.Detach(ret))
		run("ip", "-n", "ports", "link", "show", "sw-p1")
		if sw.MmapSlots().GetInnerIP(0) != InnerIPReserved {
			t.Fatal("returned peer reopened the port")
		}
		provision(PortKindVeth)
		must(requireReverseSlot(m, index, 0))
		ready(true)
		must(Stop(cfg.Name, StopOptions{}))
	}
}

// Use real managed ports in the worker fixture's private namespaces.
// Leave both links alive, then replay each persistent slot write boundary.
func testManagedModeRetry(t *testing.T) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{Name: "retry", SwitchNetNS: "plane", PortNetNS: "ports", NumPorts: 1,
		MACAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, FloatingIPBase: net.ParseIP("100.100.96.0"), DefaultMode: PortKindTap}
	_, err := StartReserved(cfg)
	must(err)
	sw, err := Open(cfg.Name)
	must(err)
	defer sw.Close()
	ports := sw.MmapSlots()
	index := sw.Maps().IfindexToSlot
	provision := func(mode PortKind) error {
		_, err := ProvisionPorts(cfg.Name, ProvisionOptions{Mode: mode, Port: 1})
		return err
	}
	must(provision(PortKindTap))
	for _, cut := range []string{"before index", "before mode", "before reverse", "before delete"} {
		for _, to := range []PortKind{PortKindVeth, PortKindTap} {
			_, err = sw.Reserve(ReserveOptions{Port: 1})
			must(err)
			old := *ports.GetSlot(0)
			del := netlinkDelLinkByIndex
			var attempted int
			netlinkDelLinkByIndex = func(i int) error { attempted = i; return syscall.EBUSY }
			err = provision(to)
			netlinkDelLinkByIndex = del
			slot := ports.GetSlot(0)
			next := slot.Ifindex
			if !errors.Is(err, syscall.EBUSY) || uint32(attempted) != old.Ifindex || ports.GetInnerIP(0) != InnerIPReserved || next == old.Ifindex || SlotPortKind(slot) != to {
				t.Fatalf("%s to %s: unsafe publication or cleanup: %d -> %d, delete %d, err %v", cut, to, old.Ifindex, next, attempted, err)
			}
			if cut != "before delete" {
				must(index.Delete(next))
			}
			switch cut {
			case "before index":
				slot.Ifindex, slot.Mode = old.Ifindex, old.Mode
			case "before mode":
				slot.Mode = old.Mode
			}
			must(provision(to))
			if slot.Ifindex != next || SlotPortKind(slot) != to || ports.GetInnerIP(0) != InnerIPFree {
				t.Fatalf("%s to %s: retry did not publish original target %d", cut, to, next)
			}
			must(requireReverseSlot(index, next, 0))
			var id uint32
			if err := index.Lookup(old.Ifindex, &id); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Fatalf("stale mapping: %v", err)
			}
			ns, err := netnsGetByName("plane")
			must(err)
			_, err = netns.GetLinkInNs(ns, workerPortName(cfg.Name, 0, SlotPortKind(&old)))
			ns.Close()
			if !netlink.IsLinkNotExist(err) {
				t.Fatalf("%s to %s: old device: %v", cut, to, err)
			}
			status, err := Status(cfg.Name)
			must(err)
			if !status.IsReady() || status.PortsAvailable != 1 {
				t.Fatalf("%s to %s: %+v", cut, to, status)
			}
		}
	}
	must(Stop(cfg.Name, StopOptions{}))
}

// Run only inside TestSharedWorkerLifecycle's private network namespaces.
func testManagedTransitReadiness(t *testing.T, run func(string, ...string)) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	run("ip", "link", "add", "wan0", "type", "veth", "peer", "name", "outside")
	run("ip", "link", "set", "outside", "up")
	cfg := &Config{Name: "check", SwitchNetNS: "plane", PortNetNS: "ports", NumPorts: 1,
		MACAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, FloatingIPBase: net.ParseIP("100.100.96.0"), DefaultMode: PortKindTap,
		TransitDev: "wan0", TransitDevMTU: 1550}
	if _, err := StartReserved(cfg); err == nil {
		t.Fatal("took over an unaddressed device")
	}
	run("ip", "link", "show", "wan0")
	cfg.TransitAddr, cfg.TransitNexthop, _ = ParseTransitDevAddr("192.0.2.1/24:192.0.2.2")
	_, err := Start(cfg)
	must(err)
	restart := *cfg
	restart.TransitDevMTUAuto = true
	if _, err := StartReserved(&restart); !IsConfigMismatch(err) {
		t.Fatalf("undersized retained transit: %v", err)
	}
	restart.TransitDevMTUAuto = false
	restart.TransitDevMTU = 1614
	if _, err := StartReserved(&restart); !IsConfigMismatch(err) {
		t.Fatalf("different explicit MTU: %v", err)
	}
	restart.TransitDevMTU = 0
	restart.TransitAddr, restart.TransitNexthop = nil, nil
	_, err = StartReserved(&restart)
	must(err)
	_, err = StartReserved(cfg)
	must(err)
	ready := func(want bool) {
		t.Helper()
		status, err := Status(cfg.Name)
		must(err)
		if status.IsReady() != want {
			t.Fatalf("ready=%v, want %v: %+v", status.IsReady(), want, status.Conditions)
		}
	}
	ready(true)
	var stats statsProbeObjects
	must(loadStatsProbeObjects(&stats, nil))
	defer stats.Close()
	ns, err := netns.GetByName("plane")
	must(err)
	defer ns.Close()
	for _, block := range []bool{false, true} {
		var original nl.Filter
		must(ns.Do(func() error {
			link, err := nl.LinkByName("wan0")
			if err != nil {
				return err
			}
			parent := uint32(nl.HANDLE_MIN_INGRESS)
			if block {
				link = &nl.Dummy{LinkAttrs: nl.LinkAttrs{Index: netlink.TCM_IFINDEX_MAGIC_BLOCK}}
				parent = PortIngressBlockID
			}
			filters, err := nl.FilterList(link, parent)
			if err != nil {
				return err
			}
			if len(filters) != 1 {
				return fmt.Errorf("expected one forwarding filter, got %d", len(filters))
			}
			original = filters[0]
			return nl.FilterAdd(&nl.BpfFilter{FilterAttrs: nl.FilterAttrs{LinkIndex: link.Attrs().Index, Parent: parent, Priority: 2, Protocol: 3},
				Fd: stats.LateStatsWrite.FD(), Name: stats.LateStatsWrite.String(), DirectAction: true})
		}))
		ready(true)
		must(ns.Do(func() error { return nl.FilterDel(original) }))
		ready(false)
		status, err := Status(cfg.Name)
		must(err)
		expected := ConditionTransitDeviceReady
		if block {
			expected = ConditionPortDevicesReady
		}
		found := false
		for _, c := range status.Conditions {
			if c.Type == expected && c.Status == ConditionFalse && c.Reason == "TCFilterMissing" {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %s diagnostic: %+v", expected, status.Conditions)
		}
		if !block {
			// Re-test the block independently on a fresh switch.
			must(Stop(cfg.Name, StopOptions{}))
			_, err = Start(cfg)
			must(err)
			ready(true)
		}
	}
	must(Stop(cfg.Name, StopOptions{}))
	run("ip", "link", "del", "outside")
}
