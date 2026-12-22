//go:build integration

package vswitch

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"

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
	run("ip", "link", "add", "pub0", "type", "veth", "peer", "name", "ext0")
	for _, name := range []string{"ext0", "pub0"} {
		run("ip", "link", "set", name, "mtu", "1700", "up")
	}
	run("ip", "addr", "add", "198.18.0.1/24", "dev", "pub0")
	cfg := &Config{Name: "sw", SwitchNetNS: "plane", PortNetNS: "ports", NumPorts: 1, MACAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, FloatingIPBase: net.ParseIP("100.100.96.0"), TransitDevMode: "shared", TransitDev: "pub0", DefaultMode: PortKindTap}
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
	attach := AttachOptions{Port: 1, InnerIP: net.ParseIP("10.1.0.1")}
	sw := start()
	provision(PortKindTap)
	slot := sw.MmapSlots().GetSlot(0)
	index := slot.Ifindex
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
	_, err := ReleasePorts(cfg.Name, ReleaseOptions{})
	netlinkLinkList = list
	if !errors.Is(err, ErrPortsInUse) || !IsSlotAllocated(sw.MmapSlots().GetInnerIP(0)) || slot.Ifindex != index {
		t.Fatalf("late Attach: index %d -> %d, release: %v", index, slot.Ifindex, err)
	}
	must(requireReverseSlot(sw.Maps().IfindexToSlot, index, 0))
	run("ip", "-n", "plane", "link", "show", "sw-t1")
	must(sw.Detach(DetachOptions{Port: 1}))
	must(Stop(cfg.Name, StopOptions{}))

	attach.ToNetNS = "guest"
	ret := DetachOptions{Port: 1, FromNetNS: "guest"}
	for _, tapFirst := range []bool{false, true} {
		sw := start()
		if tapFirst {
			provision(PortKindTap)
			_, err := sw.Reserve(ReserveOptions{Port: 1})
			must(err)
		}
		provision(PortKindVeth)
		_, err := sw.Attach(attach)
		must(err)
		run("ip", "-n", "guest", "link", "show", "sw-p1")
		must(sw.Detach(ret))
		move := netnsMoveDevice
		netnsMoveDevice = func(dev string, from, to *netns.NetNS) error {
			if err := move(dev, from, to); err != nil {
				return err
			}
			_, err := sw.Reserve(ReserveOptions{Port: 1, Force: true})
			return err
		}
		_, err = sw.Attach(attach)
		netnsMoveDevice = move
		if err == nil || !strings.Contains(err.Error(), "taken over") {
			t.Fatalf("takeover: %v", err)
		}
		run("ip", "-n", "ports", "link", "add", "sw-p1", "type", "dummy")
		if sw.Detach(ret) == nil {
			t.Fatal("returned peer through a conflicting device")
		}
		run("ip", "-n", "guest", "link", "show", "sw-p1")
		run("ip", "-n", "ports", "link", "del", "sw-p1")
		must(sw.Detach(ret))
		if sw.MmapSlots().GetInnerIP(0) != InnerIPReserved {
			t.Fatal("returned peer reopened the port")
		}
		provision(PortKindVeth)
		must(Stop(cfg.Name, StopOptions{}))
	}
}
