//go:build integration

package uplink

import (
	"context"
	"encoding/binary"
	"errors"
	"maps"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/kuasar-sandbox/connector/pkg/netns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRelayVerifier(t *testing.T) {
	spec, err := loadRelay()
	if err != nil {
		t.Fatal(err)
	}
	if errors.Is(features.HaveProgramHelper(ebpf.SchedCLS, asm.FnRedirectPeer), ebpf.ErrNotSupported) {
		delete(spec.Programs, "from_main_peer")
	}
	c, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("%+v", err)
	}
	c.Close()
}

func remote(t *testing.T, port string, size string) {
	t.Helper()
	out, err := exec.Command("ip", "netns", "exec", "remote", "python3", "-c", "import socket,sys;s=socket.socket(2,2);s.setsockopt(0,10,0);s.sendto(b'x'*int(sys.argv[2]),('198.18.0.1',int(sys.argv[1])))", port, size).CombinedOutput()
	if err != nil {
		t.Fatalf("remote: %s %v", out, err)
	}
}

func TestLease(t *testing.T) {
	if os.Getenv("CONNECTOR_LEASE_FIXTURE") != "1" {
		if os.Geteuid() != 0 {
			t.Skip("requires an isolated privileged executor")
		}
		const setup = `set -eu
 mount --make-rprivate /
 mount -t tmpfs tmpfs /run
 mkdir -p /run/netns
 ip link add pub0 type veth peer name ext0
 ip netns add remote
 ip netns add sw
 ip link set ext0 netns remote
 ip -n remote link set ext0 up
 ip -n remote addr add 198.18.0.2/24 dev ext0
 ip link set pub0 up
 tc qdisc add dev pub0 clsact
 tc filter add dev pub0 ingress pref 99 protocol ip matchall action pass
 ip addr add 198.18.0.1/24 dev pub0
 ip addr add 198.18.0.4/32 dev pub0
 ip route add 198.18.0.3/32 dev pub0 src 198.18.0.4 mtu 1300
 # The node image protects kernel settings before starting either role.
 mount --bind /proc/sys /proc/sys
 mount -o remount,bind,ro /proc/sys
 export CONNECTOR_LEASE_FIXTURE=1
 exec "$1" -test.run '^TestLease$'`
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("unshare", "--mount", "--net", "--fork", "sh", "-c", setup, "test", exe).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	b, err := Inspect("pub0", nil)
	if err != nil {
		t.Fatal(err)
	}
	readForwarding := func(name string) string {
		t.Helper()
		buf, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + name + "/forwarding")
		if err != nil {
			t.Fatal(err)
		}
		return string(buf)
	}
	mainForwarding := readForwarding("pub0")
	t.Run("pool", testPool)
	ns, err := netns.GetByName("sw")
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	testWorkerIntent(t, ns)
	testGuardianRelease(t, ns)
	if err = b.CreatePair(ns); err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
	if readForwarding("pub0") != mainForwarding || readForwarding(b.Host.Name) != "1\n" {
		t.Fatal("forwarding must be configured on the private veth only")
	}
	for gateway, src := range map[string]string{"198.18.0.2": "198.18.0.1", "198.18.0.3": "198.18.0.4"} {
		ip, err := b.Resolve(net.ParseIP(gateway), 1300)
		if err != nil || ip.String() != src {
			t.Fatalf("route to %s: %v %v", gateway, ip, err)
		}
	}
	if _, err := b.Resolve(net.ParseIP("198.18.0.3"), 1301); err == nil {
		t.Fatal("ignored route MTU")
	}
	if _, err := b.Resolve(net.ParseIP("198.18.0.4"), 100); err == nil {
		t.Fatal("accepted local gateway")
	}
	ports := []uint16{60100}
	r, err := b.Open(ports)
	if err != nil {
		t.Fatalf("%+v", err)
	}
	if err = r.Persist(ports); err != nil {
		r.Close()
		t.Fatal(err)
	}
	if err = b.Check(); err != nil {
		t.Fatal(err)
	}
	if _, err = net.ListenPacket("udp4", "198.18.0.1:60100"); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatal("port not held", err)
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) { e = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "pub0") }); err != nil {
			return err
		}
		return e
	}}
	sock, err := lc.ListenPacket(context.Background(), "udp4", "198.18.0.1:60101")
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	var data [65536]byte
	recv := func(p net.PacketConn, want int) {
		t.Helper()
		p.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := p.ReadFrom(data[:])
		if err != nil || n != want {
			t.Fatalf("read %d expected %d: %v", n, want, err)
		}
	}
	packets := func() uint64 {
		var count uint64
		err := ns.Do(func() error {
			p, err := b.Private.lookup()
			if err == nil {
				count = p.Attrs().Statistics.RxPackets
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	for _, size := range []string{"64", "4096"} {
		before := packets()
		remote(t, "60100", size)
		for range 50 {
			if packets() > before {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if packets() <= before {
			t.Errorf("no delivery for %s", size)
		}
		remote(t, "60101", size)
		if size == "64" {
			recv(sock, 64)
		} else {
			recv(sock, 4096)
		}
	}
	testSegmentedSend(t, b, ns)
	if err := r.holder.Kill(); err != nil {
		t.Fatal(err)
	}
	var app net.PacketConn
	for range 100 {
		app, err = net.ListenPacket("udp4", "198.18.0.1:60100")
		if err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	remote(t, "60100", "64")
	recv(app, 64)
	if b.Check() == nil {
		t.Fatal("missing lease holder accepted")
	}
	// A renamed original still carries our TC hook even when a new
	// interface is already using its old name.
	for _, args := range [][]string{
		{"link", "set", "pub0", "down"},
		{"link", "set", "pub0", "name", "original0"},
		{"link", "add", "pub0", "type", "dummy"},
		{"link", "set", "pub0", "up"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if out, err := exec.Command("tc", "qdisc", "add", "dev", "pub0", "clsact").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if out, err := exec.Command("tc", "filter", "add", "dev", "pub0", "ingress", "pref", "97", "protocol", "ip", "matchall", "action", "pass").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := b.Remove(); err != nil {
		t.Fatal(err)
	}
	replacement, err := netlink.LinkByName("pub0")
	if err != nil {
		t.Fatal(err)
	}
	saved, err := netlink.FilterList(replacement, netlink.HANDLE_MIN_INGRESS)
	if err != nil || len(saved) != 1 || saved[0].Attrs().Priority != 97 {
		t.Fatalf("replacement changed: %v %v", saved, err)
	}
	l, err := netlink.LinkByName("original0")
	if err != nil {
		t.Fatal(err)
	}
	filters, err := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
	if err != nil || len(filters) != 1 || filters[0].Attrs().Priority != 99 {
		t.Fatalf("unrelated filter changed: %v %v", filters, err)
	}
	if b.Check() == nil {
		t.Fatal("missing lease owner not detected")
	}
}

// One large skb crosses the private device. The outer NIC has a 1500 B
// MTU and must send all four 1024 B UDP segments to the remote endpoint.
func testSegmentedSend(t *testing.T, b *Binding, ns *netns.NetNS) {
	t.Helper()
	for _, args := range [][]string{
		{"addr", "add", "198.18.0.1/24", "dev", b.Private.Name},
		{"neigh", "replace", "198.18.0.2", "dev", b.Private.Name, "lladdr", b.Host.MAC, "nud", "permanent"},
	} {
		if out, err := exec.Command("ip", append([]string{"-n", "sw"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("sw setup: %v: %s", err, out)
		}
	}
	remoteNS, err := netns.GetByName("remote")
	if err != nil {
		t.Fatal(err)
	}
	defer remoteNS.Close()
	var rx *net.UDPConn
	dst := &net.UDPAddr{IP: net.ParseIP("198.18.0.2"), Port: 60100}
	if err := remoteNS.Do(func() error {
		var err error
		rx, err = net.ListenUDP("udp4", dst)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	if err := ns.Do(func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptInt(fd, unix.SOL_UDP, unix.UDP_SEGMENT, 1024); err != nil {
			return err
		}
		return unix.Sendto(fd, make([]byte, 4096), 0, &unix.SockaddrInet4{Addr: [4]byte(dst.IP.To4()), Port: dst.Port})
	}); err != nil {
		t.Fatal(err)
	}
	rx.SetReadDeadline(time.Now().Add(time.Second))
	var buf [4096]byte
	for i := range 4 {
		if n, err := rx.Read(buf[:]); err != nil || n != 1024 {
			t.Fatalf("GSO segment %d: %d bytes: %v", i, n, err)
		}
	}
}

func testPool(t *testing.T) {
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "pool0"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(link)
	a, err := netlink.ParseAddr("192.0.2.1/24")
	if err != nil {
		t.Fatal(err)
	}
	if err = netlink.AddrAdd(link, a); err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	b, err := Inspect("pool0", nil)
	if err != nil {
		t.Fatal(err)
	}
	b.Pool = true
	if err = b.CreatePair(nil); err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
	r, err := b.Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	testReloadDrops(t, r)
	busy, err := net.ListenPacket("udp4", "192.0.2.1:49152")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if _, err = r.ReservePool([]uint16{40000, 49152}, nil, nil); !errors.Is(err, unix.EADDRINUSE) || len(r.fds) != 0 {
		t.Fatalf("provisional reservations after conflict: %v %d", err, len(r.fds))
	}
	var prior unix.Rlimit
	if err = unix.Getrlimit(unix.RLIMIT_NOFILE, &prior); err != nil {
		t.Fatal(err)
	}
	low := prior
	low.Cur = 64
	if err = unix.Setrlimit(unix.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	_, limited := r.ReservePool(nil, nil, nil)
	if err = unix.Setrlimit(unix.RLIMIT_NOFILE, &prior); err != nil {
		t.Fatal(err)
	}
	if limited == nil || len(r.fds) != 0 {
		t.Fatalf("fd exhaustion did not roll back: %v", limited)
	}
	next, err := r.ReservePool(nil, []uint16{49153}, []uint16{47})
	if err != nil {
		t.Fatal(err)
	}
	if next[Resource{UDP, 49152}] || next[Resource{UDP, 49153}] || !next[Resource{TCP, 49152}] {
		t.Fatal("cross-protocol exclusion")
	}
	if err = r.ActivatePool(next); err != nil {
		t.Fatal(err)
	}
	if r.PoolCapacity()["tcp"] != 1024 || r.PoolCapacity()["udp"] != 1024 {
		t.Fatal(r.PoolCapacity())
	}
	// 49152 is busy and 49153 excluded. With no room for additional
	// sockets, a reload must still reuse the later, already bound range.
	opened, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	low.Cur = uint64(len(opened) + 12)
	if err = unix.Setrlimit(unix.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	reused, reuseErr := r.ReservePool(nil, []uint16{49153}, []uint16{47})
	_, missing := r.ReservePool([]uint16{41000}, nil, nil)
	if err = unix.Setrlimit(unix.RLIMIT_NOFILE, &prior); err != nil {
		t.Fatal(err)
	}
	if reuseErr != nil || !maps.Equal(reused, next) || missing == nil {
		t.Fatalf("retained %d of %d leases: reload %v, new reservation %v", len(reused), len(next), reuseErr, missing)
	}
	if listener, err := net.Listen("tcp4", ":49152"); err == nil {
		listener.Close()
		t.Fatal("wildcard TCP bind succeeded")
	}
	other := &Relay{Binding: b}
	other.fds = make(map[Resource]int)
	if err = other.acquire(Resource{47, 0}); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("duplicate GRE delegation: %v", err)
	}
	next, err = r.ReservePool([]uint16{41000}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.ActivatePool(next); err != nil {
		t.Fatal(err)
	}
	if _, err := r.TrimPool([]Resource{{TCP, 49152}}); err != nil {
		t.Fatal(err)
	}
	if !r.Draining() {
		t.Fatal("dropped a referenced port")
	}
	if _, err := r.TrimPool(nil); err != nil {
		t.Fatal(err)
	}
	if r.Draining() {
		t.Fatal("did not release unused ports")
	}
	l, err := net.Listen("tcp4", ":49152")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Move the last Pool off this device. Rotate the anchor to a live
	// UDP mapping, then exercise TCP-only drainage and a repeated reload.
	next, err = r.ReservePool([]uint16{41000, 41001}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.ActivatePool(next); err != nil {
		t.Fatal(err)
	}
	key := b.Addresses[0].Addr().As4()
	ips := r.objects.Maps["local_ips"]
	var anchor [2]byte
	for _, live := range [][]Resource{{{UDP, 41001}, {TCP, 41000}}, {{TCP, 41000}}} {
		if err = r.ActivatePool(nil); err != nil {
			t.Fatal(err)
		}
		if _, err = r.TrimPool(live); err != nil {
			t.Fatal(err)
		}
		if err = ips.Lookup(key, &anchor); err != nil || binary.BigEndian.Uint16(anchor[:]) != 41001 || len(r.fds) != 2 {
			t.Fatalf("draining relay: %v, anchor %x, leases %v", err, anchor, r.fds)
		}
		if sock, err := net.ListenPacket("udp4", "192.0.2.1:41001"); !errors.Is(err, unix.EADDRINUSE) {
			if sock != nil {
				sock.Close()
			}
			t.Fatalf("draining anchor bind: %v", err)
		}
	}
	if _, err = r.TrimPool(nil); err != nil {
		t.Fatal(err)
	}
	if err = ips.Lookup(key, &anchor); !errors.Is(err, ebpf.ErrKeyNotExist) || len(r.fds) != 0 {
		t.Fatalf("relay still published after drain: %v, leases %v", err, r.fds)
	}
	sock, err := net.ListenPacket("udp4", "192.0.2.1:41001")
	if err != nil {
		t.Fatal(err)
	}
	sock.Close()
}

// Keep the owner alive while its TAP is renamed. A lookup by old name
// alone would let Stop return before either lease has been released.
func testWorkerIntent(t *testing.T, ns *netns.NetNS) {
	t.Helper()
	b, err := Inspect("pub0", nil)
	if err != nil {
		t.Fatal(err)
	}
	b.Activating = true
	if _, err = b.PlanWorkerPair(ns); err != nil {
		t.Fatal(err)
	}
	intent := *b
	if err := intent.RemoveWorker(ns); err != nil {
		t.Fatal(err)
	}
	var recorded Binding
	if err := b.CreateWorkerPair(ns, func() error { recorded = *b; return nil }); err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
	if recorded.Host.Index == 0 || recorded.Private.Index == 0 || recorded.Host.MAC != intent.Host.MAC || recorded.Private.MAC != intent.Private.MAC {
		t.Fatal("missing worker pair record")
	}
	for _, change := range []func(*Binding){
		func(p *Binding) { p.PeerNamespace++ },
		func(p *Binding) { p.Host.MAC = "unknown" },
		func(p *Binding) { p.Private.MAC = "unknown" },
		func(p *Binding) { p.Private.Name = "missing" },
		func(p *Binding) { p.Host.Name, p.Private.Name = "missing", "absent" },
	} {
		bad := intent
		change(&bad)
		if err := bad.RemoveWorker(ns); err == nil {
			t.Fatal("cleanup accepted mismatched intent")
		}
		if _, err := b.Host.lookup(); err != nil {
			t.Fatal("unverified pair removed", err)
		}
	}
	// Simulate a crash after LinkAdd but before the kernel indexes were saved.
	for _, snapshot := range []Binding{intent, intent, recorded} {
		if err := snapshot.RemoveWorker(ns); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Host.confirmAbsent(); err != nil {
		t.Fatal(err)
	}
	if err := ns.Do(b.Private.confirmAbsent); err != nil {
		t.Fatal(err)
	}
}

func testGuardianRelease(t *testing.T, ns *netns.NetNS) {
	t.Helper()
	ports := []uint16{60102}
	for round := range 5 {
		b, err := Inspect("pub0", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.CreatePair(ns); err != nil {
			t.Fatal(err)
		}
		if round == 1 {
			b.Peer = false // Exercise bpf_redirect even on kernels with redirect_peer.
		}
		r, err := b.Open(ports)
		if err != nil {
			t.Fatal(err)
		}
		b.Persistent = true
		if err := r.Persist(ports); err != nil {
			t.Fatal(err)
		}
		if round == 1 {
			testFallbackReceiveMTU(t, ns, b)
		}
		if round == 0 {
			if err := r.holder.Signal(unix.SIGSTOP); err != nil {
				t.Fatal(err)
			}
			defer r.holder.Signal(unix.SIGCONT)
			tap, err := b.Tap.lookup()
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetDown(tap); err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetName(tap, "renamed-tap"); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- b.Remove() }()
			select {
			case err := <-done:
				t.Fatalf("returned before guardian release: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			if err := r.holder.Signal(unix.SIGCONT); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		} else if err := b.Remove(); err != nil {
			t.Fatal(err)
		}
		if round >= 2 {
			// A different device can reuse the TAP's index before a repeated Stop.
			replacement := replaceTap(t, b.Tap.Index, round-2)
			for range 2 {
				if err := b.Remove(); err != nil {
					t.Fatal(err)
				}
				l, err := netlink.LinkByIndex(b.Tap.Index)
				if err != nil || device(l) != replacement {
					t.Fatalf("replacement changed: %v, %v", l, err)
				}
			}
		}
		// No sleeps or lease retries are allowed between rounds.
		sock, err := net.ListenPacket("udp4", "198.18.0.1:60102")
		if err != nil {
			t.Fatal(err)
		}
		sock.Close()
		owners, err := b.ClaimFragments()
		if err != nil {
			t.Fatal(err)
		}
		owners.Close()
	}
}

func replaceTap(t *testing.T, index, kind int) Device {
	t.Helper()
	name := []string{"reuse-dummy", "reuse-tap", "reuse-tun"}[kind]
	if kind == 0 {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: index}}
		if err := netlink.LinkAdd(dummy); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netlink.LinkDel(dummy) })
	} else {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err := unix.IoctlSetPointerInt(fd, unix.TUNSETIFINDEX, index); err != nil {
			t.Fatal(err)
		}
		req, err := unix.NewIfreq(name)
		if err != nil {
			t.Fatal(err)
		}
		mode := uint16(unix.IFF_TAP)
		if kind == 2 {
			mode = unix.IFF_TUN
		}
		req.SetUint16(mode | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
			t.Fatal(err)
		}
	}
	l, err := netlink.LinkByIndex(index)
	if err != nil || l.Attrs().Name != name {
		t.Fatalf("failed to reuse index %d for %s: %v", index, name, err)
	}
	return device(l)
}

func testFallbackReceiveMTU(t *testing.T, ns *netns.NetNS, b *Binding) {
	t.Helper()
	for _, mtu := range []int{1300, ReceiveMTU} {
		if err := ns.Do(func() error {
			peer, err := b.Private.lookup()
			if err != nil {
				return err
			}
			return netlink.LinkSetMTU(peer, mtu)
		}); err != nil {
			t.Fatal(err)
		}
		if err := b.Check(); err != nil {
			t.Fatal(err)
		}
		if err := ns.Do(b.CheckTransitIngress); (err == nil) != (mtu == ReceiveMTU) {
			t.Fatalf("unexpected private receiver health for MTU %d: %v", mtu, err)
		}
	}
}

// Exercise the real outbound classifier before the first Pool anchor is
// installed. Only sends inside the native/TC commit window are counted.
func testReloadDrops(t *testing.T, r *Relay) {
	t.Helper()
	mac, err := net.ParseMAC(r.Host.MAC)
	if err != nil {
		t.Fatal(err)
	}
	addr := net.IPv4(192, 0, 2, 240)
	index := r.Private.Index
	rt := &netlink.Route{LinkIndex: index, Scope: netlink.SCOPE_LINK, Dst: &net.IPNet{IP: addr, Mask: net.CIDRMask(32, 32)}, Src: net.IPv4(192, 0, 2, 1)}
	if err := netlink.RouteAdd(rt); err != nil {
		t.Fatal(err)
	}
	defer netlink.RouteDel(rt)
	neighbor := &netlink.Neigh{LinkIndex: index, State: netlink.NUD_PERMANENT, IP: addr, HardwareAddr: mac}
	if err := netlink.NeighSet(neighbor); err != nil {
		t.Fatal(err)
	}
	defer netlink.NeighDel(neighbor)
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: addr, Port: 9090})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	read := func(want uint64) {
		var active uint32
		if err := r.objects.Maps["publishing"].Lookup(uint32(0), &active); err != nil || active != 0 {
			t.Fatalf("relay left in commit window: %d %v", active, err)
		}
		details := map[string]any{}
		r.ReportDrops(details)
		if details["reload_egress_drops"] != want || details["mtu_egress_drops"] != uint64(0) {
			t.Fatalf("want %d reload drops, got %v", want, details)
		}
	}
	read(0)
	if err := CommitReload([]*Relay{r}, func(_ func() error) (bool, error) {
		// Staging rejected before the publication command.
		read(0)
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	read(0)
	for n, commit := range []bool{false, true} {
		if err := CommitReload([]*Relay{r}, func(begin func() error) (bool, error) {
			if err := begin(); err != nil {
				return false, err
			}
			if _, err := conn.Write([]byte("reload")); err != nil {
				return false, err
			}
			until := time.Now().Add(time.Second)
			for time.Now().Before(until) {
				details := map[string]any{}
				r.ReportDrops(details)
				if details["reload_egress_drops"] == uint64(n+1) {
					return commit, nil
				}
				time.Sleep(time.Millisecond)
			}
			return false, errors.New("reload drop not observed")
		}); err != nil {
			t.Fatal(err)
		}
		read(uint64(n + 1))
	}
}
