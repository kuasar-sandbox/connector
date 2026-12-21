//go:build integration

package uplink

import (
	"context"
	"errors"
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
	ns, err := netns.GetByName("sw")
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	if err = b.CreatePair(ns); err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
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
	if err := b.Remove(); err != nil {
		t.Fatal(err)
	}
	l, err := netlink.LinkByName("pub0")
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
