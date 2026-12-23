package uplink

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Relay is owned by a single control-plane writer. No socket uses REUSEADDR,
// REUSEPORT or BINDTODEVICE: those can permit a second matching bind.
type Relay struct {
	poolLeases
	fragments fragmentGate
	*Binding
	objects  *ebpf.Collection
	tap      *os.File
	sockets  map[netip.AddrPort]int
	owners   FragmentOwners
	holder   *os.Process
	isolated bool
}

const maxFilterPriority = 256

func attach(d Device, name string, p *ebpf.Program) (int, error) {
	return attachRecorded(d, name, p, nil)
}

func attachRecorded(d Device, name string, p *ebpf.Program, before func(int, uint16) error) (int, error) {
	if _, err := d.lookup(); err != nil {
		return 0, err
	}
	q := &netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: d.Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}, QdiscType: "clsact"}
	if err := netlink.QdiscAdd(q); err != nil && !errors.Is(err, unix.EEXIST) {
		return 0, err
	}
	info, err := p.Info()
	if err != nil {
		return 0, err
	}
	id, ok := info.ID()
	if !ok {
		return 0, errors.New("missing BPF program id")
	}
	f := &netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: d.Index, Parent: netlink.HANDLE_MIN_INGRESS, Priority: 1, Protocol: unix.ETH_P_IP, Handle: uint32(id)}, Fd: p.FD(), Name: name, DirectAction: true}
	for ; f.Priority != 0; f.Priority++ {
		// Persist the exact identity before each attempt, including a retry
		// at a different priority. This removes the crash window after attach.
		if before != nil {
			if err := before(int(id), f.Priority); err != nil {
				return 0, err
			}
		}
		err = netlink.FilterAdd(f)
		if err == nil {
			return int(id), nil
		}
		if !errors.Is(err, unix.EEXIST) && !errors.Is(err, unix.EINVAL) {
			break
		}
		if f.Priority >= maxFilterPriority {
			break
		}
	}
	return 0, fmt.Errorf("attach ingress on %s: %w", d.Name, err)
}

func (b *Binding) Open(ports []uint16) (*Relay, error) {
	return b.OpenRecorded(ports, nil)
}

// OpenRecorded lets a persistent gateway journal the exact program ID
// before attaching anything to the borrowed interface.
func (b *Binding) OpenRecorded(ports []uint16, record func() error) (r *Relay, err error) {
	if err = b.Check(); err != nil {
		return nil, err
	}
	r = &Relay{Binding: b, sockets: make(map[netip.AddrPort]int)}
	defer func(r *Relay) {
		if err != nil {
			r.release()
		}
	}(r)
	// Gateways hold one claim for all cooperating roles on the same uplink.
	if !b.LocalReceiver {
		r.owners, err = b.ClaimFragments()
		if err != nil {
			return nil, err
		}
	}
	attr := netlink.NewLinkAttrs()
	attr.Name = "cf" + b.Host.Name[2:]
	attr.MTU = ReceiveMTU
	tap := &netlink.Tuntap{LinkAttrs: attr, Mode: netlink.TUNTAP_MODE_TAP, Flags: netlink.TUNTAP_DEFAULTS | netlink.TUNTAP_NO_PI, NonPersist: true, Queues: 1}
	if err = netlink.LinkAdd(tap); err != nil {
		return nil, fmt.Errorf("create reassembly TAP: %w", err)
	}
	r.tap = tap.Fds[0]
	if err = netlink.LinkSetUp(tap); err != nil {
		return nil, err
	}
	tapLink, err := netlink.LinkByName(attr.Name)
	if err != nil {
		return nil, err
	}
	if err = netlink.LinkSetMTU(tapLink, ReceiveMTU-14); err != nil {
		return nil, err
	}
	b.Tap = device(tapLink)
	spec, err := loadRelay()
	if err != nil {
		return nil, err
	}
	prog, unused := "from_main", "from_main_peer"
	if b.Peer {
		prog, unused = unused, prog
	}
	delete(spec.Programs, unused)
	delete(spec.Programs, "transit_route")
	cfg := relayRelayConfig{Main: uint32(b.Main.Index), Host: uint32(b.Host.Index), Tap: uint32(tapLink.Attrs().Index)}
	if b.LocalReceiver {
		if len(b.Addresses) != 1 {
			return nil, errors.New("gateway requires one IPv4 address")
		}
		r.fragments.address = b.Addresses[0].Addr().As4()
		cfg.GatewayIp = binary.NativeEndian.Uint32(r.fragments.address[:])
	}
	if b.NextHop != "" {
		ip := net.ParseIP(b.NextHop).To4()
		if ip == nil || ip.IsUnspecified() {
			return nil, fmt.Errorf("invalid fixed next hop %s", b.NextHop)
		}
		cfg.NextHop = binary.NativeEndian.Uint32(ip)
	}
	if b.Pool {
		cfg.Pool = 1
	}
	for i, s := range []string{b.Private.MAC, b.Host.MAC} {
		mac, err := net.ParseMAC(s)
		if err != nil {
			return nil, err
		}
		copy(cfg.L2[i*6:], mac)
	}
	if err = spec.Variables["config"].Set(cfg); err != nil {
		return nil, err
	}
	if r.objects, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("load shared uplink programs: %w", err)
	}
	if b.Reinject, err = attach(device(tapLink), b.Host.Name, r.objects.Programs["reinject"]); err != nil {
		return nil, err
	}
	if b.Outbound, err = attach(b.Host, b.Host.Name, r.objects.Programs["to_main"]); err != nil {
		return nil, err
	}
	if b.LocalReceiver {
		if b.AfterPacket, err = attach(b.Private, b.Host.Name, r.objects.Programs["after_packet"]); err != nil {
			return nil, err
		}
	}
	if !b.Pool {
		if err = r.Reserve(ports); err != nil {
			return nil, err
		}
	}
	if record != nil {
		if err = b.Check(); err != nil {
			return nil, err
		}
	}
	_, err = attachRecorded(b.Main, b.Host.Name, r.objects.Programs[prog], func(id int, priority uint16) error {
		b.Filter, b.FilterPriority = id, priority
		if record != nil {
			return record()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Isolate closes both TC directions without releasing sockets or modifying
// the main interface. A replaced device needs a new explicit admission.
func (r *Relay) Isolate() error {
	for _, ip := range r.Addresses {
		if err := r.objects.Maps["local_ips"].Delete(ip.Addr().As4()); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	r.isolated = true
	return nil
}

// Isolated reports permanent withdrawal of this binding until restart.
func (r *Relay) Isolated() bool { return r.isolated }

func (r *Relay) Check() error { return r.CheckHealth(false) }

// CheckHealth allows only the private receiver's expected admin-down state
// while VPP has paused this path. Device identity and TC remain mandatory.
func (r *Relay) CheckHealth(receiverPaused bool) error {
	if r.isolated {
		return fmt.Errorf("shared uplink %s isolated pending restart", r.Main.Name)
	}
	return r.Binding.check(receiverPaused)
}

// Reserve acquires all additions before changing any live socket. On reload,
// call Publish only after the native configuration has committed.
func (r *Relay) Reserve(ports []uint16) (err error) {
	if len(ports) == 0 || slices.Contains(ports, 0) {
		return errors.New("empty or invalid shared Geneve port set")
	}
	if err = r.Check(); err != nil {
		return err
	}
	var added []netip.AddrPort
	defer func() {
		if err != nil {
			for _, ap := range added {
				r.drop(ap)
			}
		}
	}()
	for _, p := range r.Addresses {
		for _, port := range ports {
			ap := netip.AddrPortFrom(p.Addr(), port)
			if _, ok := r.sockets[ap]; ok {
				continue
			}
			fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if e != nil {
				return fmt.Errorf("reserve UDP %s on %s: %w", ap, r.Main.Name, e)
			}
			r.sockets[ap] = fd
			added = append(added, ap)
			if err = unix.Bind(fd, &unix.SockaddrInet4{Addr: ap.Addr().As4(), Port: int(port)}); err != nil {
				return fmt.Errorf("exclusive UDP %s on %s: %w", ap, r.Main.Name, err)
			}
			if err = r.objects.Maps["leases"].Update(uint32(fd), uint32(0), ebpf.UpdateNoExist); err != nil {
				return fmt.Errorf("register UDP %s: %w", ap, err)
			}
		}
	}
	return nil
}

func (r *Relay) drop(ap netip.AddrPort) {
	fd := r.sockets[ap]
	_ = r.objects.Maps["leases"].Delete(uint32(fd))
	_ = unix.Close(fd)
	delete(r.sockets, ap)
}

func (r *Relay) Publish(ports []uint16) error {
	if r.isolated {
		return nil
	}
	if len(ports) == 0 {
		return errors.New("empty shared Geneve port set")
	}
	keep := make(map[uint16]bool, len(ports))
	for _, port := range ports {
		keep[port] = true
	}
	for _, p := range r.Addresses {
		for port := range keep {
			ap := netip.AddrPortFrom(p.Addr(), port)
			fd, ok := r.sockets[ap]
			if !ok {
				return fmt.Errorf("no lease for UDP %s", ap)
			}
			if err := r.objects.Maps["leases"].Update(uint32(fd), uint32(1), ebpf.UpdateExist); err != nil {
				return err
			}
		}
		address := p.Addr().As4()
		if err := r.objects.Maps["local_ips"].Put(address, binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, ports[0]))); err != nil {
			return err
		}
	}
	for ap := range r.sockets {
		if !keep[ap.Port()] {
			r.drop(ap)
		}
	}
	return nil
}

func (r *Relay) release() {
	for k := range r.fds {
		r.dropResource(k)
	}
	for ap := range r.sockets {
		r.drop(ap)
	}
	if r.tap != nil {
		r.tap.Close()
	}
	if r.objects != nil {
		r.objects.Close()
	}
	r.owners.Close()
	r.owners = nil
}

// Release closes owned FDs without changing link or filter ownership.
// A journaled gateway verifies every binding before cleanup.
func (r *Relay) Release() { r.release() }

func (r *Relay) Close() error {
	err := r.Remove()
	r.release()
	return err
}

// Fragments runs the receive slow path for a foreground gateway.
func (r *Relay) Fragments(ctx context.Context) error {
	return r.fragments.run(r.tap, func() bool { return ctx.Err() == nil })
}

// CommitReload keeps the fragment barrier across staging, but only
// measures sends from begin (immediately before native commit) through
// TC publication. A rejected preflight never calls begin.
func CommitReload(relays []*Relay, apply func(begin func() error) (bool, error)) error {
	return CommitFragments(relays, func() (committed bool, err error) {
		var marked int
		defer func() {
			for _, r := range relays[:marked] {
				err = errors.Join(err, r.objects.Maps["publishing"].Put(uint32(0), uint32(0)))
			}
		}()
		begin := func() error {
			for i, r := range relays {
				if err := r.objects.Maps["publishing"].Put(uint32(0), uint32(1)); err != nil {
					return err
				}
				marked = i + 1
			}
			return nil
		}
		return apply(begin)
	})
}

func (r *Relay) ReportDrops(details map[string]any) {
	var counters relayRelayDrops
	if err := r.objects.Maps["egress_drops"].Lookup(uint32(0), &counters); err != nil {
		details["drop_counter_error"] = err.Error()
		return
	}
	details["reload_egress_drops"] = counters.Reload
	details["mtu_egress_drops"] = counters.Mtu
}
