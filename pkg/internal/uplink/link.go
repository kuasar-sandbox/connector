package uplink

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/kuasar-sandbox/connector/pkg/netns"
)

const ReceiveMTU = 65535

type Device struct {
	Name  string
	Index int
	MAC   string
}

func device(link netlink.Link) Device {
	a := link.Attrs()
	return Device{a.Name, a.Index, a.HardwareAddr.String()}
}

type Binding struct {
	Pool                  bool
	Namespace             uint64
	PeerNamespace         uint64 `json:",omitempty"`
	Main, Host, Private   Device
	Addresses             []netip.Prefix
	Peer                  bool
	LocalReceiver         bool
	Limit                 int
	PortMTU               int
	Persistent            bool
	GuardianConfirmed     bool `json:",omitempty"`
	Activating            bool `json:",omitempty"`
	TransitIngress        int  `json:",omitempty"`
	NextHop               string
	Filter                int
	FilterPriority        uint16
	Outbound              int
	Reinject, AfterPacket int
	Tap                   Device
}

func namespace() (uint64, error) {
	var stat unix.Stat_t
	err := unix.Stat("/proc/thread-self/ns/net", &stat)
	return stat.Ino, err
}

func Inspect(name string, fixed *net.IPNet) (*Binding, error) {
	return inspect(name, fixed, true)
}

// InspectForCleanup checks identity without requiring a provider to bring
// its device back up. Admission must continue to use Inspect.
func InspectForCleanup(name string) (*Binding, error) {
	return inspect(name, nil, false)
}

func inspect(name string, fixed *net.IPNet, requireUp bool) (*Binding, error) {
	ns, err := namespace()
	if err != nil {
		return nil, err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("shared uplink %s: %w", name, err)
	}
	a := link.Attrs()
	if (requireUp && a.Flags&net.FlagUp == 0) || len(a.HardwareAddr) != 6 || a.Flags&net.FlagLoopback != 0 {
		return nil, fmt.Errorf("shared uplink %s requires an UP Ethernet interface", name)
	}
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	b := &Binding{Namespace: ns, Main: device(link)}
	for _, addr := range addresses {
		if !addr.IP.IsGlobalUnicast() || addr.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
			continue
		}
		p, err := netip.ParsePrefix(addr.IPNet.String())
		if err != nil {
			return nil, err
		}
		if fixed == nil || fixed.String() == p.String() {
			b.Addresses = append(b.Addresses, p)
		}
	}
	if len(b.Addresses) == 0 {
		return nil, fmt.Errorf("shared uplink %s lacks required IPv4 address (%v)", name, fixed)
	}
	return b, nil
}

// LinkState samples the borrowed device, never its private receiver.
// An unconfirmed device is unavailable even if its old name is UP.
func (b *Binding) LinkState() (up, carrier bool) {
	main, err := b.Main.lookup()
	if err != nil {
		return false, false
	}
	a := main.Attrs()
	return a.Flags&net.FlagUp != 0, a.RawFlags&unix.IFF_LOWER_UP != 0
}

func (b *Binding) MTU() (int, error) {
	main, err := b.Main.lookup()
	if err != nil {
		return 0, err
	}
	mtu := main.Attrs().MTU
	if b.Limit > 0 {
		mtu = min(mtu, b.Limit)
	}
	return mtu, nil
}

// Resolve checks both source selection and the policy route with that source.
// A lookup constrained by OIF would hide routes to a different device.
func (b *Binding) Resolve(gateway net.IP, required int) (net.IP, error) {
	if err := b.Check(); err != nil {
		return nil, err
	}
	var src net.IP
	if len(b.Addresses) == 1 {
		src = net.IP(b.Addresses[0].Addr().AsSlice())
	}
	return b.resolveRoute(src, gateway, required)
}

// CheckPublishedRoute preserves the source already chosen for this Slot.
// A new source selection cannot validate an existing packet path.
func (b *Binding) CheckPublishedRoute(src, gateway net.IP, required int) error {
	_, err := b.resolveRoute(src, gateway, required)
	return err
}

func (b *Binding) resolveRoute(src, gateway net.IP, required int) (net.IP, error) {
	mtu, err := b.MTU()
	if err != nil {
		return nil, err
	}
	for {
		routes, err := netlink.RouteGetWithOptions(gateway, &netlink.RouteGetOptions{SrcAddr: src})
		if err != nil {
			return nil, fmt.Errorf("lookup shared route to %s: %w", gateway, err)
		}
		if len(routes) != 1 || routes[0].Type != unix.RTN_UNICAST || routes[0].LinkIndex != b.Main.Index {
			return nil, fmt.Errorf("gateway %s does not resolve uniquely via %s", gateway, b.Main.Name)
		}
		r := routes[0]
		if src == nil {
			src = r.Src.To4()
			if src == nil || !slices.ContainsFunc(b.Addresses, func(p netip.Prefix) bool { return src.Equal(net.IP(p.Addr().AsSlice())) }) {
				return nil, fmt.Errorf("gateway %s selects an unowned source %v", gateway, r.Src)
			}
			continue
		}
		if r.MTU > 0 {
			mtu = min(mtu, r.MTU)
		}
		if mtu < required {
			return nil, fmt.Errorf("shared route to %s MTU %d requires at least %d", gateway, mtu, required)
		}
		if err := b.CheckRoute(src, gateway, required); err != nil {
			return nil, err
		}
		return src, nil
	}
}

var errReplaced = errors.New("device identity changed")

func (d Device) lookup() (netlink.Link, error) {
	l, err := netlink.LinkByName(d.Name)
	if err != nil {
		return nil, err
	}
	if device(l) != d {
		return nil, fmt.Errorf("%s: %w", d.Name, errReplaced)
	}
	return l, nil
}

func (b *Binding) checkMain() error {
	current, err := Inspect(b.Main.Name, nil)
	if err != nil {
		return err
	}
	if current.Namespace != b.Namespace || current.Main != b.Main {
		return fmt.Errorf("shared uplink %s changed identity or namespace", b.Main.Name)
	}
	if b.LocalReceiver && len(current.Addresses) != 1 {
		return fmt.Errorf("ambiguous shared gateway %s: %v", b.Main.Name, current.Addresses)
	}
	for _, p := range b.Addresses {
		if !slices.Contains(current.Addresses, p) {
			return fmt.Errorf("%s no longer owns %s", b.Main.Name, p)
		}
	}
	return nil
}

func (b *Binding) Check() error { return b.check(false) }

func (b *Binding) check(receiverPaused bool) error {
	if err := b.checkMain(); err != nil {
		return err
	}
	if b.Host.Name != "" {
		host, err := b.Host.lookup()
		if err != nil {
			return err
		}
		if host.Attrs().Flags&net.FlagUp == 0 || host.Attrs().MTU < ReceiveMTU {
			return fmt.Errorf("private uplink %s is down or below receive MTU %d", b.Host.Name, ReceiveMTU)
		}
		if b.LocalReceiver {
			peer, err := b.Private.lookup()
			if err != nil {
				return err
			}
			if !receiverPaused && peer.Attrs().Flags&net.FlagUp == 0 {
				return fmt.Errorf("private receiver %s is down", b.Private.Name)
			}
		}
	}
	if b.Tap.Name != "" {
		tap, err := b.Tap.lookup()
		if err != nil {
			return fmt.Errorf("shared uplink lease holder unavailable: %w", err)
		}
		if tap.Attrs().Flags&net.FlagUp == 0 {
			return fmt.Errorf("shared reassembly TAP %s is down", b.Tap.Name)
		}
	}
	for _, filter := range []struct {
		dev  Device
		id   int
		role string
	}{
		{b.Host, b.Outbound, "private uplink"},
		{b.Tap, b.Reinject, "fragment reinjection"},
		{b.Private, b.AfterPacket, "private receive"},
	} {
		if filter.id == 0 {
			continue
		}
		f, err := findFilter(filter.dev, b.Host.Name, filter.id)
		if err != nil {
			return err
		}
		if f == nil {
			return fmt.Errorf("%s filter missing on %s", filter.role, filter.dev.Name)
		}
	}
	if b.Filter != 0 {
		f, err := b.filter()
		if err != nil {
			return err
		}
		if f == nil {
			return errors.New("shared uplink filter missing")
		}
	}
	return nil
}

func PeerSupported() (bool, error) {
	err := features.HaveProgramHelper(ebpf.SchedCLS, asm.FnRedirectPeer)
	if errors.Is(err, ebpf.ErrNotSupported) {
		return false, nil
	}
	return err == nil, err
}

func nameSuffix() string { var n [6]byte; rand.Read(n[:]); return hex.EncodeToString(n[:]) }

// PlanWorkerPair chooses the two locally administered MACs before loading
// BPF. Neither endpoint exists until the switch has pinned recovery metadata.
func (b *Binding) PlanWorkerPair(ns *netns.NetNS) ([13]byte, error) {
	l2 := [13]byte{1}
	if ns == nil {
		return l2, errors.New("shared Transit requires a switch namespace")
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(int(ns.Handle()), &stat); err != nil {
		return l2, err
	}
	if stat.Ino == b.Namespace {
		return l2, errors.New("shared Transit requires a separate switch namespace")
	}
	peer, err := PeerSupported()
	if err != nil {
		return l2, err
	}
	b.Peer = peer
	b.PeerNamespace = stat.Ino
	suffix := nameSuffix()
	b.Host.Name, b.Private.Name = "ch"+suffix, "cp"+suffix
	rand.Read(l2[1:])
	for _, i := range []int{1, 7} {
		l2[i] = l2[i]&0xfc | 2
	}
	b.Host.MAC = net.HardwareAddr(l2[1:7]).String()
	b.Private.MAC = net.HardwareAddr(l2[7:]).String()
	return l2, nil
}

// CreateWorkerPair requires the plan in the initial switch metadata. Record
// the kernel-assigned indexes before bringing either endpoint up.
func (b *Binding) CreateWorkerPair(ns *netns.NetNS, record func() error) error {
	if ns == nil || record == nil || !b.Activating {
		return errors.New("missing shared Transit activation state")
	}
	return b.createPair(ns, record)
}

// CreatePair owns both ends, never the borrowed interface. A nil namespace
// keeps the private receiver in the caller's namespace (VPP AF_PACKET).
func (b *Binding) CreatePair(ns *netns.NetNS) error {
	if ns != nil {
		if _, err := b.PlanWorkerPair(ns); err != nil {
			return err
		}
	}
	return b.createPair(ns, nil)
}

// CreateGatewayPair records intent before creating a local pair and its
// full identity before configuring it. A crash between the two writes must
// never turn an unverified name into permission to delete a device.
func (b *Binding) CreateGatewayPair(record func() error) error {
	return b.createPair(nil, record)
}

func (b *Binding) createPair(ns *netns.NetNS, record func() error) (err error) {
	if err = b.checkMain(); err != nil {
		return err
	}
	if err = features.HaveProgramHelper(ebpf.SchedCLS, asm.FnRedirectNeigh); err != nil {
		return fmt.Errorf("shared uplink needs redirect_neigh: %w", err)
	}
	b.LocalReceiver = ns == nil
	attr := netlink.NewLinkAttrs()
	attr.MTU = ReceiveMTU
	v := netlink.NewVeth(attr)
	v.PeerMTU = ReceiveMTU
	if ns == nil {
		suffix := nameSuffix()
		v.Name, v.PeerName = "ch"+suffix, "cp"+suffix
		if record != nil {
			b.Host.Name, b.Private.Name = v.Name, v.PeerName
			if err = record(); err != nil {
				return err
			}
		}
	} else {
		if !b.workerNamespace(ns) {
			return errors.New("shared Transit namespace changed")
		}
		v.Name, v.PeerName = b.Host.Name, b.Private.Name
		if v.HardwareAddr, err = net.ParseMAC(b.Host.MAC); err != nil {
			return err
		}
		if v.PeerHardwareAddr, err = net.ParseMAC(b.Private.MAC); err != nil {
			return err
		}
		v.PeerNamespace = netlink.NsFd(ns.Handle())
	}
	if err = netlink.LinkAdd(v); err != nil {
		return fmt.Errorf("create private pair: %w", err)
	}
	// Recorded worker activation always rolls back through RemoveWorker,
	// including errors before either ifindex has been persisted.
	if ns == nil || record == nil {
		defer func() {
			if err != nil {
				_ = netlink.LinkDel(v)
			}
		}()
	}
	host, err := netlink.LinkByName(v.Name)
	if err != nil {
		return err
	}
	if record != nil {
		if ns != nil {
			if err = b.identifyWorkerPair(ns, host); err != nil {
				return err
			}
		} else {
			peer, e := netlink.LinkByName(v.PeerName)
			if e != nil {
				return e
			}
			b.Host, b.Private = device(host), device(peer)
		}
		if err = record(); err != nil {
			return err
		}
	} else {
		b.Host = device(host)
	}
	if b.LocalReceiver && !b.Pool {
		if err = completeTunnelChecksums(b.Host.Name); err != nil {
			return fmt.Errorf("prepare Geneve receiver %s: %w", b.Host.Name, err)
		}
	}
	// fib_lookup checks IN_DEV_FORWARD on the lookup input, even for a
	// simple egress check on Linux 5.10. Enable it only on our private veth.
	if err = b.enablePrivateForwarding(); err != nil {
		return fmt.Errorf("private route lookup: %w", err)
	}
	if err = netlink.LinkSetUp(host); err != nil {
		return err
	}
	up := func() error {
		private, err := netlink.LinkByName(v.PeerName)
		if err != nil {
			return err
		}
		if record != nil && device(private) != b.Private {
			return errors.New("private peer changed during setup")
		}
		b.Private = device(private)
		return netlink.LinkSetUp(private)
	}
	if ns != nil {
		return ns.Do(up)
	}
	return up()
}

// Enable FIB lookups on the newly created private veth only. The node image
// keeps /proc/sys read-only. Use the per-link IPv4 configuration API and
// verify the setting before bringing the device up.
func (b *Binding) enablePrivateForwarding() error {
	host, err := b.Host.lookup()
	if err != nil {
		return err
	}
	if host.Type() != "veth" || b.Host.Index <= 0 || b.Host.Index == b.Main.Index {
		return errors.New("invalid private veth")
	}
	const ipv4DevconfForwarding = 1 // IPV4_DEVCONF_FORWARDING in linux/ip.h
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(b.Host.Index)
	req.AddData(msg)
	spec := nl.NewRtAttr(unix.IFLA_AF_SPEC, nil)
	inet := spec.AddRtAttr(unix.AF_INET, nil)
	conf := inet.AddRtAttr(unix.IFLA_INET_CONF, nil)
	conf.AddRtAttr(ipv4DevconfForwarding, nl.Uint32Attr(1))
	req.AddData(spec)
	if _, err = req.Execute(unix.NETLINK_ROUTE, 0); err != nil {
		return err
	}
	value, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + b.Host.Name + "/forwarding")
	if err != nil {
		return err
	}
	if string(value) != "1\n" {
		return fmt.Errorf("IPv4 forwarding unavailable on private veth %s", b.Host.Name)
	}
	_, err = b.Host.lookup()
	return err
}

func (b *Binding) filter() (*netlink.BpfFilter, error) {
	f, err := findFilter(b.Main, b.Host.Name, b.Filter)
	if f != nil && b.FilterPriority != 0 && f.Priority != b.FilterPriority {
		return nil, fmt.Errorf("shared filter priority changed on %s", b.Main.Name)
	}
	return f, err
}
func findFilter(d Device, name string, id int) (*netlink.BpfFilter, error) {
	l, err := d.lookup()
	if err != nil {
		return nil, err
	}
	list, err := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		if p, ok := f.(*netlink.BpfFilter); ok && p.Id == id && p.Name == name {
			return p, nil
		}
	}
	return nil, nil
}

// CheckTransitIngress runs in the switch namespace. The relay's other
// filters belong to the owner namespace and are checked by Check.
func (b *Binding) CheckTransitIngress() error {
	peer, err := b.Private.lookup()
	if err != nil {
		return err
	}
	if peer.Type() != "veth" || peer.Attrs().ParentIndex != b.Host.Index {
		return errors.New("shared Transit peer changed")
	}
	if peer.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("shared Transit receiver %s is administratively down", b.Private.Name)
	}
	// bpf_redirect transmits through the host veth. Its peer enforces
	// the receiving MTU before the decapsulation program can run.
	if !b.Peer && peer.Attrs().MTU < ReceiveMTU {
		return fmt.Errorf("shared Transit peer %s below receive MTU %d", b.Private.Name, ReceiveMTU)
	}
	if b.TransitIngress == 0 { // Switches created before program IDs were recorded.
		return nil
	}
	filters, err := netlink.FilterList(peer, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return err
	}
	for _, f := range filters {
		p, ok := f.(*netlink.BpfFilter)
		if ok && p.Id == b.TransitIngress && p.DirectAction && p.Protocol == unix.ETH_P_ALL &&
			p.LinkIndex == b.Private.Index && p.Parent == netlink.HANDLE_MIN_INGRESS &&
			(p.Chain == nil || *p.Chain == 0) {
			return nil
		}
	}
	return fmt.Errorf("shared Transit ingress program %d missing on %s", b.TransitIngress, b.Private.Name)
}

// An interrupted LinkAdd can leave the planned pair without recorded
// indexes. A name match alone cannot establish ownership in either namespace.
func (b *Binding) identifyWorkerPair(ns *netns.NetNS, host netlink.Link) error {
	var peer netlink.Link
	err := ns.Do(func() error {
		var e error
		peer, e = netlink.LinkByName(b.Private.Name)
		return e
	})
	var missing netlink.LinkNotFoundError
	if host == nil && errors.As(err, &missing) {
		// Both names can disappear on a rename. Preserve the intent if
		// either planned address still exists in its original namespace.
		if err := b.Host.confirmAbsent(); err != nil {
			return err
		}
		return ns.Do(b.Private.confirmAbsent)
	}
	if err != nil {
		return err
	}
	if host == nil || host.Type() != "veth" || peer.Type() != "veth" ||
		device(host).MAC != b.Host.MAC || device(peer).MAC != b.Private.MAC ||
		host.Attrs().ParentIndex != peer.Attrs().Index || peer.Attrs().ParentIndex != host.Attrs().Index {
		return errors.New("cannot confirm planned shared Transit pair")
	}
	b.Host, b.Private = device(host), device(peer)
	return nil
}

func (d Device) confirmAbsent() error {
	links, err := netlink.LinkList()
	if err != nil {
		return err
	}
	for _, l := range links {
		if l.Attrs().Name == d.Name || l.Attrs().HardwareAddr.String() == d.MAC {
			return fmt.Errorf("cannot confirm absence of planned device %s", d.Name)
		}
	}
	return nil
}

func (b *Binding) workerNamespace(ns *netns.NetNS) bool {
	var stat syscall.Stat_t
	return ns != nil && syscall.Fstat(int(ns.Handle()), &stat) == nil && stat.Ino == b.PeerNamespace
}

// CheckWorkerNamespaces validates the caller and the exact handle used for
// namespace-local indexes. A missing named namespace has no local deletes.
func (b *Binding) CheckWorkerNamespaces(ns *netns.NetNS) error {
	owner, err := namespace()
	if err != nil {
		return err
	}
	if owner != b.Namespace {
		return errors.New("shared Transit owner namespace changed")
	}
	if ns == nil {
		return nil
	}
	if b.PeerNamespace != 0 {
		if !b.workerNamespace(ns) {
			return errors.New("shared Transit switch namespace changed")
		}
		return nil
	}
	// Pre-inode records still identify the private end of the original veth.
	return ns.Do(func() error {
		peer, err := b.Private.lookup()
		if err != nil {
			return fmt.Errorf("verify legacy shared Transit namespace: %w", err)
		}
		if peer.Type() != "veth" || peer.Attrs().ParentIndex != b.Host.Index {
			return errors.New("legacy shared Transit peer changed")
		}
		return nil
	})
}

// RemoveWorker recovers the narrow gap between LinkAdd and the metadata
// update. Keep the pins for a retry if the original pair cannot be verified.
func (b *Binding) RemoveWorker(ns *netns.NetNS) error {
	if b.Activating && b.Host.Name != "" && b.Host.Index == 0 {
		owner, err := namespace()
		if err != nil {
			return err
		}
		if owner != b.Namespace || !b.workerNamespace(ns) {
			return errors.New("cannot confirm shared Transit namespaces")
		}
		host, err := netlink.LinkByName(b.Host.Name)
		var missing netlink.LinkNotFoundError
		if err != nil && !errors.As(err, &missing) {
			return err
		}
		if err := b.identifyWorkerPair(ns, host); err != nil {
			return err
		}
	}
	return b.Remove()
}

// Resolve by the original index. A different device can already have the
// original name. If the veth has changed, require both its peer and the
// original outbound program before authorizing deletion.
func (b *Binding) removePair() error {
	if b.Host.Name == "" || b.Host.Index == 0 {
		return nil
	}
	host, err := netlink.LinkByIndex(b.Host.Index)
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) {
		return nil
	}
	if err != nil {
		return err
	}
	if host.Type() != "veth" || host.Attrs().Index == b.Main.Index || b.Private.Index <= 0 ||
		host.Attrs().ParentIndex != b.Private.Index {
		return fmt.Errorf("private veth %d has changed peer", b.Host.Index)
	}
	if device(host) != b.Host {
		if b.LocalReceiver || b.Outbound == 0 {
			return fmt.Errorf("private veth %d changed identity", b.Host.Index)
		}
		f, err := findFilter(device(host), b.Host.Name, b.Outbound)
		if err != nil {
			return err
		}
		if f == nil || !f.DirectAction || f.Parent != netlink.HANDLE_MIN_INGRESS ||
			f.Protocol != unix.ETH_P_IP || f.Handle != uint32(b.Outbound) ||
			f.LinkIndex != b.Host.Index || (f.Chain != nil && *f.Chain != 0) {
			return fmt.Errorf("cannot confirm private veth %d ownership", b.Host.Index)
		}
	}
	return netlink.LinkDel(host)
}

func (b *Binding) Remove() error {
	ns, err := namespace()
	if err != nil {
		return err
	}
	if ns != b.Namespace {
		return fmt.Errorf("wrong namespace for %s", b.Main.Name)
	}
	if b.Filter != 0 {
		f, err := b.cleanupFilter()
		if err != nil {
			return err
		}
		if f != nil {
			if err := netlink.FilterDel(f); err != nil {
				return err
			}
			if f, err = b.cleanupFilter(); err != nil {
				return err
			}
			if f != nil {
				return fmt.Errorf("shared filter %d remains on ifindex %d", b.Filter, b.Main.Index)
			}
		}
	}
	if err := b.removePair(); err != nil {
		return err
	}
	if b.Persistent {
		deadline := time.Now().Add(3 * time.Second)
		for {
			// Check by original index as well as the release signal. This
			// also handles guardians started before the signal was added.
			var missing netlink.LinkNotFoundError
			link, lookupErr := netlink.LinkByIndex(b.Tap.Index)
			if lookupErr != nil && !errors.As(lookupErr, &missing) {
				return fmt.Errorf("verify shared TAP release: %w", lookupErr)
			}
			// Older or unconfirmed guardians may still hold a renamed TAP.
			// A confirmed guardian holds its signal even across a rename.
			if lookupErr != nil || (link.Type() != "tuntap" && link.Type() != "tun") ||
				(b.GuardianConfirmed && device(link) != b.Tap) {
				fd, err := b.guardianSignal()
				if err == nil {
					unix.Close(fd)
					break
				}
				if !errors.Is(err, unix.EADDRINUSE) {
					return fmt.Errorf("verify guardian release: %w", err)
				}
			}
			if time.Now().After(deadline) {
				return errors.New("timed out awaiting shared socket release")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	return nil
}

// VerifyRecovery checks an entire saved gateway binding before cleanup.
// A previous attempt may already have removed a device. A replacement,
// including a renamed device still at the saved index, requires maintenance.
func (b *Binding) VerifyRecovery() error {
	if !b.LocalReceiver || len(b.Host.Name) != 14 || b.Host.Name[:2] != "ch" || b.Private.Name != "cp"+b.Host.Name[2:] {
		return errors.New("invalid recorded gateway pair")
	}
	if b.Host.Index == 0 && b.Private.Index == 0 && b.Filter == 0 && b.Tap.Name == "" {
		// Creation may not have happened. Only absence is safe to accept.
		for _, name := range []string{b.Host.Name, b.Private.Name} {
			var missing netlink.LinkNotFoundError
			if _, err := netlink.LinkByName(name); !errors.As(err, &missing) {
				return fmt.Errorf("unconfirmed private gateway device %s, explicit maintenance required", name)
			}
		}
		return nil
	}
	if b.Host.Index <= 0 || b.Private.Index <= 0 || b.Host.Index == b.Private.Index || b.Main.Index == b.Host.Index || b.Main.Index == b.Private.Index {
		return errors.New("invalid recorded gateway indexes")
	}
	// Standalone runtime records predate priority recording. The deployment
	// journal additionally requires a nonzero priority for every filter.
	if b.Filter != 0 && b.FilterPriority > maxFilterPriority {
		return errors.New("invalid recorded gateway filter priority")
	}
	if _, err := b.cleanupFilter(); err != nil {
		return err
	}
	for _, d := range []Device{b.Host, b.Private, b.Tap} {
		if d.Name == "" {
			continue
		}
		l, err := d.lookup()
		if err != nil {
			var missing netlink.LinkNotFoundError
			if !errors.As(err, &missing) {
				return err
			}
			if _, err = netlink.LinkByIndex(d.Index); errors.As(err, &missing) {
				continue
			}
			if err != nil {
				return err
			}
			return fmt.Errorf("recorded %s index %d still in use", d.Name, d.Index)
		}
		if d == b.Tap {
			return fmt.Errorf("recorded TAP %s is still present", d.Name)
		}
		peer := b.Host
		if d == b.Host {
			peer = b.Private
		}
		if l.Type() != "veth" || l.Attrs().ParentIndex != peer.Index {
			return fmt.Errorf("recorded veth %s has changed peer", d.Name)
		}
	}
	return nil
}

// In the original netns a renamed uplink (or one with a new MAC) can
// still carry our ingress program. Recovery must never follow a reused
// device name. Match the TC attachment, never delete or reconfigure the NIC.
func (b *Binding) cleanupFilter() (*netlink.BpfFilter, error) {
	l, err := netlink.LinkByIndex(b.Main.Index)
	if err != nil {
		var missing netlink.LinkNotFoundError
		if errors.As(err, &missing) {
			return nil, nil
		}
		return nil, err
	}
	filters, err := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return nil, err
	}
	var match *netlink.BpfFilter
	for _, f := range filters {
		p, ok := f.(*netlink.BpfFilter)
		if !ok || p.Name != b.Host.Name && (b.Filter == 0 || p.Id != b.Filter) {
			continue
		}
		if match != nil || b.Filter == 0 || p.Name != b.Host.Name || p.Id != b.Filter ||
			p.LinkIndex != b.Main.Index || p.Parent != netlink.HANDLE_MIN_INGRESS ||
			p.Priority == 0 || p.Priority > maxFilterPriority || (b.FilterPriority != 0 && p.Priority != b.FilterPriority) ||
			p.Protocol != unix.ETH_P_IP || p.Handle != uint32(b.Filter) || !p.DirectAction ||
			(p.Chain != nil && *p.Chain != 0) {
			return nil, fmt.Errorf("shared filter identity changed on ifindex %d", b.Main.Index)
		}
		match = p
	}
	return match, nil
}

func (b *Binding) VerifyRemoved() error {
	if err := b.VerifyRecovery(); err != nil {
		return err
	}
	if b.Filter != 0 {
		f, err := b.filter()
		if err != nil {
			return err
		}
		if f != nil {
			return fmt.Errorf("shared filter %d remains on %s", b.Filter, b.Main.Name)
		}
	}
	for _, d := range []Device{b.Host, b.Private} {
		var missing netlink.LinkNotFoundError
		_, err := d.lookup()
		if errors.As(err, &missing) {
			continue
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("recorded %s remains after cleanup", d.Name)
	}
	return nil
}
