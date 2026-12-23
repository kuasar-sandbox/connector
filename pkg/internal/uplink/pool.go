package uplink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Resource is a protocol and a host-order port or Echo identifier.
type Resource [2]uint16
type Allocation map[Resource]bool

const (
	TCP  = unix.IPPROTO_TCP
	UDP  = unix.IPPROTO_UDP
	Echo = unix.IPPROTO_ICMP
)

type poolLeases struct {
	fds       map[Resource]int
	leases    map[Resource]uint32
	serial    uint32
	active    Allocation
	anchor    uint16 // UDP lease backing fragments and delegated protocols
	EchoError string
}

func (r *Relay) PoolCapacity() map[string]any {
	counts := map[uint16]int{}
	for key := range r.active {
		counts[key[0]]++
	}
	return map[string]any{"tcp": counts[TCP], "udp": counts[UDP], "echo": counts[Echo], "echo_error": r.EchoError, "draining": len(r.fds) - len(r.active)}
}

func (r *Relay) Draining() bool { return len(r.fds) > len(r.active) }

// Listeners exist solely for exclusive ownership. Reject packets reaching
// the socket via Linux (including loopback) before TCP can accept a SYN.
func sink(fd int) error {
	filter := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &filter})
}

func (r *Relay) acquire(key Resource) error {
	if _, ok := r.fds[key]; ok {
		return nil
	}
	proto, port := key[0], key[1]
	if port == 0 {
		// The operator owns the protocol assignment. Also exclude a
		// second Connector in this netns, including during drainage.
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		owner := fmt.Sprintf("@connector.egress.%s.%d", r.Addresses[0].Addr(), proto)
		if err = unix.Bind(fd, &unix.SockaddrUnix{Name: owner}); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("protocol reservation %s: %w", owner, err)
		}
		r.fds[key] = fd
		return nil
	}
	kind := unix.SOCK_DGRAM
	if proto == TCP {
		kind = unix.SOCK_STREAM
	}
	fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = unix.Close(fd)
		}
	}()
	// Linux ping sockets default to SO_REUSEADDR. Require an exclusive ID.
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 0); err != nil {
		return err
	}
	if err = sink(fd); err != nil {
		return err
	}
	if err = unix.Bind(fd, &unix.SockaddrInet4{Addr: r.Addresses[0].Addr().As4(), Port: int(port)}); err != nil {
		return err
	}
	if proto == TCP {
		if err = unix.Listen(fd, 1); err != nil {
			return err
		}
	}
	if proto != Echo {
		if err = r.objects.Maps["leases"].Update(uint32(fd), uint32(0), ebpf.UpdateNoExist); err != nil {
			return err
		}
	}
	r.fds[key] = fd
	return nil
}

func resourceKey(k Resource) uint32 { return uint32(k[0])<<16 | uint32(k[1]) }
func (r *Relay) dropResource(k Resource) {
	fd := r.fds[k]
	if k[0] == TCP || k[0] == UDP {
		_ = r.objects.Maps["leases"].Delete(uint32(fd))
	} else {
		_ = r.objects.Maps["delegated"].Delete(resourceKey(k))
	}
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	delete(r.fds, k)
	delete(r.leases, k)
}

// Reuse current leases before draining ones. An earlier unavailable
// port must not consume the FD budget of an otherwise unchanged Pool.
func (r *Relay) reusePool(next Allocation, proto uint16, limit int, excluded []uint16) int {
	var current, draining []uint16
	for k := range r.fds {
		if k[0] != proto {
			continue
		}
		if _, found := slices.BinarySearch(excluded, k[1]); found {
			continue
		}
		if r.active[k] {
			current = append(current, k[1])
		} else {
			draining = append(draining, k[1])
		}
	}
	slices.Sort(current)
	slices.Sort(draining)
	ports := append(current, draining...)
	n := min(len(ports), limit)
	for _, p := range ports[:n] {
		next[Resource{proto, p}] = true
	}
	return n
}

// ReservePool acquires additions before the worker barrier. Draining
// resources stay bound and cannot become Geneve ports during this reload.
func (r *Relay) ReservePool(explicit, excluded []uint16, exclusive []uint16) (result Allocation, failure error) {
	if err := r.Check(); err != nil {
		return nil, err
	}
	if r.fds == nil {
		r.fds = make(map[Resource]int)
		r.leases = make(map[Resource]uint32)
	}
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		return nil, err
	}
	opened, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	// Keep descriptors for diagnostics and control, even on an unsuccessful reload.
	const headroom = 16
	budget := int64(limit.Cur) - int64(len(opened)) - headroom
	if limit.Cur == unix.RLIM_INFINITY {
		budget = 1 << 30
	}
	var added []Resource
	defer func() {
		if failure != nil {
			for _, key := range added {
				r.dropResource(key)
			}
		}
	}()
	acquire := func(key Resource) error {
		if _, ok := r.fds[key]; ok {
			return nil
		}
		if budget <= 0 {
			return fmt.Errorf("RLIMIT_NOFILE %d leaves insufficient socket budget", limit.Cur)
		}
		if err := r.acquire(key); err != nil {
			return err
		}
		budget--
		added = append(added, key)
		return nil
	}
	active := Allocation{}
	for _, proto := range []uint16{UDP, TCP} {
		count := 0
		if explicit == nil {
			var skip []uint16
			if proto == UDP {
				skip = excluded
			}
			count = r.reusePool(active, proto, 1024, skip)
		}
		for i := 0; i < 65535; i++ {
			var p uint16
			if explicit != nil {
				if i == len(explicit) {
					break
				}
				p = explicit[i]
			} else {
				if count == 1024 {
					break
				}
				p = uint16(1 + (49151+i)%65535)
			}
			if proto == UDP {
				if _, found := slices.BinarySearch(excluded, p); found {
					if explicit != nil {
						return nil, fmt.Errorf("UDP %d belongs to Geneve", p)
					}
					continue
				}
			}
			key := Resource{proto, p}
			if active[key] {
				continue
			}
			if err := acquire(key); err != nil {
				if explicit == nil && (errors.Is(err, unix.EADDRINUSE) || errors.Is(err, unix.EACCES)) {
					continue
				}
				return nil, fmt.Errorf("SNAT %s protocol %d port %d: %w", r.Addresses[0].Addr(), proto, p, err)
			}
			count++
			active[key] = true
		}
		if count == 0 {
			return nil, fmt.Errorf("no available SNAT resources for protocol %d", proto)
		}
	}
	for _, proto := range exclusive {
		key := Resource{proto, 0}
		if err := acquire(key); err != nil {
			return nil, err
		}
		active[key] = true
	}
	// Ping sockets claim identifiers independently of TCP/UDP. Restrictive
	// ping_group_range or an exhausted ID space leaves Echo unavailable.
	r.EchoError = ""
	acquired := r.reusePool(active, Echo, 256, nil)
	for id := 1; id <= 65535 && acquired < 256; id++ {
		key := Resource{Echo, uint16(id)}
		if active[key] {
			continue
		}
		if err := acquire(key); err != nil {
			if errors.Is(err, unix.EADDRINUSE) {
				continue
			}
			r.EchoError = err.Error()
			break
		}
		active[key] = true
		acquired++
	}
	if acquired == 0 && r.EchoError == "" {
		r.EchoError = "no free ping identifiers"
	}
	return active, nil
}

func (r *Relay) ActivatePool(next Allocation) error {
	// On rollback a previous allocation can still be referenced by
	// native flows. Evacuation must drop the active set so TrimPool
	// can retire those leases once the last reference disappears.
	if r.isolated && len(next) != 0 {
		return nil
	}
	if len(next) == 0 {
		// The last Pool may have moved. Stop allocating immediately, but
		// leave the old exit published until TrimPool sees native references.
		r.active = next
		return nil
	}
	var anchor uint16
	for k := range next {
		fd, ok := r.fds[k]
		if !ok {
			return fmt.Errorf("unbound Pool resource %v", k)
		}
		if k[0] == UDP && (anchor == 0 || k[1] < anchor) {
			anchor = k[1]
		}
		if r.active[k] {
			continue
		}
		// A draining socket keeps its identity even when reactivated.
		// Never recycle identities within the lifetime of the fragment map.
		if r.leases[k] == 0 {
			if r.serial == ^uint32(0) {
				return errors.New("Pool lease identity exhausted, restart required")
			}
			r.serial++
			r.leases[k] = r.serial
		}
		if k[0] == UDP || k[0] == TCP {
			if err := r.objects.Maps["leases"].Update(uint32(fd), r.leases[k], ebpf.UpdateExist); err != nil {
				return err
			}
		} else if err := r.objects.Maps["delegated"].Put(resourceKey(k), r.leases[k]); err != nil {
			return err
		}
	}
	if anchor == 0 {
		return errors.New("missing Pool UDP anchor")
	}
	if err := r.setPoolAnchor(anchor); err != nil {
		return err
	}
	r.active = next
	return nil
}

// Publish a replacement before releasing the old socket. A zero anchor
// withdraws both TC directions before the last lease can be rebound.
func (r *Relay) setPoolAnchor(port uint16) error {
	if r.anchor == port {
		return nil
	}
	m := r.objects.Maps["local_ips"]
	ip := r.Addresses[0].Addr().As4()
	if port == 0 {
		if err := m.Delete(ip); err != nil {
			return err
		}
	} else if err := m.Put(ip, binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, port))); err != nil {
		return err
	}
	r.anchor = port
	return nil
}

// TrimPool reports whether a published resource changed hands. The caller
// holds the reassembly gates for all relays on the same physical uplink.
func (r *Relay) TrimPool(live []Resource) (bool, error) {
	if !r.Draining() {
		return false, nil
	}
	keep := Allocation{}
	var udp uint16
	for _, k := range live {
		keep[k] = true
		if k[0] == UDP && (udp == 0 || k[1] < udp) {
			udp = k[1]
		}
	}
	if len(r.active) == 0 && !r.isolated {
		// Prefer an already referenced UDP lease. Even if only TCP, Echo
		// or GRE remains, TC still needs one UDP anchor for reassembly.
		if len(keep) != 0 {
			if udp == 0 {
				udp = r.anchor
			}
			key := Resource{UDP, udp}
			if _, bound := r.fds[key]; !bound || udp == 0 {
				return false, errors.New("missing draining Pool UDP anchor")
			}
			keep[key] = true
		}
		if err := r.setPoolAnchor(udp); err != nil {
			return false, err
		}
	}
	// A timer can finish draining a published lease outside a reload.
	// Unpublished provisional reservations have no fragment state.
	released := false
	for k := range r.fds {
		if !r.active[k] && !keep[k] {
			released = released || r.leases[k] != 0
			r.dropResource(k)
		}
	}
	return released, nil
}
