package egress

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Include all IPv4 policy tables. Different DNAT destinations, marks and
// ECMP choices can use the same uplink. Never raise its ceiling based on
// a single lookup or on the size of the private receive ring.
func lowerBound(mtu, index int, routes []netlink.Route) (int, error) {
	found := false
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST {
			continue
		}
		uses := route.LinkIndex == index
		unknown := route.LinkIndex == 0 && len(route.MultiPath) == 0
		for _, hop := range route.MultiPath {
			uses = uses || hop.LinkIndex == index
			unknown = unknown || hop.LinkIndex == 0
		}
		found = found || uses
		if (uses || unknown) && route.MTU > 0 {
			mtu = min(mtu, route.MTU)
		}
	}
	if !found || mtu < 68 {
		return 0, fmt.Errorf("no confirmed IPv4 MTU on ifindex %d", index)
	}
	return min(65535, mtu), nil
}

type poolPath struct {
	mtu     int
	failure string
}

func (s *sharedGateways) refresh(ctx context.Context, e *Engine, disabled map[string]bool) error {
	if len(s.all) == 0 {
		return nil
	}
	routes, dumpErr := routeMTUs()
	for _, r := range s.all {
		name := r.Private.Name
		if disabled[r.Private.Name] {
			continue
		}
		path := s.paths[name]
		dev := "host-" + r.Private.Name
		mtu, err := r.MTU()
		if err == nil {
			err = dumpErr
		}
		if err == nil {
			// An unrelated route may have a smaller limit. It cannot
			// establish that a destination exception has expired.
			mtu, err = r.ForwardMTU(mtu)
		}
		if err == nil {
			mtu, err = lowerBound(mtu, r.Main.Index, routes)
		}
		// Reserve room for the largest accepted Ethernet + TLV header.
		if err == nil && !r.Pool && mtu < 68+58 {
			err = fmt.Errorf("path MTU %d cannot carry Geneve", mtu)
		}
		if err != nil {
			if path.failure == "" {
				// Do not claim an externally disabled or replaced device as
				// our own pause. The health loop will isolate it.
				if health := r.Check(); health != nil {
					if disabled == nil {
						return health
					}
					continue
				}
				if err := e.empty(ctx, "set interface state "+dev+" down"); err != nil {
					return err
				}
			}
			s.paths[name] = poolPath{failure: err.Error()}
			continue
		}
		if path.failure != "" && r.CheckHealth(true) != nil {
			// Never resume a damaged path ahead of its health check.
			continue
		}
		if mtu != path.mtu {
			command := fmt.Sprintf("egress-geneve path-mtu %s %d", dev, mtu)
			if r.Pool {
				command = fmt.Sprintf("set interface mtu ip4 %d %s", mtu, dev)
			}
			if err := e.empty(ctx, command); err != nil {
				return err
			}
		}
		if path.failure != "" {
			if err := e.empty(ctx, "set interface state "+dev+" up"); err != nil {
				return err
			}
		}
		s.paths[name] = poolPath{mtu: mtu}
	}
	return nil
}

// Events only invalidate the snapshot. Coalesce bursts, including ENOBUFS,
// and perform a full resync on the normal health tick as well.
func (s *sharedGateways) watch() (<-chan struct{}, func(), error) {
	if len(s.all) == 0 {
		return nil, func() {}, nil
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), "egress-route-events")
	groups := unix.RTMGRP_LINK | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV4_RULE | unix.RTMGRP_IPV4_IFADDR | (1 << (unix.RTNLGRP_NEXTHOP - 1))
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: uint32(groups)}); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	changed := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf [4096]byte
		for {
			_, err := f.Read(buf[:])
			if err != nil && !errors.Is(err, unix.ENOBUFS) {
				return
			}
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	}()
	return changed, func() { _ = f.Close(); <-done }, nil
}
