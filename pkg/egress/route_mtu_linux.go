// SPDX-License-Identifier: Apache-2.0
package egress

import (
	"encoding/binary"
	"errors"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// netlink.Route omits RTA_NH_ID. When nexthop_compat_mode is off even
// a single-hop route may have neither RTA_OIF nor RTA_MULTIPATH.
// Decode just the attributes needed to bind an IPv4 MTU to its exits.
const attrTypeMask = ^uint16(unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER)
const rtaNHID = 30 // linux/rtnetlink.h

var errRouteData = errors.New("invalid IPv4 route or nexthop data")

type nextHop struct {
	index int
	group []uint32
}

func nexthops() (map[uint32]nextHop, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETNEXTHOP, unix.NLM_F_DUMP)
	req.AddRawData(make([]byte, unix.SizeofNhmsg))
	messages, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWNEXTHOP)
	if err != nil {
		return nil, err
	}
	result := make(map[uint32]nextHop)
	for _, msg := range messages {
		if len(msg) < unix.SizeofNhmsg {
			return nil, errRouteData
		}
		attrs, err := nl.ParseRouteAttr(msg[unix.SizeofNhmsg:])
		if err != nil {
			return nil, err
		}
		var id uint32
		var hop nextHop
		for _, a := range attrs {
			switch a.Attr.Type & attrTypeMask {
			case unix.NHA_ID, unix.NHA_OIF:
				if len(a.Value) != 4 {
					return nil, errRouteData
				}
				n := binary.NativeEndian.Uint32(a.Value)
				if a.Attr.Type&attrTypeMask == unix.NHA_ID {
					id = n
				} else {
					hop.index = int(n)
				}
			case unix.NHA_GROUP:
				if len(a.Value)%unix.SizeofNexthopGrp != 0 {
					return nil, errRouteData
				}
				for v := a.Value; len(v) > 0; v = v[unix.SizeofNexthopGrp:] {
					hop.group = append(hop.group, binary.NativeEndian.Uint32(v))
				}
			}
		}
		if id != 0 {
			result[id] = hop
		}
	}
	return result, nil
}

func resolveHop(route *netlink.Route, id uint32, hops map[uint32]nextHop) {
	hop := hops[id]
	route.LinkIndex = hop.index
	for _, member := range hop.group {
		// Preserve unknown members as index zero. lowerBound must
		// still honor the limit if an object disappeared during a dump.
		route.MultiPath = append(route.MultiPath, &netlink.NexthopInfo{LinkIndex: hops[member].index})
	}
}

func routeMTUs() ([]netlink.Route, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	req.AddData(&nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET}})
	messages, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
	if err != nil {
		return nil, err
	}
	var hops map[uint32]nextHop
	var routes []netlink.Route
	for _, msg := range messages {
		if len(msg) < unix.SizeofRtMsg {
			return nil, errRouteData
		}
		rt := nl.DeserializeRtMsg(msg)
		if rt.Family != unix.AF_INET || rt.Type != unix.RTN_UNICAST || rt.Flags&unix.RTM_F_CLONED != 0 {
			continue
		}
		attrs, err := nl.ParseRouteAttr(msg[unix.SizeofRtMsg:])
		if err != nil {
			return nil, err
		}
		r := netlink.Route{Type: unix.RTN_UNICAST}
		var id uint32
		for _, a := range attrs {
			switch a.Attr.Type & attrTypeMask {
			case unix.RTA_OIF, rtaNHID:
				if len(a.Value) != 4 {
					return nil, errRouteData
				}
				n := binary.NativeEndian.Uint32(a.Value)
				if a.Attr.Type&attrTypeMask == unix.RTA_OIF {
					r.LinkIndex = int(n)
				} else {
					id = n
				}
			case unix.RTA_MULTIPATH:
				for v := a.Value; len(v) > 0; {
					if len(v) < unix.SizeofRtNexthop {
						return nil, errRouteData
					}
					h := nl.DeserializeRtNexthop(v)
					n := (int(h.RtNexthop.Len) + 3) &^ 3
					if n < unix.SizeofRtNexthop || n > len(v) {
						return nil, errRouteData
					}
					r.MultiPath = append(r.MultiPath, &netlink.NexthopInfo{LinkIndex: int(h.Ifindex)})
					v = v[n:]
				}
			case unix.RTA_METRICS:
				metrics, err := nl.ParseRouteAttr(a.Value)
				if err != nil {
					return nil, err
				}
				for _, metric := range metrics {
					if metric.Attr.Type&attrTypeMask == unix.RTAX_MTU {
						if len(metric.Value) != 4 {
							return nil, errRouteData
						}
						r.MTU = int(binary.NativeEndian.Uint32(metric.Value))
					}
				}
			}
		}
		if id != 0 && r.LinkIndex == 0 && len(r.MultiPath) == 0 {
			if hops == nil {
				hops, err = nexthops()
				if err != nil {
					return nil, err
				}
			}
			resolveHop(&r, id, hops)
		}
		routes = append(routes, r)
	}
	return routes, nil
}
