package egress

import (
	"fmt"
	"net/netip"
	"slices"
)

// Index the source positions so unrelated prefixes never have to scan
// each other's rules or port boundaries.
type reloadIndex struct {
	area      Area
	acl, dnat map[netip.Prefix][]int
	routes    map[netip.Prefix]string
}

func indexReload(a Area, starts map[uint32]bool) reloadIndex {
	// Config.Validate has already checked canonical IPv4 prefixes.
	// Membership changes only at the start or just past the end.
	index := func(dst string) netip.Prefix {
		p := netip.MustParsePrefix(dst)
		first := addressNumber(p.Addr())
		starts[first] = true
		end := uint64(first) + (uint64(1) << (32 - p.Bits()))
		if end < 1<<32 {
			starts[uint32(end)] = true
		}
		return p
	}
	r := reloadIndex{a, map[netip.Prefix][]int{}, map[netip.Prefix][]int{}, map[netip.Prefix]string{}}
	for i, m := range a.ACL {
		p := index(m.Destination)
		r.acl[p] = append(r.acl[p], i)
	}
	for i, m := range a.DNAT {
		p := index(m.Destination)
		r.dnat[p] = append(r.dnat[p], i)
	}
	for _, m := range a.Routes {
		r.routes[index(m.Destination)] = m.Pool
	}
	return r
}

type reloadRules struct {
	area      Area
	acl, dnat []int
	route     string
}

// A packet can match at most 33 IPv4 prefixes. Only ordinary routing
// uses longest prefix. Restore source order for ACL and DNAT.
func (r *reloadIndex) at(addr netip.Addr, ports map[string][]uint16) reloadRules {
	result := reloadRules{area: r.area}
	for bits := 32; bits >= 0; bits-- {
		p := netip.PrefixFrom(addr, bits).Masked()
		result.acl = append(result.acl, r.acl[p]...)
		result.dnat = append(result.dnat, r.dnat[p]...)
		if result.route == "" {
			result.route = r.routes[p]
		}
	}
	slices.Sort(result.acl)
	slices.Sort(result.dnat)
	bound := func(m Match) {
		if m.PortFirst != 0 {
			ports[m.Protocol] = append(ports[m.Protocol], m.PortFirst)
			if m.PortLast < 65535 {
				ports[m.Protocol] = append(ports[m.Protocol], m.PortLast+1)
			}
		}
	}
	for _, i := range result.acl {
		bound(r.area.ACL[i].Match)
	}
	for _, i := range result.dnat {
		bound(r.area.DNAT[i].Match)
	}
	return result
}

type reloadPath struct {
	pool, target string
	port         uint16
}

// Mirror select_policy in egress_policy/policy.c.
func (r *reloadRules) selectPath(proto string, port uint16) reloadPath {
	matches := func(m Match) bool {
		return (m.Protocol == "any" || m.Protocol == proto) && (m.PortFirst == 0 || port >= m.PortFirst && port <= m.PortLast)
	}
	for _, i := range r.acl {
		m := r.area.ACL[i]
		if matches(m.Match) {
			if m.Action == "deny" {
				return reloadPath{}
			}
			break
		}
	}
	for _, i := range r.dnat {
		m := r.area.DNAT[i]
		if matches(m.Match) {
			return reloadPath{m.Pool, m.Target, m.TargetPort}
		}
	}
	return reloadPath{pool: r.route}
}

func checkEffectivePaths(old, next Area, disabled map[string]string) error {
	if slices.Equal(old.ACL, next.ACL) && slices.Equal(old.DNAT, next.DNAT) && slices.Equal(old.Routes, next.Routes) {
		return nil
	}
	starts := map[uint32]bool{}
	a, b := indexReload(old, starts), indexReload(next, starts)
	for start := range starts {
		ip := numberAddress(start)
		ports := map[string][]uint16{"tcp": {0}, "udp": {0}, "icmp": {0}, "other": {0}}
		before, after := a.at(ip, ports), b.at(ip, ports)
		for proto, bounds := range ports {
			slices.Sort(bounds)
			for _, port := range slices.Compact(bounds) {
				path := after.selectPath(proto, port)
				if dev := disabled[path.pool]; dev != "" && path != before.selectPath(proto, port) {
					return fmt.Errorf("area %d effective route or DNAT to Pool %s references disabled interface %s", next.VNI, path.pool, dev)
				}
			}
		}
	}
	return nil
}
