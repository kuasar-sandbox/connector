package uplink

import "testing"

func TestReusePoolWithHoles(t *testing.T) {
	for _, tc := range []struct {
		proto, first uint16
		count        int
	}{{Echo, 2, 256}, {TCP, 49153, 1024}, {UDP, 49153, 1024}} {
		r := &Relay{}
		r.fds = map[Resource]int{}
		r.active = Allocation{}
		for i := 0; i < tc.count; i++ {
			k := Resource{tc.proto, tc.first + uint16(i)}
			r.fds[k] = i
			r.active[k] = true
		}
		// Even a lower, still draining ID cannot displace an active one.
		old := Resource{tc.proto, tc.first - 1}
		r.fds[old] = tc.count
		next := Allocation{}
		if n := r.reusePool(next, tc.proto, tc.count, nil); n != tc.count || next[old] || len(next) != n {
			t.Fatalf("protocol %d: reused %d", tc.proto, n)
		}
		if tc.proto == UDP {
			next = Allocation{}
			if n := r.reusePool(next, UDP, tc.count, []uint16{tc.first}); n != tc.count || next[Resource{UDP, tc.first}] || !next[old] {
				t.Fatalf("Geneve exclusion lost: reused %d", n)
			}
		}
	}
}
