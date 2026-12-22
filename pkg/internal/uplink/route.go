// SPDX-License-Identifier: Apache-2.0
package uplink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/cilium/ebpf"
)

// This program has no maps or namespace-specific state. The calling
// thread selects the namespace for each lookup.
var transitRoute = sync.OnceValues(func() (*ebpf.Program, error) {
	spec, err := loadRelay()
	if err != nil {
		return nil, err
	}
	return ebpf.NewProgram(spec.Programs["transit_route"])
})

// probeRoute uses the same forwarding input as to_main. The output
// interface is meaningful only on success, including NO_NEIGH.
func (b *Binding) probeRoute(p relayMtuPath, size int) (uint32, []byte, error) {
	program, err := transitRoute()
	if err != nil {
		return 0, nil, fmt.Errorf("load shared route check: %w", err)
	}
	frame := make([]byte, 64)
	binary.NativeEndian.PutUint32(frame[0:4], uint32(b.Host.Index))
	binary.NativeEndian.PutUint32(frame[4:8], p.Src)
	binary.NativeEndian.PutUint32(frame[8:12], p.Dst)
	binary.NativeEndian.PutUint16(frame[12:14], uint16(size))
	frame[15], frame[16] = p.Protocol, p.Tos
	code, out, err := program.Test(frame)
	if err != nil {
		return 0, nil, fmt.Errorf("check shared route: %w", err)
	}
	if len(out) < 20 {
		return 0, nil, errors.New("short route lookup result")
	}
	if code == 1 && int(binary.NativeEndian.Uint32(out[:4])) != b.Main.Index {
		return 0, nil, nil
	}
	return code, out, nil
}

// CheckRoute verifies the forwarding lookup, including iif policy rules.
// RTM_GETROUTE with an input interface may reject a locally owned source
// before the lookup. Keep the kernel's source checks unchanged.
func (b *Binding) CheckRoute(src, gateway net.IP, required int) error {
	if required < 0 || required > 65535 {
		return fmt.Errorf("invalid shared route length %d", required)
	}
	if src.To4() == nil || src.IsUnspecified() || gateway.To4() == nil || b.Host.Index <= 0 {
		return fmt.Errorf("missing shared route identity for %v to %v", src, gateway)
	}
	ok, result, err := b.probeRoute(relayMtuPath{Src: binary.NativeEndian.Uint32(src.To4()), Dst: binary.NativeEndian.Uint32(gateway.To4()), Protocol: 17}, required)
	if err != nil {
		return err
	}
	if ok == 2 {
		return fmt.Errorf("forwarding route to %s from %s has insufficient MTU for %d bytes", gateway, src, required)
	}
	if ok != 1 {
		return fmt.Errorf("gateway %s from %s does not forward via %s", gateway, src, b.Main.Name)
	}
	if b.NextHop != "" {
		if result[14] != 2 {
			return fmt.Errorf("gateway %s from %s uses an IPv6 next hop, expected %s", gateway, src, b.NextHop)
		}
		if next := net.IP(result[8:12]); !next.Equal(net.ParseIP(b.NextHop)) {
			return fmt.Errorf("gateway %s from %s uses next hop %s, expected %s", gateway, src, next, b.NextHop)
		}
	}
	return nil
}

// feedbackMTU repeats the TC lookup in the caller's namespace. A length
// rejection alone does not identify the output interface. Confirm it with
// a packet that fits before applying the exception to this relay.
// Only a full-length success on this output confirms recovery. A temporary
// miss or reroute ignores the limit for this pass but keeps the path.
func (r *Relay) feedbackMTU(p relayMtuPath, ceiling int) (mtu int, confirmedFull bool, err error) {
	code, out, err := r.probeRoute(p, ceiling)
	if err != nil || code != 2 {
		return ceiling, code == 1 && err == nil, err
	}
	limit := int(binary.NativeEndian.Uint16(out[12:14]))
	if limit >= 68 && limit < ceiling {
		code, _, err = r.probeRoute(p, limit)
		if code == 1 {
			return limit, false, err
		}
		return ceiling, false, err
	}
	// Older kernels may leave tot_len unchanged on FRAG_NEEDED.
	// Find the greatest accepted IPv4 length in at most 16 more probes.
	lo, hi := 67, ceiling
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		code, _, err = r.probeRoute(p, mid)
		if err != nil || code == 0 {
			return ceiling, false, err
		}
		if code == 1 {
			lo = mid
		} else {
			hi = mid
		}
	}
	if lo < 68 {
		return 0, false, errors.New("no usable IPv4 path MTU")
	}
	return lo, false, nil
}

// ForwardMTU is bounded by the failed-path cache, even under continuous
// eviction. Probe at least the original failing length, even during a
// temporary link MTU reduction. Remove entries only after iteration.
func (r *Relay) ForwardMTU(ceiling int) (int, error) {
	m := r.objects.Maps["mtu_paths"]
	var current any
	var stale []relayMtuPath
	mtu := ceiling
	for range m.MaxEntries() {
		var key relayMtuPath
		if err := m.NextKey(current, &key); errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		} else if err != nil {
			return 0, err
		}
		current = &key
		var length uint32
		if err := m.Lookup(&key, &length); errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		} else if err != nil {
			return 0, err
		}
		probe := max(ceiling, int(length))
		actual, confirmedFull, err := r.feedbackMTU(key, probe)
		if err != nil {
			return 0, fmt.Errorf("recheck forwarding MTU: %w", err)
		}
		if confirmedFull {
			stale = append(stale, key)
		}
		mtu = min(mtu, actual)
	}
	for _, p := range stale {
		if err := m.Delete(p); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, err
		}
	}
	return mtu, nil
}
