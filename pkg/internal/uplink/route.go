// SPDX-License-Identifier: Apache-2.0
package uplink

import (
	"encoding/binary"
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
	program, err := transitRoute()
	if err != nil {
		return fmt.Errorf("load shared route check: %w", err)
	}
	frame := make([]byte, 64)
	binary.NativeEndian.PutUint32(frame[0:4], uint32(b.Host.Index))
	copy(frame[4:8], src.To4())
	copy(frame[8:12], gateway.To4())
	binary.NativeEndian.PutUint16(frame[12:14], uint16(required))
	ok, result, err := program.Test(frame)
	if err != nil {
		return fmt.Errorf("check shared route: %w", err)
	}
	if ok == 2 {
		return fmt.Errorf("forwarding route to %s from %s has insufficient MTU for %d bytes", gateway, src, required)
	}
	if ok != 1 || len(result) < 16 || int(binary.NativeEndian.Uint32(result[:4])) != b.Main.Index {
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
