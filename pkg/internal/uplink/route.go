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

// CheckNextHop verifies the forwarding lookup, including iif policy rules.
// RTM_GETROUTE with an input interface may reject a locally owned source
// before the lookup. Keep the kernel's source checks unchanged.
func (b *Binding) CheckNextHop(src, gateway net.IP) error {
	if b.NextHop == "" {
		return nil
	}
	if src.To4() == nil || src.IsUnspecified() || gateway.To4() == nil || b.Host.Index <= 0 {
		return fmt.Errorf("missing shared route identity for %v to %v", src, gateway)
	}
	program, err := transitRoute()
	if err != nil {
		return fmt.Errorf("load shared route check: %w", err)
	}
	frame := make([]byte, 64)
	binary.NativeEndian.PutUint32(frame[14:18], uint32(b.Host.Index))
	copy(frame[18:22], src.To4())
	copy(frame[22:26], gateway.To4())
	ok, result, err := program.Test(frame)
	if err != nil {
		return fmt.Errorf("check shared route: %w", err)
	}
	if ok != 1 || len(result) < 26 || int(binary.NativeEndian.Uint32(result[14:18])) != b.Main.Index {
		return fmt.Errorf("gateway %s from %s does not forward via %s", gateway, src, b.Main.Name)
	}
	if next := net.IP(result[22:26]); !next.Equal(net.ParseIP(b.NextHop)) {
		return fmt.Errorf("gateway %s from %s uses next hop %s, expected %s", gateway, src, next, b.NextHop)
	}
	return nil
}
