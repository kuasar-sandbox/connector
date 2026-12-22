package egress

import (
	"fmt"
	"net/netip"

	"github.com/kuasar-sandbox/connector/pkg/vswitch"
)

// LocalReceiver ties a managed Gateway to the switch that sends to it.
// Both configurations are loaded and validated before use. An independent
// Gateway has no such constraint and can remove its last attachment.
type LocalReceiver struct {
	Link   LinkConfig
	Switch *vswitch.Config
}

// ValidateActive also compares the candidate with retained switch pins.
// Call Validate alone for offline checks and before initial preparation.
func (r LocalReceiver) ValidateActive(gateway *Config) error {
	// Check the requested link first, but match attachments only against
	// the effective sender. An omitted base can reuse a historical zero
	// even though a newly created switch would use the default port.
	if err := checkSwitchConfig(r.Link, r.Switch, false); err != nil {
		return err
	}
	active, err := r.Switch.WithRetainedTransit()
	if err != nil {
		return fmt.Errorf("local Egress cannot reuse switch, check its identity and drain before replacement: %w", err)
	}
	r.Switch = active
	return r.Validate(gateway)
}

// The Gateway can load before the first DHCP lease exists. Report the
// result for the accepted in-memory generation, including after a rejected
// reload. Bind success to the actual sender, not just the switch name.
type receiverLease struct {
	Address string `json:"address,omitempty"`
	NextHop string `json:"next_hop,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (r LocalReceiver) checkLease(gateway *Config) receiverLease {
	sw, err := r.Switch.WithRetainedTransit()
	if err != nil {
		return receiverLease{Error: err.Error()}
	}
	if sw.TransitAddrAuto || sw.TransitAddr == nil {
		return receiverLease{Error: "waiting for a retained transit lease"}
	}
	r.Switch = sw
	result := receiverLease{Address: sw.TransitAddr.String(), NextHop: sw.TransitNexthop.String()}
	if err := r.Validate(gateway); err != nil {
		result.Error = err.Error()
	}
	return result
}

// Validate checks the actual candidate before preparation, startup or reload.
// Partial coverage is intentional. Require one possible match, keeping the
// source and port predicates of each attachment together.
func (r LocalReceiver) Validate(gateway *Config) error {
	link, sw := r.Link, r.Switch
	if err := checkSwitchConfig(link, sw, false); err != nil {
		return err
	}
	if gateway == nil || gateway.RuntimeDir != link.GatewayRuntimeDir {
		return fmt.Errorf("local Egress runtime directory mismatch")
	}
	if sw.NumPorts == 0 {
		return fmt.Errorf("local Egress requires a switch with ports")
	}
	for _, iface := range gateway.Interfaces {
		if iface.Name != link.Gateway {
			continue
		}
		if iface.Address == "" {
			return fmt.Errorf("local Egress receiver %s must be dedicated", iface.Name)
		}
		if int(iface.MTU) != link.MTU {
			return fmt.Errorf("local Egress receiver %s MTU %d differs from link MTU %d", iface.Name, iface.MTU, link.MTU)
		}
		local, err := netip.ParsePrefix(iface.Address)
		if err != nil {
			return fmt.Errorf("invalid local Egress receiver address: %w", err)
		}
		if sw.TransitAddr != nil && sw.TransitAddr.IP.String() == local.Addr().String() {
			return fmt.Errorf("local Egress receiver and sender share address %s", local.Addr())
		}
		if sw.TransitAddr != nil && sw.TransitNexthop.String() != local.Addr().String() {
			return fmt.Errorf("local Egress sender next hop must be the receiver address %s", local.Addr())
		}
		for _, a := range gateway.Attachments {
			if a.Interface == iface.Name && a.acceptsSwitch(sw, local.Addr()) {
				return nil
			}
		}
		return fmt.Errorf("local Egress receiver %s has no compatible attachment for the selected switch", iface.Name)
	}
	return fmt.Errorf("local Egress receiver %s missing from gateway interfaces", link.Gateway)
}

// Skip whole excluded blocks. Even a /0 takes a bounded number of
// steps, and adjacent invalid sources can straddle a range boundary.
func (a Attachment) allowsOtherSource(receiver netip.Addr) bool {
	if a.NextHop != "" {
		hop, err := ipv4(a.NextHop)
		return err == nil && hop != receiver && sourcesOverlap(a.Peer, []string{a.NextHop})
	}
	for _, source := range a.Peer {
		r, err := parseAddressRange(source)
		if err != nil {
			continue
		}
		last := numberAddress(r.last)
		for ip := numberAddress(r.first); ip.IsValid() && !last.Less(ip); {
			switch {
			case ip.IsLoopback():
				ip = netip.MustParseAddr("128.0.0.0")
			case ip.IsMulticast():
				ip = netip.MustParseAddr("240.0.0.0")
			case ip != receiver && unicastIPv4(ip):
				return true
			default:
				ip = ip.Next()
			}
		}
	}
	return len(a.Peer) == 0
}

func (a Attachment) acceptsSwitch(sw *vswitch.Config, receiver netip.Addr) bool {
	if a.Locator != sw.GeneveLocator.String() {
		return false
	}
	// With an unknown lease a direct return hop fixes the only possible
	// sender address. It must also satisfy this attachment's peer selector.
	if sw.TransitAddrAuto && !a.allowsOtherSource(receiver) {
		return false
	}
	if sw.TransitAddr != nil && !sw.TransitAddrAuto {
		sender := sw.TransitAddr.IP.String()
		if (a.NextHop != "" && a.NextHop != sender) || !sourcesOverlap(a.Peer, []string{sender}) {
			return false
		}
	}
	if sw.GeneveLocator == vswitch.GeneveLocatorTLV {
		tlv := sw.GeneveTLVLocator
		return tlv != nil && a.TLVClass == uint32(tlv.Class) && a.TLVType == uint32(tlv.Type)
	}
	// VNI and TLV use the standard port. A dedicated port locator with
	// no explicit ranges accepts every non-zero destination port.
	base := uint32(sw.GenevePortBase)
	last := vswitch.GeneveWirePort(sw.GeneveLocator, base, sw.NumPorts-1)
	if len(a.GenevePorts) == 0 {
		return last != 0 // a historical one-slot switch may send only to port zero
	}
	first := vswitch.GeneveWirePort(sw.GeneveLocator, base, 0)
	for _, p := range a.GenevePorts {
		if p.first <= last && first <= p.last {
			return true
		}
	}
	return false
}
