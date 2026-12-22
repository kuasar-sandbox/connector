package egress

import (
	"fmt"

	"github.com/kuasar-sandbox/connector/pkg/vswitch"
)

// LocalReceiver ties a managed Gateway to the switch that sends to it.
// Both configurations are loaded and validated before use. An independent
// Gateway has no such constraint and can remove its last attachment.
type LocalReceiver struct {
	Link   LinkConfig
	Switch *vswitch.Config
}

// Validate checks the actual candidate before preparation, startup or reload.
// Partial coverage is intentional. Require one possible match, keeping the
// source and port predicates of each attachment together.
func (r LocalReceiver) Validate(gateway *Config) error {
	link, sw := r.Link, r.Switch
	if err := checkSwitchConfig(link, sw); err != nil {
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
		for _, a := range gateway.Attachments {
			if a.Interface == iface.Name && a.acceptsSwitch(sw) {
				return nil
			}
		}
		return fmt.Errorf("local Egress receiver %s has no compatible attachment for the selected switch", iface.Name)
	}
	return fmt.Errorf("local Egress receiver %s missing from gateway interfaces", link.Gateway)
}

func (a Attachment) acceptsSwitch(sw *vswitch.Config) bool {
	if a.Locator != sw.GeneveLocator.String() {
		return false
	}
	if sw.TransitAddr != nil && !sw.TransitAddrAuto && !sourcesOverlap(a.Peer, []string{sw.TransitAddr.IP.String()}) {
		return false
	}
	if sw.GeneveLocator == vswitch.GeneveLocatorTLV {
		tlv := sw.GeneveTLVLocator
		return tlv != nil && a.TLVClass == uint32(tlv.Class) && a.TLVType == uint32(tlv.Type)
	}
	// VNI and TLV use the standard port. A dedicated port locator with
	// no explicit ranges accepts every non-zero destination port.
	if len(a.GenevePorts) == 0 {
		return true
	}
	base := uint32(sw.GenevePortBase)
	first := vswitch.GeneveWirePort(sw.GeneveLocator, base, 0)
	last := vswitch.GeneveWirePort(sw.GeneveLocator, base, sw.NumPorts-1)
	for _, p := range a.GenevePorts {
		if p.first <= last && first <= p.last {
			return true
		}
	}
	return false
}
