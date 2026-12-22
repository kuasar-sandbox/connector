package egress

import (
	"net"
	"net/netip"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/vswitch"
)

func TestLocalReceiver(t *testing.T) {
	port := Attachment{Interface: "rx", Locator: "port"}
	fixed := &net.IPNet{IP: net.ParseIP("198.18.0.2"), Mask: net.CIDRMask(24, 32)}
	rule := func(peer string, first, last uint16) Attachment {
		a := port
		if peer != "" {
			a.Peer = StringSet{peer}
		}
		a.GenevePorts = portSet{{first, last}}
		return a
	}
	last := rule("198.18.0.0/24", 50007, 50100)
	other := rule("198.18.0.3/32", 50000, 50007)
	miss := rule("198.18.0.2", 6081, 6081)
	vni := Attachment{Interface: "rx", Locator: "vni"}
	tlv := Attachment{Interface: "rx", Locator: "tlv", TLVClass: 123, TLVType: 0x81}
	for _, tc := range []struct {
		name        string
		source      *net.IPNet
		mode        vswitch.GeneveLocator
		attachments []Attachment
		ok          bool
	}{
		{"none", fixed, 0, nil, false},
		{"all", fixed, 0, []Attachment{port}, true},
		{"first", fixed, 0, []Attachment{rule("", 50000, 50000)}, true},
		{"last", fixed, 0, []Attachment{last}, true},
		{"after", fixed, 0, []Attachment{rule("", 50008, 51000)}, false},
		{"before", fixed, 0, []Attachment{rule("", 1, 49999)}, false},
		{"standard-only", fixed, 0, []Attachment{miss}, false},
		{"wrong-peer", fixed, 0, []Attachment{other}, false},
		{"different-rules", fixed, 0, []Attachment{other, miss}, false},
		{"second-rule", fixed, 0, []Attachment{miss, last}, true},
		{"unknown-source", nil, 0, []Attachment{other}, true},
		{"unknown-source-wrong-port", nil, 0, []Attachment{miss}, false},
		{"vni", fixed, vswitch.GeneveLocatorVNI, []Attachment{vni}, true},
		{"vni-wrong-decoder", fixed, vswitch.GeneveLocatorVNI, []Attachment{miss}, false},
		{"tlv", fixed, vswitch.GeneveLocatorTLV, []Attachment{tlv}, true},
		{"wrong-option", fixed, vswitch.GeneveLocatorTLV, []Attachment{{Interface: "rx", Locator: "tlv", TLVClass: 123, TLVType: 1}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := LocalReceiver{Link: LinkConfig{Gateway: "rx", MTU: 9000}, Switch: &vswitch.Config{NumPorts: 8, TransitAddr: tc.source, TransitAddrAuto: tc.source == nil, TransitNexthop: net.ParseIP("198.18.0.1"), GeneveLocator: tc.mode, GenevePortBase: 50000}}
			if tc.mode == vswitch.GeneveLocatorTLV {
				r.Switch.GeneveTLVLocator = &vswitch.GeneveTLVLocator{Class: 123, Type: 0x81}
			}
			g := &Config{Interfaces: []Interface{{Name: "rx", Address: "198.18.0.1/24", MTU: 9000}}, Attachments: tc.attachments}
			if err := r.Validate(g); (err == nil) != tc.ok {
				t.Fatalf("receiver validation: %v, want accepted=%v", err, tc.ok)
			}
		})
	}
}

func TestRetainedPortZero(t *testing.T) {
	// Historical port-locator switches can start at zero. Even a
	// dedicated wildcard receiver accepts only ports 1 through 65535.
	sw := &vswitch.Config{GeneveLocator: vswitch.GeneveLocatorPort}
	for _, ports := range []portSet{nil, {{1, 1}}} {
		a := Attachment{Locator: "port", GenevePorts: ports}
		sw.NumPorts = 1
		if a.acceptsSwitch(sw, netip.Addr{}) {
			t.Errorf("port 0 matched %v", ports)
		}
		sw.NumPorts = 2
		if !a.acceptsSwitch(sw, netip.Addr{}) {
			t.Errorf("port 1 did not match %v", ports)
		}
	}
}

func TestLocalReceiverSource(t *testing.T) {
	for _, tc := range []struct {
		address string
		ok      bool
	}{
		{"", false}, {"auto", true}, {"198.18.0.1/24:198.18.0.2", false},
		{"198.18.0.2/24:198.18.0.1", true}, {"0.0.0.0/24:198.18.0.1", false},
		{"198.18.0.2/24:198.18.0.2", false},
	} {
		sw := &vswitch.Config{NumPorts: 8, GenevePortBase: 50000, TransitAddrAuto: tc.address == "auto"}
		if tc.address != "" && !sw.TransitAddrAuto {
			var err error
			sw.TransitAddr, sw.TransitNexthop, err = vswitch.ParseTransitDevAddr(tc.address)
			if err != nil {
				t.Fatal(err)
			}
		}
		r := LocalReceiver{Link: LinkConfig{Gateway: "rx", MTU: 9000}, Switch: sw}
		for _, peers := range []StringSet{nil, {"198.18.0.0/24"}} {
			g := &Config{Interfaces: []Interface{{Name: "rx", Address: "198.18.0.1/24", MTU: 9000}}, Attachments: []Attachment{{Interface: "rx", Locator: "port", Peer: peers}}}
			if err := r.Validate(g); (err == nil) != tc.ok {
				t.Errorf("source %s, peer %v: %v", tc.address, peers, err)
			}
		}
	}
}

func TestLocalReceiverAutoPeer(t *testing.T) {
	sw := &vswitch.Config{NumPorts: 8, GenevePortBase: 50000, TransitAddrAuto: true}
	r := LocalReceiver{Link: LinkConfig{Gateway: "rx", MTU: 9000}, Switch: sw}
	bad := Attachment{Interface: "rx", Locator: "port", Peer: StringSet{"198.18.0.2"}, NextHop: "198.18.0.3"}
	g := &Config{Interfaces: []Interface{{Name: "rx", Address: "198.18.0.1/24", MTU: 9000}}, Attachments: []Attachment{bad}}
	if r.Validate(g) == nil {
		t.Error("no lease can meet both peer and next hop")
	}
	for _, p := range []StringSet{nil, {"198.18.0.3"}, {"198.18.0.0/24"}} {
		accepted := bad
		accepted.Peer = p
		g.Attachments = []Attachment{bad, accepted}
		if err := r.Validate(g); err != nil {
			t.Errorf("usable alternate %v: %v", p, err)
		}
	}
}

func TestLocalReceiverNextHop(t *testing.T) {
	for _, tc := range []struct {
		sender, reply string
		ok            bool
	}{
		{"198.18.0.1", "", true},
		{"198.18.0.1", "198.18.0.2", true},
		{"198.18.0.3", "198.18.0.2", false},
		{"198.18.0.1", "198.18.0.3", false},
		{"auto", "198.18.0.3", true},
	} {
		sw := &vswitch.Config{NumPorts: 8, GenevePortBase: 50000, TransitAddrAuto: tc.sender == "auto"}
		if !sw.TransitAddrAuto {
			var err error
			sw.TransitAddr, sw.TransitNexthop, err = vswitch.ParseTransitDevAddr("198.18.0.2/24:" + tc.sender)
			if err != nil {
				t.Fatal(err)
			}
		}
		r := LocalReceiver{Link: LinkConfig{Gateway: "rx", MTU: 9000}, Switch: sw}
		g := &Config{Interfaces: []Interface{{Name: "rx", Address: "198.18.0.1/24", MTU: 9000}},
			Attachments: []Attachment{{Interface: "rx", Locator: "port", NextHop: tc.reply}}}
		if err := r.Validate(g); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestLocalReceiverAutoNeedsDistinctSource(t *testing.T) {
	r := LocalReceiver{Link: LinkConfig{Gateway: "rx", MTU: 9000}, Switch: &vswitch.Config{NumPorts: 8, GenevePortBase: 50000, TransitAddrAuto: true}}
	g := &Config{Interfaces: []Interface{{Name: "rx", Address: "198.18.0.1/24", MTU: 9000}}}
	bad := Attachment{Interface: "rx", Locator: "port", Peer: StringSet{"198.18.0.1"}}
	for _, tc := range []struct {
		peers StringSet
		ok    bool
	}{
		{nil, true}, {StringSet{"198.18.0.1"}, false}, {StringSet{"198.18.0.1/32"}, false},
		{StringSet{"198.18.0.1-198.18.0.1"}, false},
		{StringSet{"127.0.0.0/8"}, false}, {StringSet{"224.0.0.0/4"}, false},
		{StringSet{"0.0.0.0"}, false}, {StringSet{"0.0.0.0/0"}, true},
		{StringSet{"198.18.0.1", "255.255.255.255"}, false},
		{StringSet{"127.0.0.1", "224.0.0.0/4"}, false},
		{StringSet{"127.0.0.0/8", "198.18.0.2"}, true}, {StringSet{"127.255.255.255-128.0.0.0"}, true},
		{StringSet{"223.255.255.255-239.255.255.255"}, true},
		{StringSet{"255.255.255.254/31"}, true},
		{StringSet{"126.255.255.255-127.0.0.0"}, true}, {StringSet{"239.255.255.255-240.0.0.0"}, true},
		{StringSet{"198.18.0.1", "198.18.0.3"}, true}, {StringSet{"198.18.0.0/24"}, true},
	} {
		alt := bad
		if len(tc.peers) > 0 {
			p, err := addressPrefixes(tc.peers)
			if err != nil {
				t.Fatal(err)
			}
			alt.Peer = p
		} else {
			alt.Peer = nil
		}
		g.Attachments = []Attachment{bad, alt}
		if err := r.Validate(g); (err == nil) != tc.ok {
			t.Errorf("peers %v: %v", tc.peers, err)
		}
	}
}
