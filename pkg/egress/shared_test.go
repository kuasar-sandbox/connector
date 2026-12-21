package egress

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSharedConfig(t *testing.T) {
	parse := func(iface, attach string) (*Config, error) {
		var c Config
		text := fmt.Sprintf("name: gw\ninterfaces: [{name: eth0%s}]\nattachments: [{name: workers, interface: eth0%s}]\n", iface, attach)
		if err := Decode(strings.NewReader(text), &c); err != nil {
			return nil, err
		}
		return &c, c.Validate()
	}
	c, err := parse("", ", geneve_ports: [1, '65534-65535', 65534]")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(genevePorts(c, "eth0"), []uint16{1, 65534, 65535}) {
		t.Fatal("failed to normalize Geneve ports")
	}
	for _, tc := range []struct{ iface, attach string }{
		{"", ""}, {"", ", locator: vni, geneve_ports: 6081"}, {"", ", geneve_ports: 0"}, {"", ", geneve_ports: []"}, {"", ", geneve_ports: null"}, {"", ", geneve_ports: 65536"}, {"", ", geneve_ports: '2-1'"}, {"", ", locator: tlv, next_hop: 192.0.2.2"},
		{", mtu: 1500", ", locator: vni"}, {", address: 198.18.0.1/24", ", locator: vni"}, {", address: null, mtu: null", ", locator: vni"},
	} {
		if _, err := parse(tc.iface, tc.attach); err == nil {
			t.Errorf("accepted ambiguous config %+v", tc)
		}
	}
	for _, mode := range []string{"tlv", "vni"} {
		c, err := parse("", ", locator: "+mode)
		if err != nil || !reflect.DeepEqual(genevePorts(c, "eth0"), []uint16{6081}) {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	if _, err := parse(", address: 192.0.2.1/24, mtu: 1500", ""); err != nil {
		t.Fatalf("legacy dedicated ingress: %v", err)
	}
}

func TestSharedPeerIntersections(t *testing.T) {
	c := Config{Name: "g", Interfaces: []Interface{{Name: "e"}}, Attachments: []Attachment{
		{Name: "a", Interface: "e", GenevePorts: portSet{{61000, 61000}}},
		{Name: "b", Interface: "e", Peer: StringSet{"198.18.1.2"}, GenevePorts: portSet{{61001, 61001}}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := genevePorts(&c, "e"); !reflect.DeepEqual(got, []uint16{61000, 61001}) {
		t.Fatal(got)
	}
	c.Attachments[1].GenevePorts = nil
	c.Attachments[1].Locator = "tlv"
	if c.Validate() == nil {
		t.Fatal("allowed ambiguous access identity")
	}
}
