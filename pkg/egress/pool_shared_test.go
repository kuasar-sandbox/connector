package egress

import (
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func sharedPoolFixture() Config {
	c := validConfig()
	c.Interfaces = []Interface{{Name: "transit", SNATPorts: portSet{{40000, 40009}}, ExclusiveProtocols: []uint16{47}}}
	c.Attachments[0].GenevePorts = portSet{{51000, 51001}}
	c.Areas[0].Pools = []Pool{{Name: "public", Interface: "transit"}}
	return c
}
func TestSharedPoolAdmission(t *testing.T) {
	c := sharedPoolFixture()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(c, nil); err == nil {
		t.Fatal("unadmitted raw source reached native configuration")
	}
	for name, mutate := range map[string]func(*Config){
		"dedicated": func(c *Config) { c.Interfaces[0].Address = "192.0.2.1/24"; c.Interfaces[0].MTU = 1500 },
		"tunnel":    func(c *Config) { c.Attachments[0].GenevePorts = portSet{{40008, 40010}} },
		"fixed tunnel": func(c *Config) {
			c.Attachments[0].Locator = "vni"
			c.Attachments[0].GenevePorts = nil
			c.Interfaces[0].SNATPorts = portSet{{6081, 6081}}
		},
		"mixed addresses": func(c *Config) { c.Areas[0].Pools[0].Addresses = StringSet{"192.0.2.9"} },
		"mixed hop":       func(c *Config) { c.Areas[0].Pools[0].NextHop = "192.0.2.2" },
		"UDP takeover":    func(c *Config) { c.Interfaces[0].ExclusiveProtocols = []uint16{17} },
		"duplicate":       func(c *Config) { c.Interfaces[0].ExclusiveProtocols = []uint16{47, 47} },
	} {
		t.Run(name, func(t *testing.T) {
			c := sharedPoolFixture()
			mutate(&c)
			if c.Validate() == nil {
				t.Fatal("unexpected admission")
			}
		})
	}
	for _, input := range []string{`{"snat_ports":[]}`, `{"snat_ports":null}`, `{"snat_ports":0}`, `{"snat_ports":[65536]}`, `{"exclusive_protocols":[]}`, `{"exclusive_protocols":null}`} {
		var i Interface
		if Decode(strings.NewReader(input), &i) == nil {
			t.Errorf("accepted %s", input)
		}
	}
	for _, input := range []string{`{"next_hop":""}`, `{"addresses":[]}`, `{"addresses":null}`} {
		var p Pool
		if Decode(strings.NewReader(input), &p) == nil {
			t.Errorf("accepted %s", input)
		}
	}
}
func TestSharedPoolCannotAliasDrainingIP(t *testing.T) {
	c := validConfig()
	c.Interfaces = append(c.Interfaces, Interface{Name: "private", Address: "192.0.2.1/31", MTU: 65535})
	c.sharedPools = map[string]poolRuntime{"private": {}}
	if c.Validate() == nil {
		t.Fatal("dedicated address reused a borrowed IP")
	}
}
func TestPoolMTUCoversPolicyTablesAndECMP(t *testing.T) {
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, LinkIndex: 10, MTU: 1500},
		{Type: unix.RTN_UNICAST, LinkIndex: 11, MTU: 800},
		{Type: unix.RTN_UNICAST, Table: 123, MTU: 1300, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 10}, {LinkIndex: 12}}},
	}
	for _, entry := range []struct{ link, count, want int }{{9000, 3, 1300}, {1200, 3, 1200}, {9000, 2, 1500}, {9000, 0, 0}} {
		mtu, err := lowerBound(entry.link, 10, routes[:entry.count])
		if mtu != entry.want || (err != nil) != (entry.want == 0) {
			t.Fatalf("%+v: %d %v", entry, mtu, err)
		}
	}
}

func TestPoolNexthopMTU(t *testing.T) {
	hops := map[uint32]nextHop{1: {index: 10}, 2: {index: 11}, 3: {group: []uint32{1, 2}}, 4: {group: []uint32{2, 99}}}
	for _, test := range []struct {
		id   uint32
		want int
	}{{1, 1300}, {2, 1500}, {3, 1300}, {4, 1300}, {99, 1300}} {
		route := netlink.Route{Type: unix.RTN_UNICAST, MTU: 1300}
		resolveHop(&route, test.id, hops)
		direct := netlink.Route{Type: unix.RTN_UNICAST, LinkIndex: 10}
		got, err := lowerBound(1500, 10, []netlink.Route{direct, route})
		if err != nil || got != test.want {
			t.Errorf("nhid %d: got %d %v", test.id, got, err)
		}
		if test.id == 99 {
			if _, err := lowerBound(1500, 10, []netlink.Route{route}); err == nil {
				t.Fatal("unknown next hop alone confirmed a path")
			}
		}
	}
}
