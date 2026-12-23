package vswitch

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
)

// --- ParseMgmtExtract ---

func TestParseMgmtExtractSingleIP(t *testing.T) {
	me, err := ParseMgmtExtract("myns:eth0:169.254.169.254")
	if err != nil {
		t.Fatalf("ParseMgmtExtract: %v", err)
	}
	if me.NetNS != "myns" {
		t.Errorf("NetNS = %q", me.NetNS)
	}
	if me.Dev != "eth0" {
		t.Errorf("Dev = %q", me.Dev)
	}
	if len(me.ServiceRoutes) != 1 {
		t.Fatalf("ServiceRoutes len = %d, want 1", len(me.ServiceRoutes))
	}
	if me.ServiceRoutes[0].IP.String() != "169.254.169.254" {
		t.Errorf("IP = %s", me.ServiceRoutes[0].IP)
	}
	ones, _ := me.ServiceRoutes[0].Mask.Size()
	if ones != 32 {
		t.Errorf("mask = /%d, want /32", ones)
	}
}

func TestParseMgmtExtractCIDR(t *testing.T) {
	me, err := ParseMgmtExtract("ns:dev:10.0.0.0/24")
	if err != nil {
		t.Fatalf("ParseMgmtExtract: %v", err)
	}
	if len(me.ServiceRoutes) != 1 {
		t.Fatalf("ServiceRoutes len = %d", len(me.ServiceRoutes))
	}
	ones, _ := me.ServiceRoutes[0].Mask.Size()
	if ones != 24 {
		t.Errorf("mask = /%d, want /24", ones)
	}
}

func TestParseMgmtExtractMultipleRoutes(t *testing.T) {
	me, err := ParseMgmtExtract("ns:dev:169.254.169.254,169.254.1.0/24,10.0.0.1")
	if err != nil {
		t.Fatalf("ParseMgmtExtract: %v", err)
	}
	if len(me.ServiceRoutes) != 3 {
		t.Errorf("ServiceRoutes len = %d, want 3", len(me.ServiceRoutes))
	}
}

func TestParseMgmtExtractInvalidFormat(t *testing.T) {
	cases := []string{
		"",
		"onlyonepart",
		"two:parts",
		"ns::route", // empty dev
		"ns:dev:",   // empty routes
		"::route",   // both netns and dev empty
		":dev:",     // empty netns ok but empty routes not
	}
	for _, s := range cases {
		_, err := ParseMgmtExtract(s)
		if err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
}

// TestParseMgmtExtractEmptyNetNS verifies that an empty <netns> field is
// accepted and signals "use the caller netns" (host-netns mode).
func TestParseMgmtExtractEmptyNetNS(t *testing.T) {
	me, err := ParseMgmtExtract(":eth0:169.254.169.254")
	if err != nil {
		t.Fatalf("ParseMgmtExtract: %v", err)
	}
	if me.NetNS != "" {
		t.Errorf("NetNS = %q, want \"\"", me.NetNS)
	}
	if !me.IsCallerNetNS() {
		t.Error("IsCallerNetNS() = false, want true")
	}
	if me.Dev != "eth0" {
		t.Errorf("Dev = %q, want eth0", me.Dev)
	}
	if len(me.ServiceRoutes) != 1 {
		t.Fatalf("ServiceRoutes len = %d, want 1", len(me.ServiceRoutes))
	}
}

// TestParseMgmtExtractNamedNetNSIsCaller verifies that a named netns
// (non-empty) does NOT report as caller netns.
func TestParseMgmtExtractNamedNetNSIsCaller(t *testing.T) {
	me, err := ParseMgmtExtract("mgmt_ns:eth0:1.2.3.4")
	if err != nil {
		t.Fatalf("ParseMgmtExtract: %v", err)
	}
	if me.IsCallerNetNS() {
		t.Error("IsCallerNetNS() = true for named netns, want false")
	}
}

func TestParseMgmtExtractInvalidRoute(t *testing.T) {
	_, err := ParseMgmtExtract("ns:dev:not-an-ip")
	if err == nil {
		t.Fatal("expected error for invalid IP")
	}
}

func TestParseMgmtExtractInvalidCIDR(t *testing.T) {
	_, err := ParseMgmtExtract("ns:dev:10.0.0.0/99")
	if err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestParseMgmtExtractWithEmptyRoutes(t *testing.T) {
	// Routes with extra commas/spaces should be handled gracefully
	me, err := ParseMgmtExtract("ns:dev:10.0.0.1, ,10.0.0.2")
	if err != nil {
		t.Fatalf("ParseMgmtExtract: %v", err)
	}
	if len(me.ServiceRoutes) != 2 {
		t.Errorf("ServiceRoutes len = %d, want 2", len(me.ServiceRoutes))
	}
}

// --- ParseTransitDevAddr ---

func TestParseTransitDevAddr(t *testing.T) {
	addr, gw, err := ParseTransitDevAddr("192.168.1.10/24:192.168.1.1")
	if err != nil {
		t.Fatalf("ParseTransitDevAddr: %v", err)
	}
	if addr.IP.String() != "192.168.1.10" {
		t.Errorf("IP = %s, want 192.168.1.10", addr.IP)
	}
	ones, _ := addr.Mask.Size()
	if ones != 24 {
		t.Errorf("mask = /%d, want /24", ones)
	}
	if gw.String() != "192.168.1.1" {
		t.Errorf("nexthop = %s", gw)
	}
}

func TestParseTransitDevAddrInvalidFormat(t *testing.T) {
	_, _, err := ParseTransitDevAddr("no-colon")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestParseTransitDevAddrInvalidAddr(t *testing.T) {
	_, _, err := ParseTransitDevAddr("not-cidr:10.0.0.1")
	if err == nil {
		t.Fatal("expected error for invalid address")
	}
}

func TestParseTransitDevAddrInvalidNexthop(t *testing.T) {
	_, _, err := ParseTransitDevAddr("10.0.0.1/24:bad-gw")
	if err == nil {
		t.Fatal("expected error for invalid nexthop")
	}
}

// --- Config.Validate ---

func validConfig() *Config {
	return &Config{
		Name:           "sw0",
		SwitchNetNS:    "switch_ns",
		PortNetNS:      "port_ns",
		NumPorts:       256,
		MACAddr:        net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		FloatingIPBase: net.ParseIP("100.100.96.0"),
	}
}

func TestManagementDeviceName(t *testing.T) {
	cfg := validConfig()
	me, err := ParseMgmtExtract(":mgmt-1234567890:169.254.169.254")
	if err != nil {
		t.Fatal(err)
	}
	cfg.MgmtExtracts = []*MgmtExtract{me}
	if err := cfg.ValidateReserved(); err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{"", ".", "..", "lo", "bad:name", "m%d", "mgmt-12345678901", "mgmt-12345678端", "a/b", "a b", "a\x00b"} {
		me.Dev = dev
		if cfg.Validate() == nil || cfg.ValidateReserved() == nil {
			t.Errorf("accepted %q", dev)
		}
	}
}

func TestNewManagedTransitAddress(t *testing.T) {
	cfg := validConfig()
	if err := cfg.validateNewTransitAddress(); err != nil {
		t.Fatal(err)
	}
	cfg.TransitDev = "eth1"
	cfg.TransitDevMode = "shared"
	if err := cfg.validateNewTransitAddress(); err != nil {
		t.Fatal(err)
	}
	cfg.TransitDevMode = "managed"
	for _, bad := range []string{"both", "next hop", "address", "mask", "unspecified", "IPv6"} {
		cfg.TransitAddr, cfg.TransitNexthop, _ = ParseTransitDevAddr("192.0.2.1/24:192.0.2.2")
		switch bad {
		case "both":
			cfg.TransitAddr, cfg.TransitNexthop = nil, nil
		case "next hop":
			cfg.TransitNexthop = nil
		case "address":
			cfg.TransitAddr = nil
		case "mask":
			cfg.TransitAddr.Mask = nil
		case "unspecified":
			cfg.TransitNexthop = net.IPv4zero
		case "IPv6":
			cfg.TransitAddr.IP = net.IPv6loopback
		}
		if _, err := ReleasePortsForReplacement(cfg, "", nil); err == nil || !strings.Contains(err.Error(), "transit_dev_addr") {
			t.Errorf("invalid %s passed replacement preflight: %v", bad, err)
		}
	}
}

func TestManagedMetadataBudget(t *testing.T) {
	cfg := validConfig()
	me, err := ParseMgmtExtract(":mg0:169.254.169.254")
	if err != nil {
		t.Fatal(err)
	}
	cfg.MgmtExtracts = []*MgmtExtract{me}
	cfg.TransitDev = "tx0"
	for i := 0; i < 128; i++ {
		svc, err := ParseMgmtService(fmt.Sprintf("169.254.169.254:%d:192.0.2.1:%d", 10000+i, 20000+i))
		if err != nil {
			t.Fatal(err)
		}
		cfg.MgmtServices = append(cfg.MgmtServices, svc)
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		if len(cfg.MgmtServices) == 93 {
			// The static deployment fits even though a worst-case DHCP lease might not.
			static := *cfg
			static.TransitAddr, static.TransitNexthop, _ = ParseTransitDevAddr("192.0.2.1/24:192.0.2.2")
			if err := static.ValidateReserved(); err != nil {
				t.Fatalf("93-service static deployment: %v", err)
			}
		}
		cfg.TransitAddrAuto = true
		if err := cfg.ValidateReserved(); err != nil {
			if !strings.Contains(err.Error(), "metadata too large") || i < 92 {
				t.Fatalf("unexpected rejection at %d: %v", i, err)
			}
			cfg.TransitAddrAuto = false
			cfg.SwitchNetNS = strings.Repeat("x", 128)
			if cfg.Validate() == nil {
				t.Fatal("ignored encoded namespace size")
			}
			return
		}
		cfg.TransitAddrAuto = false
	}
	t.Fatal("ignored management metadata size")
}

func TestManagementIPv4Routes(t *testing.T) {
	for _, input := range []string{"2001:db8::1", "2001:db8::/64", "192.0.2.1,2001:db8::/64", "::ffff:192.0.2.1/128"} {
		if _, err := ParseMgmtExtract(":mg0:" + input); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	for _, route := range []*net.IPNet{nil, {IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(32, 32)}, {IP: net.IPv4(192, 0, 2, 1), Mask: net.CIDRMask(128, 128)}, {IP: net.IPv4zero, Mask: net.IPMask{255, 0, 255, 0}}} {
		cfg := validConfig()
		cfg.MgmtExtracts = []*MgmtExtract{{Dev: "mg0", ServiceRoutes: []*net.IPNet{route}}}
		if cfg.Validate() == nil || cfg.ValidateReserved() == nil {
			t.Errorf("accepted SDK route %v", route)
		}
	}
	cfg := validConfig()
	m, err := ParseMgmtExtract(":mg0:0.0.0.0/0,192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	cfg.MgmtExtracts = []*MgmtExtract{m}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMgmtRouteCapacity(t *testing.T) {
	for _, tc := range []struct {
		extracts []string
		last     string
		ok       bool
	}{
		{[]string{":mg0:192.0.2.1,192.0.2.2,192.0.2.3"}, "192.0.2.3", true},
		{[]string{":mg0:192.0.2.1,192.0.2.2", ":mg1:192.0.2.3"}, "192.0.2.3", true},
		{[]string{":mg0:192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4"}, "192.0.2.4", false},
		{[]string{":mg0:192.0.2.1,192.0.2.2", ":mg1:192.0.2.3,192.0.2.4"}, "192.0.2.4", false},
	} {
		cfg := validConfig()
		cfg.TransitDevMode, cfg.TransitDev = "shared", "pub0"
		for _, spec := range tc.extracts {
			item, err := ParseMgmtExtract(spec)
			if err != nil {
				t.Fatal(err)
			}
			cfg.MgmtExtracts = append(cfg.MgmtExtracts, item)
		}
		cfg.MgmtServices = []*MgmtService{{VIP: net.ParseIP(tc.last), VPort: 80, TargetIP: net.ParseIP("10.1.0.2"), TargetPort: 8080}}
		for _, validate := range []func() error{cfg.Validate, cfg.ValidateReserved} {
			if err := validate(); (err == nil) != tc.ok {
				t.Errorf("routes %v: %v, want accepted %v", tc.extracts, err, tc.ok)
			}
		}
	}
}

func TestValidateSuccess(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateEmptyName(t *testing.T) {
	c := validConfig()
	c.Name = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateEmptySwitchNetNS(t *testing.T) {
	c := validConfig()
	c.SwitchNetNS = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateEmptyPortNetNS(t *testing.T) {
	c := validConfig()
	c.PortNetNS = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

// TestValidateReservedAllowsEmptyPortNetNS verifies that the reserved-only
// validation path does NOT require port-netns. (StartReserved doesn't auto-
// provision, so the port-netns won't be touched until a later `provision`.)
func TestValidateReservedAllowsEmptyPortNetNS(t *testing.T) {
	c := validConfig()
	c.PortNetNS = ""
	if err := c.ValidateReserved(); err != nil {
		t.Fatalf("ValidateReserved with empty PortNetNS should pass, got: %v", err)
	}
}

// TestValidateReservedStillEnforcesBase verifies that ValidateReserved still
// catches the non-port-netns errors (name, switch-netns, ports, mac, etc.).
func TestValidateReservedStillEnforcesBase(t *testing.T) {
	c := validConfig()
	c.PortNetNS = "" // would have failed Validate(); allowed by ValidateReserved
	c.Name = ""      // but Name still required
	if err := c.ValidateReserved(); err == nil {
		t.Fatal("expected error for empty Name even in reserved path")
	}
}

func TestValidateZeroPorts(t *testing.T) {
	c := validConfig()
	c.NumPorts = 0
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateExceedMaxPorts(t *testing.T) {
	c := validConfig()
	c.NumPorts = MaxPorts + 1
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateMaxPorts(t *testing.T) {
	c := validConfig()
	c.NumPorts = MaxPorts
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateInvalidMAC(t *testing.T) {
	c := validConfig()
	c.MACAddr = net.HardwareAddr{0x01, 0x02} // too short
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateNilFloatingIP(t *testing.T) {
	c := validConfig()
	c.FloatingIPBase = nil
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateTooManyMgmtExtracts(t *testing.T) {
	c := validConfig()
	for i := 0; i <= int(MaxMgmtCIDRPerSlot); i++ {
		c.MgmtExtracts = append(c.MgmtExtracts, &MgmtExtract{})
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateMTUZero(t *testing.T) {
	c := validConfig()
	c.MTU = 0
	if err := c.Validate(); err != nil {
		t.Fatalf("MTU=0 should be valid: %v", err)
	}
}

func TestValidateMTUPositive(t *testing.T) {
	c := validConfig()
	c.MTU = 1500
	if err := c.Validate(); err != nil {
		t.Fatalf("MTU=1500 should be valid: %v", err)
	}
}

func TestValidateMTUNegative(t *testing.T) {
	c := validConfig()
	c.MTU = -1
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for negative MTU")
	}
}

func TestValidateMTUTooLarge(t *testing.T) {
	c := validConfig()
	c.MTU = 65536
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for MTU > 65535")
	}
}

func TestValidateMTUMaxValid(t *testing.T) {
	c := validConfig()
	c.MTU = 65535
	if err := c.Validate(); err != nil {
		t.Fatalf("MTU=65535 should be valid: %v", err)
	}
}

func TestValidateGeneveDefaults(t *testing.T) {
	c := validConfig()
	if c.GeneveLocator != GeneveLocatorPort || c.GenevePortBase != 0 {
		t.Fatalf("unexpected pre-validation defaults: locator=%s base=%d", c.GeneveLocator, c.GenevePortBase)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.GeneveLocator != GeneveLocatorPort || c.GenevePortBase != DefaultGenevePortBase {
		t.Fatalf("defaults: locator=%s base=%d", c.GeneveLocator, c.GenevePortBase)
	}
}

func TestValidateGenevePortOverflow(t *testing.T) {
	c := validConfig()
	c.NumPorts = 2
	c.GenevePortBase = 65535
	if err := c.Validate(); err == nil {
		t.Fatal("expected GENEVE port range overflow")
	}
}

func TestValidateGeneveLocatorRules(t *testing.T) {
	tlv := &GeneveTLVLocator{Class: 0x0102, Type: 0x81}
	tests := []struct {
		name    string
		locator GeneveLocator
		tlv     *GeneveTLVLocator
		base    uint16
		wantErr bool
	}{
		{name: "vni", locator: GeneveLocatorVNI},
		{name: "tlv", locator: GeneveLocatorTLV, tlv: tlv},
		{name: "unknown", locator: GeneveLocator(99), wantErr: true},
		{name: "tlv missing locator", locator: GeneveLocatorTLV, wantErr: true},
		{name: "port with tlv locator", locator: GeneveLocatorPort, tlv: tlv, wantErr: true},
		{name: "vni with tlv locator", locator: GeneveLocatorVNI, tlv: tlv, wantErr: true},
		{name: "vni with custom base", locator: GeneveLocatorVNI, base: 50001, wantErr: true},
		{name: "tlv with custom base", locator: GeneveLocatorTLV, tlv: tlv, base: 50001, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validConfig()
			c.GeneveLocator = tt.locator
			c.GeneveTLVLocator = tt.tlv
			c.GenevePortBase = tt.base
			err := c.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestFileConfigGeneveDefaultsAndTLVJSON(t *testing.T) {
	base := FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
	}
	cfg, err := base.ToConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GeneveLocator != GeneveLocatorPort || cfg.GenevePortBase != DefaultGenevePortBase {
		t.Fatalf("file defaults: locator=%s base=%d", cfg.GeneveLocator, cfg.GenevePortBase)
	}

	var fc FileConfig
	if err := json.Unmarshal([]byte(`{
		"switch_name":"sw0","switch_netns":"ns1","port_netns":"ns2",
		"num_ports":1,"mac_addr":"02:00:00:00:00:01","floating_ip_base":"10.0.0.0",
		"geneve_locator":"tlv","geneve_tlv_locator":"0102:81"
	}`), &fc); err != nil {
		t.Fatal(err)
	}
	cfg, err = fc.ToConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.GeneveLocator != GeneveLocatorTLV || cfg.GeneveTLVLocator == nil || cfg.GeneveTLVLocator.String() != "0102:81" {
		t.Fatalf("TLV JSON config = %#v", cfg)
	}
}

// --- Encap overhead constants ---

func TestGeneveOverheadConstants(t *testing.T) {
	if GeneveIPOverhead != 50 {
		t.Errorf("GeneveIPOverhead = %d, want 50", GeneveIPOverhead)
	}
	if GeneveEthOverhead != 64 {
		t.Errorf("GeneveEthOverhead = %d, want 64", GeneveEthOverhead)
	}
	if GeneveEthOverhead != GeneveIPOverhead+14 {
		t.Errorf("GeneveEthOverhead should be GeneveIPOverhead + 14 (inner ETH)")
	}
}

// --- Device name helpers ---

func TestPortDeviceName(t *testing.T) {
	c := &Config{Name: "sw0"}
	if got := c.PortDeviceName(0); got != "sw0-p1" {
		t.Errorf("PortDeviceName(0) = %q", got)
	}
	if got := c.PortDeviceName(9); got != "sw0-p10" {
		t.Errorf("PortDeviceName(9) = %q", got)
	}
}

func TestPeerDeviceName(t *testing.T) {
	c := &Config{Name: "sw0"}
	if got := c.PeerDeviceName(0); got != "sw0-n1" {
		t.Errorf("PeerDeviceName(0) = %q", got)
	}
}

func TestMgmtDeviceName(t *testing.T) {
	c := &Config{Name: "sw0"}
	if got := c.MgmtDeviceName(0); got != "sw0-m0" {
		t.Errorf("MgmtDeviceName(0) = %q", got)
	}
	if got := c.MgmtDeviceName(2); got != "sw0-m2" {
		t.Errorf("MgmtDeviceName(2) = %q", got)
	}
}

// --- FileConfig / LoadConfigFile ---

func TestLoadConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	content := `{
		"switch_name": "sw0",
		"switch_netns": "sandbox_switch",
		"port_netns": "sandbox_port",
		"num_ports": 128,
		"mac_addr": "02:00:00:00:00:01",
		"floating_ip_base": "100.100.96.0",
		"mgmt_extracts": ["sandbox_mgmt:eth0:169.254.169.254"],
		"transit_dev": "eth1",
		"transit_dev_addr": "auto",
		"transit_dev_mtu": "9000"
	}`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}

	if cfg.Name != "sw0" {
		t.Errorf("Name = %q, want sw0", cfg.Name)
	}
	if cfg.SwitchNetNS != "sandbox_switch" {
		t.Errorf("SwitchNetNS = %q", cfg.SwitchNetNS)
	}
	if cfg.NumPorts != 128 {
		t.Errorf("NumPorts = %d, want 128", cfg.NumPorts)
	}
	if len(cfg.MgmtExtracts) != 1 {
		t.Errorf("MgmtExtracts len = %d, want 1", len(cfg.MgmtExtracts))
	}
	if cfg.TransitDev != "eth1" {
		t.Errorf("TransitDev = %q", cfg.TransitDev)
	}
	if !cfg.TransitAddrAuto {
		t.Error("TransitAddrAuto should be true")
	}
	if cfg.TransitDevMTU != 9000 {
		t.Errorf("TransitDevMTU = %d, want 9000", cfg.TransitDevMTU)
	}
}

func TestLoadConfigFileNotFound(t *testing.T) {
	_, err := LoadConfigFile("/nonexistent/config.json")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadConfigFileInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	os.WriteFile(path, []byte("{invalid"), 0644)

	_, err := LoadConfigFile(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestLoadConfigFileInvalidMAC(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	content := `{
		"switch_name": "sw0",
		"switch_netns": "ns1",
		"port_netns": "ns2",
		"num_ports": 1,
		"mac_addr": "invalid",
		"floating_ip_base": "10.0.0.0"
	}`
	os.WriteFile(path, []byte(content), 0644)

	_, err := LoadConfigFile(path)
	if err == nil {
		t.Fatal("expected error for invalid MAC")
	}
}

func TestLoadConfigFileInvalidIP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	content := `{
		"switch_name": "sw0",
		"switch_netns": "ns1",
		"port_netns": "ns2",
		"num_ports": 1,
		"mac_addr": "02:00:00:00:00:01",
		"floating_ip_base": "not-an-ip"
	}`
	os.WriteFile(path, []byte(content), 0644)

	_, err := LoadConfigFile(path)
	if err == nil {
		t.Fatal("expected error for invalid IP")
	}
}

func TestFileConfigToConfigWithTransitDevAddr(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		TransitDev:     "eth1",
		TransitDevAddr: "192.168.1.1/24:192.168.1.254",
	}
	cfg, err := fc.ToConfig()
	if err != nil {
		t.Fatalf("ToConfig: %v", err)
	}
	if cfg.TransitAddr == nil {
		t.Fatal("TransitAddr should not be nil")
	}
	if cfg.TransitNexthop.String() != "192.168.1.254" {
		t.Errorf("TransitNexthop = %s", cfg.TransitNexthop)
	}
}

func TestFileConfigToConfigInvalidTransitDevAddr(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		TransitDevAddr: "bad",
	}
	_, err := fc.ToConfig()
	if err == nil {
		t.Fatal("expected error for invalid transit_dev_addr")
	}
}

func TestFileConfigToConfigInvalidTransitDevMTU(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		TransitDevMTU:  "invalid",
	}
	_, err := fc.ToConfig()
	if err == nil {
		t.Fatal("expected error for invalid transit_dev_mtu")
	}
}

func TestFileConfigToConfigZeroTransitDevMTU(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		TransitDevMTU:  "0", // Zero MTU should be rejected
	}
	_, err := fc.ToConfig()
	if err == nil {
		t.Fatal("expected error for zero transit_dev_mtu")
	}
}

func TestFileConfigToConfigTransitDevMTUAuto(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		TransitDevMTU:  "auto",
	}
	cfg, err := fc.ToConfig()
	if err != nil {
		t.Fatalf("ToConfig: %v", err)
	}
	if !cfg.TransitDevMTUAuto {
		t.Error("TransitDevMTUAuto should be true")
	}
}

func TestFileConfigToConfigTransitDevMTUNumeric(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		TransitDevMTU:  "9000",
	}
	cfg, err := fc.ToConfig()
	if err != nil {
		t.Fatalf("ToConfig: %v", err)
	}
	if cfg.TransitDevMTU != 9000 {
		t.Errorf("TransitDevMTU = %d, want 9000", cfg.TransitDevMTU)
	}
}

func TestFileConfigToConfigTransitAddrAuto(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		TransitDevAddr: "auto",
	}
	cfg, err := fc.ToConfig()
	if err != nil {
		t.Fatalf("ToConfig: %v", err)
	}
	if !cfg.TransitAddrAuto {
		t.Error("TransitAddrAuto should be true")
	}
}

func TestFileConfigToConfigPortMACPerPort(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		PortMACAddr:    "per-port",
	}
	cfg, err := fc.ToConfig()
	if err != nil {
		t.Fatalf("ToConfig: %v", err)
	}
	// per-port mode uses all zeros MAC
	if !IsZeroMAC(cfg.PortMAC) {
		t.Error("PortMAC should be zero for per-port mode")
	}
}

func TestFileConfigToConfigPortMACCustom(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		PortMACAddr:    "02:00:00:11:22:33",
	}
	cfg, err := fc.ToConfig()
	if err != nil {
		t.Fatalf("ToConfig: %v", err)
	}
	if cfg.PortMAC.String() != "02:00:00:11:22:33" {
		t.Errorf("PortMAC = %s, want 02:00:00:11:22:33", cfg.PortMAC)
	}
}

func TestFileConfigToConfigPortMACInvalid(t *testing.T) {
	fc := &FileConfig{
		SwitchName:     "sw0",
		SwitchNetNS:    "ns1",
		PortNetNS:      "ns2",
		NumPorts:       1,
		MACAddr:        "02:00:00:00:00:01",
		FloatingIPBase: "10.0.0.0",
		PortMACAddr:    "invalid-mac",
	}
	_, err := fc.ToConfig()
	if err == nil {
		t.Fatal("expected error for invalid port_mac_addr")
	}
}

func TestRejectUnknownPortModeBeforeMutation(t *testing.T) {
	cfg := validConfig()
	cfg.PortMAC = net.HardwareAddr{2, 3}
	if cfg.Validate() == nil {
		t.Fatal("accepted truncated port MAC")
	}
	cfg.PortMAC = nil
	cfg.DefaultMode = PortKind(99)
	if cfg.Validate() == nil || cfg.ValidateReserved() == nil {
		t.Fatal("accepted unknown port mode")
	}
	_, err := ProvisionPorts(cfg.Name, ProvisionOptions{Mode: cfg.DefaultMode})
	if err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("provision mode: %v", err)
	}
}

func TestSharedMetadataBudget(t *testing.T) {
	cfg := validConfig()
	cfg.TransitDevMode, cfg.TransitDev, cfg.TransitAddrAuto = "shared", "tx0", true
	me, err := ParseMgmtExtract(":mg0:169.254.169.254")
	if err != nil {
		t.Fatal(err)
	}
	cfg.MgmtExtracts = []*MgmtExtract{me}
	for i := 0; i < 98; i++ {
		svc, err := ParseMgmtService(fmt.Sprintf("169.254.169.254:%d:192.0.2.1:%d", 10000+i, 20000+i))
		if err != nil {
			t.Fatal(err)
		}
		cfg.MgmtServices = append(cfg.MgmtServices, svc)
	}
	for _, validate := range []func() error{cfg.Validate, cfg.ValidateReserved} {
		if err := validate(); err == nil || !strings.Contains(err.Error(), "metadata too large") {
			t.Fatalf("fixed fields: %v", err)
		}
	}
	cfg.MgmtServices = cfg.MgmtServices[:85]
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	b := &uplink.Binding{Activating: true, Host: uplink.Device{Name: "ch0123456789", MAC: "02:03:04:05:06:07"}}
	if err := cfg.validatePlannedMetadata(b); err == nil || !strings.Contains(err.Error(), "metadata too large") {
		t.Fatalf("planned binding: %v", err)
	}
	cfg.MgmtServices = nil
	if err := cfg.validatePlannedMetadata(b); err != nil {
		t.Fatal(err)
	}
	if b.Host.Index != 0 || b.Tap.Name != "" || b.Filter != 0 {
		t.Fatal("budget mutated binding")
	}
}
