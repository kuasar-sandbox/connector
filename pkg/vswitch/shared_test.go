package vswitch

import (
	"bytes"
	"encoding/json"
	"net"
	"reflect"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
)

func TestSharedConfigAndPorts(t *testing.T) {
	c := Config{Name: "sw", SwitchNetNS: "sw", NumPorts: 2, MACAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, FloatingIPBase: net.ParseIP("100.100.96.0"), TransitDevMode: "shared", GenevePortBase: 65534}
	if c.ValidateReserved() == nil {
		t.Fatal("shared mode without a device")
	}
	c.TransitDev = "eth0"
	if err := c.ValidateReserved(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(transitPorts(&c), []uint16{65534, 65535}) {
		t.Fatal(transitPorts(&c))
	}
	for _, loc := range []GeneveLocator{GeneveLocatorVNI, GeneveLocatorTLV} {
		c.GeneveLocator = loc
		if !reflect.DeepEqual(transitPorts(&c), []uint16{6081}) {
			t.Fatal(transitPorts(&c))
		}
	}
	c.GeneveLocator = GeneveLocatorPort
	c.TransitDevMode = "other"
	if c.ValidateReserved() == nil {
		t.Fatal("unsupported transit mode")
	}
}

func TestSharedMetadataNeverMovesPrimary(t *testing.T) {
	m := &mockMetadataMap{}
	meta := &SwitchMetadata{SwitchNetNS: "sw", Shared: &uplink.Binding{Main: uplink.Device{Name: "primary"}, Host: uplink.Device{Name: "host"}, Filter: 44}}
	if err := SaveMetadata(m, meta); err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		TransitDev string `json:"transit_dev"`
	}
	if json.Unmarshal(bytes.TrimRight(m.data, "\x00"), &legacy) == nil {
		t.Fatal("legacy metadata view silently accepted shared transit")
	}
	got, err := LoadMetadata(m)
	if err != nil {
		t.Fatal(err)
	}
	if got.TransitDev != "" || got.TransitDevName() != "primary" || got.Shared.Filter != 44 {
		t.Fatalf("lost shared identity %+v", got)
	}
}
