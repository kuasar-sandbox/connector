package vswitch

import "testing"

func TestManagedTransitLimit(t *testing.T) {
	for _, tc := range []struct {
		mtu, port int
		auto, ok  bool
	}{
		{9100, 1500, false, false},
		{9000, 1500, false, true},
		{8900, 1500, false, true},
		{1500, 1500, false, false},
		{0, 0, true, true},
		{0, 1500, true, true},
		{0, 8900, true, false},
		{0, 9000, false, false},
	} {
		cfg := Config{MTU: tc.port, TransitDevMTU: tc.mtu, TransitDevMTUAuto: tc.auto}
		if err := cfg.ValidateTransitLimit(9000); (err == nil) != tc.ok || cfg.TransitDevMTU != tc.mtu {
			t.Errorf("%+v: result %d, error %v", tc, cfg.TransitDevMTU, err)
		}
	}
}
