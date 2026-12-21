// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEgressValidateReportsSharedInterfaces(t *testing.T) {
	validate := func(config, want string) {
		t.Helper()
		var out bytes.Buffer
		cmd := newEgressCommand()
		cmd.SetArgs([]string{"validate", "--config", config})
		cmd.SetOut(&out)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(out.String()); got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
	validate("../../dist/egress/gateway.yaml", `{"valid":true}`)
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(`name: local
interfaces:
- {name: tunnel}
- {name: outside, snat_ports: [40000-40063]}
attachments:
- {name: ingress, interface: tunnel, peer: 198.18.0.2, locator: vni}
areas:
- vni: 7
  pools:
  - {name: public, interface: outside, max_connections: 64}
  acl:
  - {destination: 192.0.2.1/32, protocol: any, action: allow}
  routes:
  - {destination: 0.0.0.0/0, pool: public}
`), 0600); err != nil {
		t.Fatal(err)
	}
	validate(path, `{"shared_interfaces":["outside","tunnel"],"valid":true}`)
}
