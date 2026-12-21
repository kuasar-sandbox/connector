// SPDX-License-Identifier: Apache-2.0
package egress

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
)

func TestSharedJournalRequiresPrivateCompleteState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway.json")
	if err := RecoverShared(path); err == nil {
		t.Fatal("missing journal accepted")
	}
	owner := sharedIdentity{Namespace: 1, Main: uplink.Device{Name: "out0", Index: 1, MAC: "02:00:00:00:01:02"}, Address: netip.MustParsePrefix("192.0.2.2/30")}
	j := &sharedJournal{Version: 1, Name: "test", RuntimeDir: "/run/test", Owners: []sharedIdentity{owner}, path: path}
	if err := j.save(nil); err != nil {
		t.Fatal(err)
	}
	if err := RecoverShared(path); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if RecoverShared(link) == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if RecoverShared(path) == nil {
		t.Fatal("public file accepted")
	}
	for _, raw := range []string{`{}`, `{"Version":1,"Name":"test","RuntimeDir":"/run/test","Owners":[{}],"Bindings":[]}`, `{"Version":1,"Name":"test","RuntimeDir":"/run/test","Owners":[{"Namespace":1,"Main":{"Name":"out0","Index":1,"MAC":"02:00:00:00:01:02"},"Address":"192.0.2.2/30"}]}`} {
		if err := writeOutput(path, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		if RecoverShared(path) == nil {
			t.Fatalf("invalid state accepted: %s", raw)
		}
	}
}
