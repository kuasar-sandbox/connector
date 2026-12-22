//go:build integration

// SPDX-License-Identifier: Apache-2.0
package egress

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLocalLinkSharedJournalPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	alias := bindLinkDirectory(t, root, t.TempDir())
	c := &Config{RuntimeDir: root}
	for _, dir := range []string{root, alias} {
		for _, name := range []string{"owner.lock", "status.json", "shared.json", "pid", "startup.conf", "status.json/inner"} {
			path := filepath.Join(dir, name)
			for _, op := range []func(*Config, string) error{PrepareShared, CheckShared} {
				if err := op(c, path); err == nil || !strings.Contains(err.Error(), "conflicts") {
					t.Fatalf("accepted or checked too late %s: %v", path, err)
				}
			}
		}
		if err := checkJournalPath(c, filepath.Join(dir, "status.json-sibling")); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("validation created resources: %v %v", entries, err)
	}
	future := filepath.Join(root, "future")
	c.RuntimeDir = filepath.Join(future, "runtime")
	if err := PrepareShared(c, future); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("journal blocks runtime: %v", err)
	}
}

func TestLocalLinkSharedGatewayRecovery(t *testing.T) {
	c := testLink(t, "jr")
	borrowedNamespaces(t, c)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "owner.json")
	conf := &Config{Name: "original", RuntimeDir: c.GatewayRuntimeDir, Interfaces: []Interface{{Name: "out0"}}, Areas: []Area{{Pools: []Pool{{Name: "outside", Interface: "out0"}}}}}
	create := func() error {
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "out0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 1, 2}}}
		if err := netlink.LinkAdd(link); err != nil {
			return err
		}
		ip, err := netlink.ParseAddr("192.0.2.2/30")
		if err != nil {
			return err
		}
		if err = netlink.AddrAdd(link, ip); err != nil {
			return err
		}
		return netlink.LinkSetUp(link)
	}
	if err := inNamespace(c.GatewayNS, func() error {
		if err := create(); err != nil {
			return err
		}
		if err := privateDirectory(conf.RuntimeDir); err != nil {
			return err
		}
		if err := testStandaloneInterruption(conf); err != nil {
			return err
		}
		if err := PrepareShared(conf, path); err != nil {
			return err
		}
		j, err := loadJournal(path)
		if err != nil {
			return err
		}
		// Preserve both journal snapshots around LinkAdd. Only a complete
		// pair identity allows recovery to remove a device.
		pending, err := uplink.Inspect("out0", nil)
		if err != nil {
			return err
		}
		pending.Pool = true
		var snapshots [][]byte
		if err = pending.CreateGatewayPair(func() error {
			if err := j.save([]*uplink.Binding{pending}); err != nil {
				return err
			}
			raw, err := os.ReadFile(path)
			snapshots = append(snapshots, raw)
			return err
		}); err != nil {
			return err
		}
		if len(snapshots) != 2 {
			return errors.New("missing pair journal transitions")
		}
		if err = writeOutput(path, snapshots[0]); err != nil {
			return err
		}
		if RecoverShared(path) == nil {
			return errors.New("removed an unverified pair")
		}
		if _, err = netlink.LinkByName(pending.Host.Name); err != nil {
			return err
		}
		if err = writeOutput(path, snapshots[1]); err != nil {
			return err
		}
		if err = RecoverShared(path); err != nil {
			return err
		}
		if err = writeOutput(path, snapshots[0]); err != nil {
			return err
		}
		if err = RecoverShared(path); err != nil {
			return err
		}
		if j, err = loadJournal(path); err != nil {
			return err
		}
		for i := 0; i < 2; i++ {
			lock, err := lockJournal(path)
			if err != nil {
				return err
			}
			s, err := sharedSetup(conf, j)
			if err != nil {
				return err
			}
			if err = RecoverShared(path); !errors.Is(err, unix.EWOULDBLOCK) {
				return fmt.Errorf("live owner not protected: %v", err)
			}
			if err = CheckShared(conf, path); err != nil {
				return err
			}
			b := s.all[0].Binding
			// Simulate process exit: all FDs close, TC and the private pair remain.
			s.all[0].Release()
			s.owners.Close()
			if err = lock.Close(); err != nil {
				return err
			}
			if err = b.VerifyRemoved(); err == nil {
				return errors.New("missing stale resources in fixture")
			}
			// A changed program ID is not equivalent to an absent program.
			b.Filter++
			if err = j.save([]*uplink.Binding{b}); err != nil {
				return err
			}
			if RecoverShared(path) == nil {
				return errors.New("accepted a different shared filter")
			}
			if _, err = netlink.LinkByName(b.Host.Name); err != nil {
				return err
			}
			b.Filter--
			b.FilterPriority++
			if err = j.save([]*uplink.Binding{b}); err != nil {
				return err
			}
			if RecoverShared(path) == nil {
				return errors.New("accepted a changed filter priority")
			}
			if _, err = netlink.LinkByName(b.Host.Name); err != nil {
				return err
			}
			b.FilterPriority--
			if err = j.save([]*uplink.Binding{b}); err != nil {
				return err
			}
			if err = RecoverShared(path); err != nil {
				return err
			}
			if err = RecoverShared(path); err != nil {
				return err
			}
			if err = b.VerifyRemoved(); err != nil {
				return err
			}
			j, err = loadJournal(path)
			if err != nil {
				return err
			}
			if len(j.Bindings) != 0 {
				return errors.New("stale gateway binding retained")
			}
		}
		s, err := sharedSetup(conf, j)
		if err != nil {
			return err
		}
		s.all[0].Release()
		s.owners.Close()
		old, err := netlink.LinkByName("out0")
		if err != nil {
			return err
		}
		if err = netlink.LinkSetDown(old); err != nil {
			return err
		}
		if err = netlink.LinkSetName(old, "original"); err != nil {
			return err
		}
		if err = create(); err != nil {
			return err
		}
		if PrepareShared(conf, path) == nil || CheckShared(conf, path) == nil || RecoverShared(path) == nil {
			return errors.New("replacement accepted")
		}
		if _, err = netlink.LinkByName(s.all[0].Host.Name); err != nil {
			return errors.New("partial cleanup after identity mismatch")
		}
		replacement, err := netlink.LinkByName("out0")
		if err != nil {
			return err
		}
		list, err := netlink.FilterList(replacement, netlink.HANDLE_MIN_INGRESS)
		if err != nil || len(list) > 0 {
			return fmt.Errorf("replacement filters: %v %v", list, err)
		}
		if err = netlink.LinkDel(replacement); err != nil {
			return err
		}
		if err = netlink.LinkSetName(old, "out0"); err != nil {
			return err
		}
		// A provider may retain the identical device DOWN. This prevents
		// new admission but must not require its participation in cleanup.
		if CheckShared(conf, path) == nil {
			return errors.New("admitted administratively down gateway")
		}
		for range 2 {
			if err = RecoverShared(path); err != nil {
				return err
			}
			now, err := netlink.LinkByName("out0")
			if err != nil || now.Attrs().Index != old.Attrs().Index || now.Attrs().Flags&net.FlagUp != 0 {
				return fmt.Errorf("cleanup changed provider device: %v", err)
			}
		}
		return s.all[0].VerifyRemoved()
	}); err != nil {
		t.Fatal(err)
	}
	if err := inNamespace(c.OwnerNS, func() error {
		if err := create(); err != nil {
			return err
		}
		if CheckShared(conf, path) == nil {
			return errors.New("another namespace adopted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Release the process descriptors immediately after OpenRecorded. No
// successful-start write is allowed to repair the journal before recovery.
func testStandaloneInterruption(c *Config) error {
	for roles := 1; roles <= 2; roles++ {
		s := &sharedGateways{state: filepath.Join(c.RuntimeDir, "shared.json")}
		var saved []*uplink.Binding
		for n := 0; n < roles; n++ {
			b, err := uplink.Inspect("out0", nil)
			if err != nil {
				return err
			}
			b.Pool = n == 1
			saved = append(saved, b)
			record := func() error { return s.record(saved) }
			if err := b.CreateGatewayPair(record); err != nil {
				return err
			}
			r, err := b.OpenRecorded([]uint16{51000}, record)
			if err != nil {
				return err
			}
			s.all = append(s.all, r)
		}
		for _, r := range s.all {
			r.Release()
		}
		next, err := sharedSetup(c, nil)
		if err != nil {
			return err
		}
		if err := next.close(); err != nil {
			return err
		}
		for _, b := range saved {
			if err := b.VerifyRemoved(); err != nil {
				return err
			}
		}
		if _, err := os.Stat(s.state); !os.IsNotExist(err) {
			return fmt.Errorf("runtime record remains: %v", err)
		}
	}
	return nil
}
