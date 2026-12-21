//go:build integration

// SPDX-License-Identifier: Apache-2.0
package egress

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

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
		if err = netlink.LinkSetUp(old); err != nil {
			return err
		}
		return RecoverShared(path)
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
