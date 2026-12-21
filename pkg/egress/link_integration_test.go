//go:build integration

package egress

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

func testLink(t *testing.T, suffix string) LinkConfig {
	t.Helper()
	if os.Geteuid() != 0 {
		if os.Getenv("REQUIRE_CONNECTOR_EGRESS") == "1" {
			t.Fatal("Egress ownership validation requires root")
		}
		t.Skip("requires root and network namespaces")
	}
	tag := fmt.Sprintf("egt%d%s", os.Getpid(), suffix)
	dir := t.TempDir()
	c := LinkConfig{Name: tag, OwnerNS: tag + "o", GatewayNS: tag + "g", SwitchNS: tag + "s", Switch: tag, Transit: tag + "t", Gateway: tag + "e", MTU: 9000, StateDir: filepath.Join(dir, "state"), GatewayRuntimeDir: filepath.Join(dir, "runtime")}
	t.Cleanup(func() {
		for _, name := range []string{c.GatewayNS, c.OwnerNS, c.SwitchNS} {
			_ = netns.DeleteNamed(name)
		}
	})
	return c
}
func borrowedNamespaces(t *testing.T, c LinkConfig) {
	t.Helper()
	for _, name := range []string{c.OwnerNS, c.GatewayNS} {
		var record namespaceRecord
		if err := ensureNamespace(name, &record); err != nil {
			t.Fatal(err)
		}
	}
}
func dummy(t *testing.T, ns, name string, remove bool) {
	t.Helper()
	err := inNamespace(ns, func() error {
		if !remove {
			return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}})
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		return netlink.LinkDel(link)
	})
	if err != nil {
		t.Fatal(err)
	}
}
func TestLocalLinkBorrowedResourcesAndForeignNames(t *testing.T) {
	c := testLink(t, "a")
	borrowedNamespaces(t, c)
	dummy(t, c.OwnerNS, c.Transit, false)
	if _, err := PrepareLink(c); err == nil {
		t.Fatal("adopted foreign same-name endpoint")
	}
	if link, err := findLink(c.OwnerNS, c.Transit); err != nil || link == nil || link.Type() != "dummy" {
		t.Fatalf("changed foreign endpoint: %v", err)
	}
	dummy(t, c.OwnerNS, c.Transit, true)
	first, err := PrepareLink(c)
	if err != nil || !first.PairValid {
		t.Fatalf("prepare: %+v %v", first, err)
	}
	dummy(t, c.GatewayNS, "foreign-exit", false)
	if err = UninstallLink(c); err != nil {
		t.Fatal(err)
	}
	if link, err := findLink(c.GatewayNS, "foreign-exit"); err != nil || link == nil {
		t.Fatalf("deleted borrowed Pool resource: %v", err)
	}
	if handle, e := netns.GetFromName(c.OwnerNS); e != nil {
		t.Fatal("deleted borrowed owner namespace")
	} else {
		handle.Close()
	}
}
func TestLocalLinkPartialUninstallIsRetryable(t *testing.T) {
	c := testLink(t, "b")
	if _, err := PrepareLink(c); err != nil {
		t.Fatal(err)
	}
	dummy(t, c.OwnerNS, "foreign-exit", false)
	if err := UninstallLink(c); err == nil {
		t.Fatal("deleted occupied namespace")
	}
	if handle, err := netns.GetFromName(c.GatewayNS); err == nil {
		handle.Close()
		t.Fatal("empty owned gateway namespace was not reclaimed")
	}
	dummy(t, c.OwnerNS, "foreign-exit", true)
	if err := UninstallLink(c); err != nil {
		t.Fatalf("partial cleanup cannot be retried: %v", err)
	}
	if err := UninstallLink(c); err != nil {
		t.Fatal(err)
	}
}
func TestLocalLinkFailedPrepareReclaimsOnlyNewNamespace(t *testing.T) {
	c := testLink(t, "c")
	path := filepath.Join("/var/run/netns", c.GatewayNS)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	t.Cleanup(func() { os.Remove(path) })
	if _, err = PrepareLink(c); err == nil {
		t.Fatal("accepted a regular file as network namespace")
	}
	if handle, err := netns.GetFromName(c.OwnerNS); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			handle.Close()
		}
		t.Fatalf("leaked new owner namespace: %v", err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("deleted foreign invalid namespace path")
	}
}

// A node manager already owns a stable primary namespace. It must not need a
// competing owner or a change to the existing vSwitch start/stop contract.
func TestLocalLinkRetainedCurrentOwner(t *testing.T) {
	c := testLink(t, "p")
	originalOwner := c.OwnerNS
	var owner namespaceRecord
	if err := ensureNamespace(originalOwner, &owner); err != nil {
		t.Fatal(err)
	}
	c.OwnerNS = ""
	err := inNamespace(originalOwner, func() error {
		status, err := PrepareLink(c)
		if err != nil {
			return err
		}
		if !status.PairValid || status.SwitchEndpoint != "current-owner" {
			return fmt.Errorf("unexpected pair: %+v", status)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckLink(c); err == nil {
		t.Fatal("another current namespace accepted as retained owner")
	}
	if err := inNamespace(originalOwner, func() error { return UninstallLink(c) }); err != nil {
		t.Fatal(err)
	}
	if err := verifyNamespace(originalOwner, owner); err != nil {
		t.Fatal("borrowed owner was removed", err)
	}
}

func TestLocalLinkInterruptedInstall(t *testing.T) {
	for _, step := range []string{"owner", "partial", "planned", "foreign", "unmarked", "wrong-mac", "bad-plan", "unknown-peer"} {
		t.Run(step, func(t *testing.T) {
			c := testLink(t, "i")
			borrowedNamespaces(t, c)
			if _, err := PrepareLink(c); err != nil {
				t.Fatal(err)
			}
			s, err := readLinkState(c)
			if err != nil {
				t.Fatal(err)
			}
			s.Installed = false
			if step == "owner" {
				if err := removePair(s); err != nil {
					t.Fatal(err)
				}
				s.Gateway = namespaceRecord{}
			} else {
				if step == "planned" || step == "unmarked" || step == "wrong-mac" || step == "bad-plan" {
					if err := inNamespace(c.OwnerNS, func() error {
						dev, err := netlink.LinkByName(c.Transit)
						if err != nil {
							return err
						}
						if step != "unmarked" {
							s.PendingMAC = dev.Attrs().HardwareAddr
						}
						if step == "wrong-mac" {
							s.PendingMAC[1] ^= 1
						}
						if step == "bad-plan" {
							s.PendingMAC = s.PendingMAC[:2]
						}
						return netlink.LinkSetAlias(dev, "")
					}); err != nil {
						t.Fatal(err)
					}
				}
				if step == "unknown-peer" {
					s.Gateway = namespaceRecord{}
				}
				alias := ""
				if step == "foreign" {
					alias = "foreign"
				}
				if err := inNamespace(c.GatewayNS, func() error {
					peer, e := netlink.LinkByName(c.Gateway)
					if e != nil {
						return e
					}
					return netlink.LinkSetAlias(peer, alias)
				}); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeLinkState(s); err != nil {
				t.Fatal(err)
			}
			status, err := CheckLink(c)
			if step != "owner" && step != "partial" && step != "planned" {
				if err == nil || UninstallLink(c) == nil {
					t.Fatal("accepted mismatched peer")
				}
				if dev, err := findLink(c.OwnerNS, c.Transit); err != nil || dev == nil {
					t.Fatal("removed original endpoint")
				}
				return
			}
			if err != nil || !status.RecoveryRequired || status.PairValid {
				t.Fatalf("partial status %+v: %v", status, err)
			}
			for range 2 {
				if err := UninstallLink(c); err != nil {
					t.Fatal(err)
				}
			}
			if status, err := PrepareLink(c); err != nil || !status.PairValid {
				t.Fatalf("prepare after recovery: %+v %v", status, err)
			}
			if err := UninstallLink(c); err != nil {
				t.Fatal(err)
			}
		})
	}
}
