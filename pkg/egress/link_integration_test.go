//go:build integration

package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	cnl "github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/vswitch"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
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
func testLocalSender(c LinkConfig) *vswitch.Config {
	return &vswitch.Config{Name: c.Switch, SwitchNetNS: c.SwitchNS, TransitDev: c.Transit,
		NumPorts: 128, MACAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DefaultMode: vswitch.PortKindTap,
		FloatingIPBase: net.ParseIP("100.100.96.0"), TransitAddr: &net.IPNet{IP: net.ParseIP("198.18.0.2"), Mask: net.CIDRMask(24, 32)}, TransitNexthop: net.ParseIP("198.18.0.1"), TransitDevMTUAuto: true, GenevePortBase: 65408}
}

func borrowedNamespaces(t *testing.T, c LinkConfig) {
	t.Helper()
	for _, name := range []string{c.OwnerNS, c.GatewayNS} {
		var record namespaceRecord
		if err := ensureNamespace(name, &record, nil); err != nil {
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
func TestLocalLinkRejectsNamespaceAliases(t *testing.T) {
	for _, pair := range []string{"owner-switch", "current-switch", "gateway-switch", "owner-gateway"} {
		t.Run(pair, func(t *testing.T) {
			c := testLink(t, "b")
			borrowedNamespaces(t, c)
			owner := c.OwnerNS
			source := owner
			if pair == "gateway-switch" {
				source = c.GatewayNS
			}
			if pair == "current-switch" {
				c.OwnerNS = ""
			}
			// All original names and the borrowed alias must survive rejection.
			alias := filepath.Join("/var/run/netns", c.SwitchNS)
			if err := os.WriteFile(alias, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mount(filepath.Join("/var/run/netns", source), alias, "", unix.MS_BIND, ""); err != nil {
				t.Fatal(err)
			}
			attempt := c
			if pair == "owner-gateway" {
				attempt.SwitchNS, attempt.GatewayNS = c.GatewayNS, c.SwitchNS
			}
			err := inNamespace(owner, func() error {
				if _, err := PrepareLink(attempt); err == nil || !strings.Contains(err.Error(), "distinct network namespaces") {
					return fmt.Errorf("alias accepted or detected too late: %v", err)
				}
				for _, name := range []string{owner, c.GatewayNS, c.SwitchNS} {
					if err := inNamespace(name, func() error {
						for _, dev := range []string{c.Transit, c.Gateway} {
							if _, err := netlink.LinkByName(dev); !errors.As(err, new(netlink.LinkNotFoundError)) {
								return fmt.Errorf("unexpected device %s in %s: %v", dev, name, err)
							}
						}
						return nil
					}); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readLinkState(attempt); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed prepare left state: %v", err)
			}
			if err := unix.Unmount(alias, 0); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(alias); err != nil {
				t.Fatal(err)
			}
			if err := inNamespace(owner, func() error {
				if _, err := PrepareLink(c); err != nil {
					return err
				}
				return UninstallLink(c)
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalLinkRetainedCurrentOwner(t *testing.T) {
	c := testLink(t, "p")
	originalOwner := c.OwnerNS
	var owner namespaceRecord
	if err := ensureNamespace(originalOwner, &owner, nil); err != nil {
		t.Fatal(err)
	}
	c.OwnerNS = ""
	c.SwitchNS = "current-owner"
	err := inNamespace(originalOwner, func() error {
		for range 2 {
			status, err := PrepareLink(c)
			if err != nil {
				return err
			}
			if !status.PairValid || status.RecoveryRequired || status.SwitchEndpoint != "current-owner" {
				return fmt.Errorf("unexpected pair: %+v", status)
			}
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
	for _, step := range []string{"owner", "partial", "planned", "renamed", "renamed-legacy", "foreign", "unmarked", "wrong-mac", "bad-plan", "unknown-peer"} {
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
				if step == "renamed" || step == "planned" || step == "unmarked" || step == "wrong-mac" || step == "bad-plan" {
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
							return nil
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
			path := filepath.Join(c.StateDir, "state.json")
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			sw := testLocalSender(c)
			if step == "renamed" || step == "renamed-legacy" {
				rename := func(ns, old, next string) {
					t.Helper()
					if err := inNamespace(ns, func() error {
						link, err := netlink.LinkByName(old)
						if err != nil {
							return err
						}
						if err := netlink.LinkSetDown(link); err != nil {
							return err
						}
						return netlink.LinkSetName(link, next)
					}); err != nil {
						t.Fatal(err)
					}
				}
				rename(c.OwnerNS, c.Transit, "moved0")
				rename(c.GatewayNS, c.Gateway, "moved1")
				if _, err := CheckLink(c); err == nil {
					t.Error("check ignored renamed endpoints")
				}
				if err := UninstallLink(c); err == nil {
					t.Fatal("forgot renamed endpoints")
				}
				if _, err := PrepareLink(c); err == nil {
					t.Error("replaced renamed endpoints")
				}
				if _, err := RepairLink(c, sw); err == nil {
					t.Error("repaired renamed endpoints")
				}
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(saved, after) {
					t.Fatal("lost renamed pair state")
				}
				rename(c.OwnerNS, "moved0", c.Transit)
				rename(c.GatewayNS, "moved1", c.Gateway)
			}
			status, err := CheckLink(c)
			if step != "owner" && step != "partial" && step != "planned" && step != "renamed" && step != "renamed-legacy" {
				if err == nil || UninstallLink(c) == nil {
					t.Fatal("accepted mismatched peer")
				}
				before, err := findLink(c.OwnerNS, c.Transit)
				if err != nil || before == nil {
					t.Fatal("lost partial endpoint")
				}
				if _, err := RepairLink(c, sw); err == nil {
					t.Fatal("repair accepted partial pair")
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(saved, after) {
					t.Error("repair changed partial record")
				}
				left, err := findLink(c.OwnerNS, c.Transit)
				if err != nil || left == nil || left.Attrs().Index != before.Attrs().Index {
					t.Fatal("removed original endpoint")
				}
				right, err := findLink(c.GatewayNS, c.Gateway)
				if err != nil || right == nil || right.Attrs().Index != before.Attrs().ParentIndex {
					t.Fatal("removed original peer")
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

func TestLocalLinkNamespacePublication(t *testing.T) {
	for _, side := range []string{"owner", "gateway"} {
		t.Run(side, func(t *testing.T) {
			c := testLink(t, "n")
			s := &linkState{Config: c}
			created, borrowed := &s.Owner, &s.Gateway
			name, other := c.OwnerNS, c.GatewayNS
			if side == "gateway" {
				name, other = other, name
				created, borrowed = borrowed, created
			}
			if err := ensureNamespace(other, borrowed, nil); err != nil {
				t.Fatal(err)
			}
			borrowed.Created = false
			if err := privateDirectory(c.StateDir); err != nil {
				t.Fatal(err)
			}
			stop := errors.New("interrupt before publication")
			err := ensureNamespace(name, created, func() error {
				if !created.Created || created.Inode == 0 {
					return errors.New("missing planned namespace identity")
				}
				if err := verifyNamespace("", *created); err != nil {
					return err
				}
				if ns, err := linkNamespace(name); err == nil {
					ns.Close()
					return errors.New("published namespace before state")
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
				if err := writeLinkState(s); err != nil {
					return err
				}
				return stop
			})
			if !errors.Is(err, stop) {
				t.Fatal(err)
			}
			if err := UninstallLink(c); err != nil {
				t.Fatal(err)
			}
			if _, err := PrepareLink(c); err != nil {
				t.Fatal(err)
			}
			if err := UninstallLink(c); err != nil {
				t.Fatal(err)
			}
			if err := verifyNamespace(other, *borrowed); err != nil {
				t.Fatal(err)
			}
			if ns, err := linkNamespace(name); !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					ns.Close()
				}
				t.Fatalf("leaked namespace %s: %v", name, err)
			}
		})
	}
}

func TestLocalLinkInstalledConflicts(t *testing.T) {
	for _, step := range []string{"renamed", "gateway-alias", "repair"} {
		t.Run(step, func(t *testing.T) {
			c := testLink(t, "f")
			borrowedNamespaces(t, c)
			if _, err := PrepareLink(c); err != nil {
				t.Fatal(err)
			}
			change := func(ns, name, value string) {
				t.Helper()
				if err := inNamespace(ns, func() error {
					link, err := netlink.LinkByName(name)
					if err != nil {
						return err
					}
					if step == "renamed" {
						if err := netlink.LinkSetDown(link); err != nil {
							return err
						}
						return netlink.LinkSetName(link, value)
					}
					return netlink.LinkSetAlias(link, value)
				}); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(c.StateDir, "state.json")
			before, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if step == "renamed" {
				change(c.OwnerNS, c.Transit, "moved1")
				change(c.GatewayNS, c.Gateway, "moved2")
			} else {
				change(c.GatewayNS, c.Gateway, "foreign")
			}
			if step == "repair" {
				_, err = RepairLink(c, testLocalSender(c))
			} else {
				err = UninstallLink(c)
			}
			if err == nil || (step == "repair" && !strings.Contains(err.Error(), "foreign alias")) {
				t.Fatalf("expected installed pair conflict, got %v", err)
			}
			after, err := os.ReadFile(file)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("changed installed record: %v", err)
			}
			if step == "renamed" {
				change(c.OwnerNS, "moved1", c.Transit)
				change(c.GatewayNS, "moved2", c.Gateway)
			} else {
				change(c.GatewayNS, c.Gateway, alias(c, "gateway"))
			}
			st, err := CheckLink(c)
			if err != nil || !st.PairValid {
				t.Fatalf("lost pair: %+v %v", st, err)
			}
			for range 2 {
				if err := UninstallLink(c); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func bindLinkDirectory(t *testing.T, source, dir string) string {
	t.Helper()
	if err := unix.Mount(source, dir, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(dir, 0); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func TestLocalLinkBindMounts(t *testing.T) {
	c := testLink(t, "m")
	root := t.TempDir()
	left, right := bindLinkDirectory(t, root, t.TempDir()), bindLinkDirectory(t, root, t.TempDir())
	for _, pair := range [][2]string{
		{"pair", "pair/state.json"},
		{"pair", "pair/lock/nested"},
		{"pair/owner.lock/inner", "pair"},
		{"pair/status.json", "pair"},
	} {
		c.StateDir, c.GatewayRuntimeDir = filepath.Join(left, pair[0]), filepath.Join(right, pair[1])
		if _, err := PrepareLink(c); err == nil || !strings.Contains(err.Error(), "conflict") {
			t.Fatalf("aliases %v: %v", pair, err)
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatalf("refusal left files: %v, %v", entries, err)
		}
		for _, name := range []string{c.OwnerNS, c.GatewayNS} {
			if _, err := os.Stat(filepath.Join("/run/netns", name)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refusal left namespace %s: %v", name, err)
			}
		}
	}
	c.StateDir = filepath.Join(left, "pair")
	c.GatewayRuntimeDir = filepath.Join(right, "pair/state.json-sibling")
	for range 2 {
		if st, err := PrepareLink(c); err != nil || !st.PairValid {
			t.Fatalf("adjacent path: %+v %v", st, err)
		}
	}
	if err := UninstallLink(c); err != nil {
		t.Fatal(err)
	}
}

func TestLocalLinkNestedBindMounts(t *testing.T) {
	for _, suffix := range []string{"alias", "dir/alias"} {
		t.Run(suffix, func(t *testing.T) {
			c := testLink(t, "n")
			root := filepath.Dir(c.StateDir)
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			alias := filepath.Join(root, suffix)
			if err := os.MkdirAll(alias, 0700); err != nil {
				t.Fatal(err)
			}
			bindLinkDirectory(t, root, alias)
			for _, pair := range [][2]string{
				{root, filepath.Join(alias, "state.json")},
				{filepath.Join(alias, "owner.lock", "inner"), root},
				{filepath.Join(root, "pair"), filepath.Join(alias, "pair", "lock")},
			} {
				c.StateDir, c.GatewayRuntimeDir = pair[0], pair[1]
				if _, err := PrepareLink(c); err == nil || !strings.Contains(err.Error(), "conflict") {
					t.Fatalf("nested alias %v: %v", pair, err)
				}
			}
			for _, name := range []string{"owner.lock", "lock", "pair", "state.json"} {
				if _, err := os.Lstat(filepath.Join(root, name)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected change at %s: %v", name, err)
				}
			}
			c.StateDir, c.GatewayRuntimeDir = root, filepath.Join(alias, "state.json-other")
			if st, err := PrepareLink(c); err != nil || !st.PairValid {
				t.Fatalf("adjacent path: %+v %v", st, err)
			}
			if err := UninstallLink(c); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func privateSwitch(t *testing.T) func(error) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and network namespaces")
	}
	// Keep production bpffs and network namespace handles out of these tests.
	if os.Getenv("CONNECTOR_LEGACY_BASE_FIXTURE") != "1" {
		cmd := exec.Command("unshare", "--net", "--mount", "--pid", "--fork", "--mount-proc", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=45s")
		cmd.Env = append(os.Environ(), "CONNECTOR_LEGACY_BASE_FIXTURE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated switch: %v\n%s", err, out)
		}
		return nil
	}
	if os.Getpid() != 1 {
		t.Fatal("expected private PID namespace")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	must(unix.Mount("tmpfs", "/run", "tmpfs", 0, ""))
	must(unix.Mount("bpf", "/sys/fs/bpf", "bpf", 0, ""))
	return must
}

func TestLocalLinkReservedManagement(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "m")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	_, err := PrepareLink(c)
	must(err)
	cfg := testLocalSender(c)
	cfg.NumPorts = 4
	me, err := vswitch.ParseMgmtExtract(":mg0:169.254.169.254")
	must(err)
	cfg.MgmtExtracts = []*vswitch.MgmtExtract{me}
	start := func() {
		must(inNamespace(c.OwnerNS, func() error { _, err := vswitch.StartReserved(cfg); return err }))
	}
	check := func(want bool) {
		t.Helper()
		for ns, dev := range map[string]string{c.SwitchNS: cfg.MgmtDeviceName(0), c.OwnerNS: me.Dev} {
			l, err := findLink(ns, dev)
			must(err)
			if (l != nil) != want {
				t.Fatalf("%s/%s present=%t", ns, dev, l != nil)
			}
		}
		must(inNamespace(c.OwnerNS, func() error {
			routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
			if err != nil {
				return err
			}
			for _, r := range routes {
				if r.Dst != nil && r.Dst.Contains(cfg.FloatingIPBase) {
					if !want {
						return fmt.Errorf("stale route %v", r)
					}
					return nil
				}
			}
			if want {
				return errors.New("no management return route")
			}
			return nil
		}))
	}
	start()
	check(true)
	must(StopLocalSwitch(c))
	check(false)
	start()
	check(true)
	// Invalid replacements must not even release the original links.
	before, err := findLink(c.SwitchNS, c.Transit)
	must(err)
	for _, dev := range []string{"lo", "mgmt-12345678901", "mg1"} {
		candidate := *cfg
		bad := *me
		bad.Dev = dev
		candidate.MgmtExtracts = []*vswitch.MgmtExtract{&bad}
		if dev == "mg1" {
			for i := 0; i < 97; i++ {
				svc, err := vswitch.ParseMgmtService(fmt.Sprintf("169.254.169.254:%d:192.0.2.1:%d", 10000+i, 20000+i))
				must(err)
				candidate.MgmtServices = append(candidate.MgmtServices, svc)
			}
		}
		if _, err := RepairLink(c, &candidate); err == nil {
			t.Fatalf("accepted %s", dev)
		}
		after, err := findLink(c.SwitchNS, c.Transit)
		must(err)
		if after == nil || after.Attrs().Index != before.Attrs().Index {
			t.Fatal("lost original transit")
		}
		check(true)
	}
	_, err = RepairLink(c, cfg)
	must(err)
	check(true)
	must(StopLocalSwitch(c))
	check(false)
	start()
	// Moving just the switch end also removes it from the original
	// namespace and index. The return route and peer are still live.
	other, err := linkNamespace(c.GatewayNS)
	must(err)
	defer other.Close()
	must(inNamespace(c.SwitchNS, func() error {
		l, err := netlink.LinkByName(cfg.MgmtDeviceName(0))
		if err != nil {
			return err
		}
		return netlink.LinkSetNsFd(l, int(other))
	}))
	if err := StopLocalSwitch(c); err == nil {
		t.Fatal("silently left the moved management link in place")
	}
	if p, err := findLink(c.OwnerNS, me.Dev); err != nil || p == nil {
		t.Fatalf("lost original management peer: %v", err)
	}
	dummy(t, c.GatewayNS, cfg.MgmtDeviceName(0), true)
	must(StopLocalSwitch(c))
	check(false)
	start()
	// A foreign link must neither be removed nor cause the switch to
	// discard its recovery evidence.
	dummy(t, c.SwitchNS, cfg.MgmtDeviceName(0), true)
	dummy(t, c.SwitchNS, cfg.MgmtDeviceName(0), false)
	if err := StopLocalSwitch(c); err == nil {
		t.Fatal("ignored management replacement")
	}
	foreign, err := findLink(c.SwitchNS, cfg.MgmtDeviceName(0))
	must(err)
	if foreign == nil || foreign.Type() != "dummy" {
		t.Fatal("removed foreign link")
	}
	sw, err := vswitch.Open(c.Switch)
	must(err)
	must(sw.Close())
	dummy(t, c.SwitchNS, cfg.MgmtDeviceName(0), true)
	must(StopLocalSwitch(c))
	must(UninstallLink(c))
}

func TestLocalLinkRetainedPortBase(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "p")
	c.OwnerNS = ""
	var ns namespaceRecord
	must(ensureNamespace(c.SwitchNS, &ns, nil))
	_, err := PrepareLink(c)
	must(err)
	cfg := testLocalSender(c)
	cfg.GenevePortBase = 0 // omitted in the switch file
	must(cfg.ValidateReserved())
	r := LocalReceiver{Link: c, Switch: cfg}
	g := &Config{
		RuntimeDir:  c.GatewayRuntimeDir,
		Interfaces:  []Interface{{Name: c.Gateway, Address: "198.18.0.1/24", MTU: 9000}},
		Attachments: []Attachment{{Interface: c.Gateway, Locator: "port", GenevePorts: portSet{{1, 127}}}},
	}
	if r.Validate(g) == nil || r.ValidateActive(g) == nil {
		t.Fatal("fresh switch accepted historical ports")
	}
	auto := *cfg
	auto.TransitAddr, auto.TransitNexthop, auto.TransitAddrAuto = nil, nil, true
	receiver := LocalReceiver{Link: c, Switch: &auto}
	if lease := receiver.checkLease(g); lease.Error == "" {
		t.Fatal("accepted unknown lease")
	}
	_, err = vswitch.StartReserved(cfg)
	must(err)
	g.Attachments[0].GenevePorts = portSet{{50000, 50127}}
	g.Attachments[0].Peer = StringSet{"198.18.0.2"}
	if lease := receiver.checkLease(g); lease.Error != "" || lease.Address != "198.18.0.2/24" || lease.NextHop != "198.18.0.1" {
		t.Fatalf("matching lease: %+v", lease)
	}
	g.Attachments[0].Peer = StringSet{"198.18.0.3"}
	if lease := receiver.checkLease(g); !strings.Contains(lease.Error, "attachment") {
		t.Fatalf("wrong peer: %+v", lease)
	}
	g.Attachments[0].Peer = nil
	g.Interfaces[0].Address = "198.18.0.4/24"
	if lease := receiver.checkLease(g); !strings.Contains(lease.Error, "next hop") {
		t.Fatalf("wrong hop: %+v", lease)
	}
	g.Interfaces[0].Address = "198.18.0.1/24"
	sw, err := vswitch.Open(c.Switch)
	must(err)
	// The same file implies the new default until the switch is retained
	// with a historical base. Neither direction may use a union of ranges.
	g.Attachments[0].GenevePorts = portSet{{50000, 50127}}
	must(r.ValidateActive(g))
	g.Attachments[0].GenevePorts = portSet{{1, 127}}
	if r.ValidateActive(g) == nil {
		t.Fatal("modern switch accepted historical ports")
	}
	wire := *sw.Config()
	wire.GenevePortBase = 0
	must(sw.Maps().Config.Update(uint32(0), &wire, ebpf.UpdateAny))
	must(sw.Close())

	must(r.ValidateActive(g))
	g.Attachments[0].Peer = StringSet{"198.18.0.3"}
	if r.ValidateActive(g) == nil {
		t.Fatal("legacy port match bypassed source selection")
	}
	g.Attachments[0].Peer = nil
	if cfg.GenevePortBase != vswitch.DefaultGenevePortBase || r.Validate(g) == nil {
		t.Fatal("resolving retained ports changed the offline configuration")
	}
	explicit := testLocalSender(c)
	explicit.GenevePortBase = vswitch.DefaultGenevePortBase
	if err := (LocalReceiver{Link: c, Switch: explicit}).ValidateActive(g); !vswitch.IsConfigMismatch(err) {
		t.Fatalf("explicit default must not match legacy zero: %v", err)
	}
	g.Attachments[0].GenevePorts = portSet{{50000, 50127}}
	if r.ValidateActive(g) == nil {
		t.Fatal("retained switch accepted fresh ports")
	}
	must(StopLocalSwitch(c))
	must(UninstallLink(c))
}

func TestLocalLinkRequiredNamespaces(t *testing.T) {
	c := testLink(t, "n")
	sw := testLocalSender(c)
	if err := ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netns.DeleteNamed(c.SwitchNS) })
	sw.PortNetNS = c.Switch + "absent"
	sw.MgmtExtracts = []*vswitch.MgmtExtract{{NetNS: c.OwnerNS, Dev: "mg0"}, {NetNS: c.GatewayNS, Dev: "mg1"}}
	if err := checkExternalNamespaces(c, sw); err != nil {
		t.Fatalf("TAP and managed namespaces: %v", err)
	}
	sw.DefaultMode = vswitch.PortKindVeth
	if err := checkExternalNamespaces(c, sw); err == nil {
		t.Error("absent veth namespace")
	}
	sw.PortNetNS = c.SwitchNS
	if err := checkExternalNamespaces(c, sw); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp("/run/netns", "regular-")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	defer os.Remove(f.Name())
	sw.MgmtExtracts[0].NetNS = filepath.Base(f.Name())
	if err := checkExternalNamespaces(c, sw); err == nil {
		t.Error("ordinary file accepted as a namespace")
	}
}

func TestLocalLinkManagementNames(t *testing.T) {
	c := testLink(t, "q")
	borrowedNamespaces(t, c)
	f, err := os.CreateTemp("/run/netns", c.GatewayNS+"-")
	if err != nil {
		t.Fatal(err)
	}
	alias := f.Name()
	f.Close()
	defer os.Remove(alias)
	if err := unix.Mount(filepath.Join("/run/netns", c.GatewayNS), alias, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(alias, 0)
	for _, tc := range []struct {
		ns, dev string
		ok      bool
	}{
		{"", c.Transit, false}, {c.OwnerNS, c.Transit, false}, {c.SwitchNS, c.Transit, false},
		{c.GatewayNS, c.Gateway, false}, {filepath.Base(alias), c.Gateway, false},
		{c.OwnerNS, c.Gateway, true}, {c.GatewayNS, c.Transit, true},
		{c.SwitchNS, c.Switch + "-m0", false}, {c.SwitchNS, c.Switch + "-dummy", false},
		{c.SwitchNS, c.Switch + "-t1", false}, {c.SwitchNS, c.Switch + "-n1", true},
		{c.SwitchNS, c.Switch + "-t128", false}, {c.SwitchNS, c.Switch + "-t129", true},
		{c.SwitchNS, c.Switch + "-t01", true}, {c.GatewayNS, c.Switch + "-m0", true},
	} {
		cfg := testLocalSender(c)
		m, err := vswitch.ParseMgmtExtract(tc.ns + ":" + tc.dev + ":192.0.2.1/32")
		if err != nil {
			t.Fatal(err)
		}
		cfg.MgmtExtracts = []*vswitch.MgmtExtract{m}
		if err := checkSwitchConfig(c, cfg, true); (err == nil) != tc.ok {
			t.Errorf("management %v: %v", tc, err)
		}
	}
	// Receiver validation also runs inside the Gateway. An unnamed
	// owner is still distinct from that namespace.
	c.OwnerNS = ""
	cfg := testLocalSender(c)
	cfg.MgmtExtracts = []*vswitch.MgmtExtract{{NetNS: c.GatewayNS, Dev: c.Transit}, {Dev: c.Gateway}}
	if err := inNamespace(c.GatewayNS, func() error { return checkSwitchConfig(c, cfg, false) }); err != nil {
		t.Fatal(err)
	}
}

func TestLocalLinkValidatesSwitchBeforeMutation(t *testing.T) {
	c := testLink(t, "z")
	for _, op := range []func(LinkConfig, *vswitch.Config) (*vswitch.StartOutput, error){StartLocalSwitch, RepairLink} {
		for _, tc := range []struct {
			edit  func(*vswitch.Config)
			match string
		}{
			{func(s *vswitch.Config) { s.GenevePortBase++ }, "65535"},
			{func(s *vswitch.Config) { s.DefaultMode = vswitch.PortKindVeth }, "port netns"},
			{func(s *vswitch.Config) { s.TransitAddr = nil }, "transit_dev_addr"},
			{func(s *vswitch.Config) { s.MgmtExtracts = []*vswitch.MgmtExtract{{Dev: c.Transit}} }, "management device"},
		} {
			sw := testLocalSender(c)
			tc.edit(sw)
			if _, err := op(c, sw); err == nil || !strings.Contains(err.Error(), tc.match) {
				t.Fatalf("expected %s: %v", tc.match, err)
			}
			for _, path := range []string{c.StateDir, c.GatewayRuntimeDir, filepath.Join("/run/netns", c.OwnerNS), filepath.Join("/run/netns", c.GatewayNS)} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("resource %s left after rejection: %v", path, err)
				}
			}
		}
	}
}

func TestLocalLinkPreparePaths(t *testing.T) {
	for _, kind := range []string{"state", "state-child", "owner", "owner-child", "public", "gateway-name", "owner-name", "switch-name", "dangling", "dotdot"} {
		t.Run(kind, func(t *testing.T) {
			c := testLink(t, "r")
			root := filepath.Dir(c.StateDir)
			other := filepath.Join(root, "alias")
			if err := os.Symlink(root, other); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "state", "state-child":
				c.GatewayRuntimeDir = filepath.Join(other, "state", "state.json")
				if kind == "state-child" {
					c.GatewayRuntimeDir += "/gateway"
				}
			case "owner", "owner-child":
				c.StateDir = filepath.Join(other, "runtime", "owner.lock")
				if kind == "owner-child" {
					c.StateDir += "/inner"
				}
			case "public":
				if err := os.Mkdir(c.GatewayRuntimeDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(c.GatewayRuntimeDir, 0755); err != nil {
					t.Fatal(err)
				}
			case "gateway-name":
				c.GatewayRuntimeDir = filepath.Join("/var/run/netns", c.GatewayNS)
			case "owner-name":
				c.GatewayRuntimeDir = filepath.Join("/var/run/netns", c.OwnerNS, "nested")
			case "switch-name":
				c.StateDir = filepath.Join("/var/run/netns", c.SwitchNS)
			case "dangling":
				if err := os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "bad")); err != nil {
					t.Fatal(err)
				}
				c.GatewayRuntimeDir = filepath.Join(root, "bad", "inner")
			case "dotdot":
				c.GatewayRuntimeDir = other + "/../future"
			}
			if _, err := PrepareLink(c); err == nil {
				t.Fatal("invalid directory accepted")
			}
			for _, p := range []string{c.StateDir, filepath.Join("/var/run/netns", c.GatewayNS), filepath.Join("/var/run/netns", c.OwnerNS)} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("refusal left %s: %v", p, err)
				}
			}
		})
	}
	c := testLink(t, "r")
	root := filepath.Dir(c.StateDir)
	if err := os.Symlink(root, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	c.GatewayRuntimeDir = filepath.Join(root, "alias", "state", "state.json-other")
	for range 2 {
		if status, err := PrepareLink(c); err != nil || !status.PairValid {
			t.Fatalf("valid adjacent alias: %+v %v", status, err)
		}
		if state, err := readLinkState(c); err != nil || state.Config != c {
			t.Fatalf("configuration rewritten: %v", err)
		}
	}
	if err := UninstallLink(c); err != nil {
		t.Fatal(err)
	}
}

func TestLocalLinkBlockedRuntime(t *testing.T) {
	c := testLink(t, "u")
	borrowedNamespaces(t, c)
	c.GatewayRuntimeDir = filepath.Join(c.StateDir, "state.json", "gateway")
	prepareLegacyLink(t, c)
	if UninstallLink(c) == nil {
		t.Fatal("ordinary uninstall accepted invalid runtime")
	}
	for _, file := range []string{"lock", "state.json"} {
		f, err := os.Open(filepath.Join(c.StateDir, file))
		if err != nil {
			t.Fatal(err)
		}
		err = UninstallLinkWithBlockedRuntime(c, f)
		f.Close()
		if (err == nil) != (file == "state.json") {
			t.Fatalf("blocker %s: %v", file, err)
		}
	}
	c.GatewayRuntimeDir = filepath.Join(c.StateDir, "service")
	if _, err := PrepareLink(c); err != nil {
		t.Fatal(err)
	}
	lock, err := stoppedGateway(c)
	if err != nil {
		t.Fatal(err)
	}
	if UninstallLinkWithBlockedRuntime(c, lock) == nil || UninstallLink(c) == nil {
		t.Fatal("accepted running gateway")
	}
	lock.Close()
	if err := UninstallLink(c); err != nil {
		t.Fatal(err)
	}
}

func TestLocalLinkReturnAfterLegacyUnpin(t *testing.T) {
	c := testLink(t, "v")
	borrowedNamespaces(t, c)
	if _, err := PrepareLink(c); err != nil {
		t.Fatal(err)
	}
	if err := ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil); err != nil {
		t.Fatal(err)
	}
	ns, err := linkNamespace(c.SwitchNS)
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	var original []byte
	if err := inNamespace(c.OwnerNS, func() error {
		link, err := netlink.LinkByName(c.Transit)
		if err != nil {
			return err
		}
		original = bytes.Clone(link.Attrs().HardwareAddr)
		return netlink.LinkSetNsFd(link, int(ns))
	}); err != nil {
		t.Fatal(err)
	}
	dummy(t, c.OwnerNS, c.Transit, false)
	if err := StopLocalSwitch(c); err == nil {
		t.Fatal("accepted return conflict")
	}
	dummy(t, c.OwnerNS, c.Transit, true)
	if st, err := CheckLink(c); err != nil || !st.PairValid || !st.RecoveryRequired || st.SwitchRunning {
		t.Fatalf("legacy state: %+v %v", st, err)
	}
	for range 2 {
		if err := StopLocalSwitch(c); err != nil {
			t.Fatal(err)
		}
	}
	link, err := findLink(c.OwnerNS, c.Transit)
	if err != nil || link == nil || !bytes.Equal(original, link.Attrs().HardwareAddr) {
		t.Fatalf("original endpoint did not return: %v", err)
	}
	if st, err := CheckLink(c); err != nil || !st.PairValid || st.RecoveryRequired || st.SwitchRunning {
		t.Fatalf("returned state: %+v %v", st, err)
	}
	if err := UninstallLink(c); err != nil {
		t.Fatal(err)
	}
}

// Reproduce the pre-validation write order without forging the on-disk
// record. Current entry points must reject the same config before any write.
func prepareLegacyLink(t *testing.T, c LinkConfig) {
	t.Helper()
	if _, err := PrepareLink(c); err == nil {
		t.Fatal("accepted conflicting directories")
	}
	if _, err := os.Lstat(c.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created state before validation", err)
	}
	lock, err := linkLock(c)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := prepareLink(c); err != nil {
		t.Fatal(err)
	}
}

func TestLocalLinkLegacyOwnerLockDirectory(t *testing.T) {
	for _, suffix := range []string{"", "inner", "alias", "bind"} {
		t.Run("owner.lock/"+suffix, func(t *testing.T) {
			c := testLink(t, "b")
			borrowedNamespaces(t, c)
			path := filepath.Join(c.GatewayRuntimeDir, "owner.lock")
			c.StateDir = filepath.Join(path, suffix)
			if suffix == "bind" {
				alias := bindLinkDirectory(t, filepath.Dir(c.GatewayRuntimeDir), t.TempDir())
				c.StateDir = filepath.Join(alias, "runtime", "owner.lock", "inner")
			}
			if suffix == "alias" {
				root := filepath.Dir(c.GatewayRuntimeDir)
				if err := os.Symlink(root, filepath.Join(root, "alias")); err != nil {
					t.Fatal(err)
				}
				c.StateDir = filepath.Join(root, "alias", filepath.Base(c.GatewayRuntimeDir), "owner.lock", "inner")
			}
			prepareLegacyLink(t, c)
			fd, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer fd.Close()
			if err := unix.Flock(int(fd.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			if err := UninstallLink(c); err == nil {
				t.Fatal("ignored busy lock")
			}
			if st, err := CheckLink(c); err != nil || !st.PairValid {
				t.Fatalf("lost pair: %+v %v", st, err)
			}
			if err := unix.Flock(int(fd.Fd()), unix.LOCK_UN); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := UninstallLink(c); err != nil {
					t.Fatal(err)
				}
			}
			info, err := os.Lstat(path)
			prior, e := fd.Stat()
			if err != nil || e != nil || !os.SameFile(info, prior) {
				t.Fatal("replaced lock directory")
			}
		})
	}
	c := testLink(t, "z")
	borrowedNamespaces(t, c)
	if _, err := PrepareLink(c); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(c.GatewayRuntimeDir, "owner.lock")
	if err := os.MkdirAll(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if UninstallLink(c) == nil {
		t.Fatal("accepted foreign directory")
	}
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	if err := UninstallLink(c); err != nil {
		t.Fatal(err)
	}
}

// A rejected stop/repair must leave the running ports usable. Read the
// actual tap, slot and reverse key independently after each call.
func freeTaps(t *testing.T, c LinkConfig) [2]uint32 {
	t.Helper()
	sw, err := vswitch.Open(c.Switch)
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	var result [2]uint32
	for i := uint32(0); i < 2; i++ {
		id := sw.MmapSlots().GetSlot(i).Ifindex
		link, err := findLink(c.SwitchNS, fmt.Sprintf("%s-t%d", c.Switch, i+1))
		if err != nil || link == nil || id == 0 || uint32(link.Attrs().Index) != id || sw.MmapSlots().GetInnerIP(i) != vswitch.InnerIPFree {
			t.Fatalf("slot %d lost free TAP %d: link=%v err=%v", i, id, link, err)
		}
		var owner uint32
		if err := sw.Maps().IfindexToSlot.Lookup(id, &owner); err != nil || owner != i {
			t.Fatalf("reverse[%d]=%d, want %d: %v", id, owner, i, err)
		}
		result[i] = id
	}
	return result
}

func TestLocalLinkManagedPreflight(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "p")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	cfg := testLocalSender(c)
	cfg.NumPorts = 2
	m0, err := vswitch.ParseMgmtExtract(":mg0:169.254.169.254,169.254.169.253")
	must(err)
	m1, err := vswitch.ParseMgmtExtract(":mg1:169.254.169.252")
	must(err)
	cfg.MgmtExtracts = []*vswitch.MgmtExtract{m0, m1}
	start := func() { _, err := StartLocalSwitch(c, cfg); must(err) }
	start()
	reject := func() {
		t.Helper()
		before := freeTaps(t, c)
		for _, f := range []func() error{
			func() error { return StopLocalSwitch(c) },
			func() error {
				return inNamespace(c.OwnerNS, func() error { return vswitch.Stop(c.Switch, vswitch.StopOptions{Force: true}) })
			},
			func() error { _, err := RepairLink(c, cfg); return err },
		} {
			if err := f(); err == nil {
				t.Fatal("accepted ownership conflict")
			}
			if freeTaps(t, c) != before {
				t.Fatal("changed port identity on rejection")
			}
			if l, err := findLink(c.OwnerNS, m0.Dev); err != nil || l == nil {
				t.Fatalf("lost healthy management peer: %v", err)
			}
		}
	}
	dev := cfg.MgmtDeviceName(1)
	dummy(t, c.SwitchNS, dev, true)
	dummy(t, c.SwitchNS, dev, false)
	reject()
	dummy(t, c.SwitchNS, dev, true)
	must(StopLocalSwitch(c))
	start()
	// Reproduce the 3+1 older writer, which published only the first
	// three routes. Preserve a full 2+1 record for the positive control.
	sw, err := vswitch.Open(c.Switch)
	must(err)
	meta := sw.Metadata()
	meta.ManagedPorts = false
	meta.LinkOwner = nil
	meta.WorkerLinks = nil
	original := meta.MgmtExtracts[0].ServiceRoutes
	meta.MgmtExtracts[0].ServiceRoutes = append(original, "169.254.169.251/32")
	must(vswitch.SaveMetadata(sw.Maps().Metadata, meta))
	var last [2]vswitch.MgmtCIDR
	for i := uint32(0); i < 2; i++ {
		sw.MmapSlots().UpdateSlotFields(i, func(s *vswitch.SlotItem) {
			last[i] = s.MgmtCidrsExt[1]
			s.MgmtCidrsExt[1] = s.MgmtCidrs0
		})
	}
	reject()
	meta.MgmtExtracts[0].ServiceRoutes = original
	must(vswitch.SaveMetadata(sw.Maps().Metadata, meta))
	for i := uint32(0); i < 2; i++ {
		sw.MmapSlots().UpdateSlotFields(i, func(s *vswitch.SlotItem) { s.MgmtCidrsExt[1] = last[i] })
	}
	must(sw.Close())
	must(StopLocalSwitch(c))
	for _, dev := range []string{m0.Dev, m1.Dev} {
		if l, err := findLink(c.OwnerNS, dev); err != nil || l != nil {
			t.Fatalf("stale %s: %v", dev, err)
		}
	}
}

func TestLocalLinkManagedLoss(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	for i, scenario := range []string{"repair", "interrupted", "unpublished", "replaced", "borrowed", "held"} {
		for j, where := range []string{"owner", "gateway"} {
			t.Log(scenario, where)
			c := testLink(t, fmt.Sprintf("%d%d", i, j))
			must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
			if scenario == "borrowed" {
				borrowedNamespaces(t, c)
			}
			cfg := testLocalSender(c)
			cfg.NumPorts = 2
			name, ns := c.OwnerNS, ""
			if where == "gateway" {
				name, ns = c.GatewayNS, c.GatewayNS
			}
			me, err := vswitch.ParseMgmtExtract(ns + ":mg0:169.254.169.254")
			must(err)
			cfg.MgmtExtracts = []*vswitch.MgmtExtract{me}
			_, err = StartLocalSwitch(c, cfg)
			must(err)
			before := freeTaps(t, c)
			s, err := readLinkState(c)
			must(err)
			record := &s.Owner
			if where == "gateway" {
				record = &s.Gateway
			}
			var handle netns.NsHandle
			if scenario == "held" {
				handle, err = linkNamespace(name)
				must(err)
			}
			must(netns.DeleteNamed(name))
			if scenario == "held" {
				if _, err := RepairLink(c, cfg); err == nil || freeTaps(t, c) != before {
					t.Fatal("released live links while old namespace held")
				}
				must(handle.Close())
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				l, err := findLink(c.SwitchNS, cfg.MgmtDeviceName(0))
				must(err)
				transit, err := findLink(c.SwitchNS, c.Transit)
				must(err)
				if l == nil && (where == "owner" || transit == nil) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("old namespace not destroyed")
				}
				time.Sleep(10 * time.Millisecond)
			}
			switch scenario {
			case "replaced", "borrowed":
				if scenario == "replaced" {
					must(ensureNamespace(name, &namespaceRecord{}, nil))
				}
				if _, err := RepairLink(c, cfg); err == nil || freeTaps(t, c) != before {
					t.Fatal("accepted unowned namespace change")
				}
				continue
			case "interrupted", "unpublished":
				preflight := func() error {
					_, err := vswitch.ReleasePortsForRepair(c.Switch, c.OwnerNS, map[string]uint64{name: record.Inode})
					return err
				}
				if where == "owner" {
					must(preflight())
				} else {
					must(inNamespace(c.OwnerNS, preflight))
				}
				record.Dev, record.Inode = 0, 0
				must(ensureNamespace(name, record, func() error { return writeLinkState(s) }))
				if scenario == "unpublished" {
					must(netns.DeleteNamed(name))
				}
			}
			_, err = RepairLink(c, cfg)
			must(err)
			freeTaps(t, c)
			if l, err := findLink(name, me.Dev); err != nil || l == nil {
				t.Fatalf("missing restored peer: %v", err)
			}
			must(StopLocalSwitch(c))
		}
	}
}

func TestLocalLinkManagedActivation(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "a")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	_, err := PrepareLink(c)
	must(err)
	cfg := testLocalSender(c)
	cfg.NumPorts = 2
	me, err := vswitch.ParseMgmtExtract(":mg0:169.254.169.254")
	must(err)
	cfg.MgmtExtracts = []*vswitch.MgmtExtract{me}
	start := func() error {
		return inNamespace(c.OwnerNS, func() error { _, err := vswitch.StartReserved(cfg); return err })
	}
	ready := func(want bool) {
		t.Helper()
		s, err := CheckLink(c)
		must(err)
		status := vswitch.StatusOutput{Conditions: s.SwitchConditions}
		if !s.SwitchRunning || status.IsReady() != want {
			t.Fatalf("want ready=%t, got %+v", want, s)
		}
	}
	setPending := func(partial bool) {
		sw, err := vswitch.Open(c.Switch)
		must(err)
		defer sw.Close()
		meta := sw.Metadata()
		meta.ManagedStarting = true
		if partial {
			meta.WorkerLinks = meta.WorkerLinks[:1]
		}
		must(vswitch.SaveMetadata(sw.Maps().Metadata, meta))
	}
	must(start())
	ready(true)
	must(start())
	// Provisioning uses the switch devices, even from outside OwnerNS.
	// A same-named peer in the caller must not be used or modified.
	dummy(t, "", me.Dev, false)
	_, err = vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindTap})
	must(err)
	freeTaps(t, c)
	ready(true)
	if err := vswitch.Stop(c.Switch, vswitch.StopOptions{}); err == nil {
		t.Fatal("cleanup accepted the wrong owner")
	}
	freeTaps(t, c)
	_, err = vswitch.ReleasePorts(c.Switch, vswitch.ReleaseOptions{})
	must(err)
	dummy(t, "", me.Dev, true)
	setPending(false) // all links recorded, services or Transit not yet committed
	ready(false)
	if start() == nil {
		t.Fatal("reused an activation plan")
	}
	if _, err := cfg.WithRetainedTransit(); err == nil {
		t.Fatal("reported pending transit")
	}
	if _, err := vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindTap}); err == nil {
		t.Fatal("provisioned pending switch")
	}
	// Both endpoints exist but the management stamp was not yet written.
	setPending(true)
	_, err = RepairLink(c, cfg)
	must(err)
	ready(true)
	_, err = vswitch.ReleasePorts(c.Switch, vswitch.ReleaseOptions{})
	must(err)
	dummy(t, c.SwitchNS, cfg.MgmtDeviceName(0), true)
	setPending(true) // interrupted after creating the anchor
	ready(false)
	if start() == nil {
		t.Fatal("reused anchor-only activation")
	}
	must(StopLocalSwitch(c))
	must(start())
	ready(true)
	dummy(t, c.SwitchNS, cfg.MgmtDeviceName(0), true)
	ready(false)
	if start() == nil {
		t.Fatal("reused a switch with missing management")
	}
	_, err = RepairLink(c, cfg)
	must(err)
	ready(true)
	must(StopLocalSwitch(c))
}

func TestLocalLinkManagedPortRoles(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	for i, mode := range []vswitch.PortKind{vswitch.PortKindTap, vswitch.PortKindVeth} {
		c := testLink(t, fmt.Sprintf("c%d", i))
		must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
		_, err := PrepareLink(c)
		must(err)
		cfg := testLocalSender(c)
		cfg.NumPorts = 2
		cfg.PortNetNS = c.GatewayNS
		dev := cfg.TapDeviceName(0)
		if mode == vswitch.PortKindVeth {
			dev = cfg.PeerDeviceName(0)
		}
		opts := vswitch.ProvisionOptions{Mode: mode, Port: 1}
		for _, ns := range []string{c.SwitchNS, c.OwnerNS} {
			me, err := vswitch.ParseMgmtExtract(ns + ":" + dev + ":169.254.169.254")
			must(err)
			cfg.MgmtExtracts = []*vswitch.MgmtExtract{me}
			must(inNamespace(c.OwnerNS, func() error { _, err := vswitch.StartReserved(cfg); return err }))
			before, err := findLink(ns, dev)
			must(err)
			_, err = vswitch.ProvisionPorts(c.Switch, opts)
			if ns == c.SwitchNS {
				if err == nil {
					t.Fatalf("adopted management peer %s", dev)
				}
				if !strings.Contains(err.Error(), "cannot verify managed") && !strings.Contains(err.Error(), "not the expected managed port") {
					t.Fatalf("unexpected rejection: %v", err)
				}
				sw, err := vswitch.Open(c.Switch)
				must(err)
				var owner uint32
				if sw.MmapSlots().GetInnerIP(0) != vswitch.InnerIPReserved || sw.MmapSlots().GetSlot(0).Ifindex != 0 || !errors.Is(sw.Maps().IfindexToSlot.Lookup(uint32(before.Attrs().Index), &owner), ebpf.ErrKeyNotExist) {
					t.Fatal("changed slot or reverse key")
				}
				must(sw.Close())
				must(inNamespace(ns, func() error {
					qs, err := netlink.QdiscList(before)
					if err != nil {
						return err
					}
					for _, q := range qs {
						if q.Type() == "clsact" {
							return errors.New("modified management qdisc")
						}
					}
					return nil
				}))
			} else {
				must(err)
				first, err := findLink(c.SwitchNS, dev)
				must(err)
				_, err = vswitch.Reserve(c.Switch, vswitch.ReserveOptions{Port: 1})
				must(err)
				_, err = vswitch.ProvisionPorts(c.Switch, opts)
				must(err)
				again, err := findLink(c.SwitchNS, dev)
				must(err)
				if again == nil || first == nil || again.Attrs().Index != first.Attrs().Index {
					t.Fatal("did not reuse original device")
				}
			}
			_, err = vswitch.ReleasePorts(c.Switch, vswitch.ReleaseOptions{})
			must(err)
			after, err := findLink(ns, dev)
			must(err)
			if after == nil || after.Attrs().Index != before.Attrs().Index {
				t.Fatal("removed management peer")
			}
			must(StopLocalSwitch(c))
		}
	}
}

func TestLocalLinkManagedReservedVeth(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "r")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	cfg := testLocalSender(c)
	cfg.NumPorts = 2
	cfg.PortNetNS = c.GatewayNS
	cfg.DefaultMode = vswitch.PortKindVeth
	_, err := StartLocalSwitch(c, cfg)
	must(err)
	sw, err := vswitch.Open(c.Switch)
	must(err)
	defer sw.Close()
	index := sw.MmapSlots().GetSlot(0).Ifindex
	reverse := sw.Maps().IfindexToSlot
	mapping := func() (uint32, bool) {
		t.Helper()
		var owner uint32
		err := reverse.Lookup(index, &owner)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, false
		}
		must(err)
		return owner, true
	}
	provision := func() error {
		_, err := vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindVeth, Port: 1})
		return err
	}
	reject := func() {
		t.Helper()
		owner, present := mapping()
		if err := provision(); err == nil || sw.MmapSlots().GetInnerIP(0) != vswitch.InnerIPReserved || sw.MmapSlots().GetSlot(0).Ifindex != index {
			t.Fatalf("unexpected reuse: %v", err)
		}
		if got, ok := mapping(); got != owner || ok != present {
			t.Fatal("changed reverse key on failed reuse")
		}
	}
	// A switch-side veth can still be DOWN before the first slot write.
	_, err = sw.Reserve(vswitch.ReserveOptions{Port: 1})
	must(err)
	must(reverse.Delete(index))
	sw.MmapSlots().GetSlot(0).Ifindex = 0
	must(setManagedPortDown(c, cfg.PeerDeviceName(0)))
	must(provision())
	if peer, err := findLink(c.SwitchNS, cfg.PeerDeviceName(0)); err != nil || peer == nil || peer.Attrs().Flags&net.FlagUp == 0 {
		t.Fatalf("veth remains down: %v", err)
	}
	// Renaming in the port namespace is not a guest handoff.
	_, err = sw.Reserve(vswitch.ReserveOptions{Port: 1})
	must(err)
	name := cfg.PortDeviceName(0)
	rename := func(from, to string) error {
		return inNamespace(c.GatewayNS, func() error {
			l, err := netlink.LinkByName(from)
			if err != nil {
				return err
			}
			if err := netlink.LinkSetDown(l); err != nil {
				return err
			}
			return netlink.LinkSetName(l, to)
		})
	}
	must(rename(name, "renamed"))
	reject()
	must(rename("renamed", name))
	must(provision())
	// Force-reserve leaves the guest endpoint where it was attached.
	_, err = sw.Attach(vswitch.AttachOptions{Port: 1, InnerIP: net.ParseIP("169.254.1.1"), ToNetNS: c.OwnerNS})
	must(err)
	_, err = sw.Reserve(vswitch.ReserveOptions{Port: 1, Force: true})
	must(err)
	// An unrelated device in the original namespace is a conflict.
	dummy(t, c.GatewayNS, name, false)
	reject()
	dummy(t, c.GatewayNS, name, true)
	must(reverse.Delete(index))
	reject()
	must(reverse.Put(index, uint32(1)))
	reject()
	must(reverse.Put(index, uint32(0)))
	must(provision())
	if owner, ok := mapping(); !ok || owner != 0 {
		t.Fatal("lost the original reverse key")
	}
	if sw.MmapSlots().GetInnerIP(0) != vswitch.InnerIPFree || sw.MmapSlots().GetSlot(0).Ifindex != index {
		t.Fatal("did not preserve the original port")
	}
	if l, err := findLink(c.OwnerNS, name); err != nil || l == nil {
		t.Fatalf("guest endpoint moved: %v", err)
	}
	opts := vswitch.AttachOptions{Port: 1, InnerIP: net.ParseIP("169.254.1.2"), ToNetNS: c.OwnerNS}
	if _, err := sw.Attach(opts); err == nil {
		t.Fatal("explicit move silently used a different port")
	}
	opts.Port = 0
	// The original peer is still in the guest. A same-name device
	// appearing after provision must never be handed to another guest.
	guest := c.Switch + "-guest"
	must(ensureNamespace(guest, &namespaceRecord{}, nil))
	defer netns.DeleteNamed(guest)
	dummy(t, c.GatewayNS, name, false)
	foreign, err := findLink(c.GatewayNS, name)
	must(err)
	conflict := opts
	conflict.ToNetNS = guest
	if _, err = sw.Attach(conflict); err == nil || sw.MmapSlots().CountFreeSlots() != 2 {
		t.Fatalf("attached a replacement or leaked the claim: %v", err)
	}
	unchanged, err := findLink(c.GatewayNS, name)
	must(err)
	if unchanged == nil || foreign == nil || unchanged.Attrs().Index != foreign.Attrs().Index {
		t.Fatal("foreign device moved")
	}
	dummy(t, c.GatewayNS, name, true)
	for range 3 {
		got, err := sw.Attach(opts)
		must(err)
		if got.Port != 2 || sw.MmapSlots().GetInnerIP(0) != vswitch.InnerIPFree {
			t.Fatalf("unexpected automatic allocation: %+v", got)
		}
		must(sw.Detach(vswitch.DetachOptions{Port: 2, FromNetNS: c.OwnerNS}))
	}
	opts.Port, opts.SkipDevice = 1, true
	got, err := sw.Attach(opts)
	must(err)
	if got.Port != 1 {
		t.Fatal("lost in-place repair")
	}
	must(sw.Detach(vswitch.DetachOptions{Port: 1, SkipDevice: true}))
	must(StopLocalSwitch(c))
}

func TestLocalLinkManagedUnpublishedPort(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "u")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	cfg := testLocalSender(c)
	cfg.NumPorts = 1
	cfg.PortNetNS = c.GatewayNS
	opts := vswitch.ProvisionOptions{Mode: vswitch.PortKindTap, Port: 1}
	provision := func() error { _, err := vswitch.ProvisionPorts(c.Switch, opts); return err }
	device := func() netlink.Link {
		t.Helper()
		l, err := findLink(c.SwitchNS, cfg.TapDeviceName(0))
		must(err)
		return l
	}
	// Recreate the two crash windows around the slot index and mode writes.
	interrupt := func(keepIndex bool) int {
		t.Helper()
		sw, err := vswitch.Open(c.Switch)
		must(err)
		defer sw.Close()
		_, err = sw.Reserve(vswitch.ReserveOptions{Port: 1})
		must(err)
		slot := sw.MmapSlots().GetSlot(0)
		idx := slot.Ifindex
		must(sw.Maps().IfindexToSlot.Delete(idx))
		if !keepIndex {
			slot.Ifindex = 0
		}
		slot.Mode = uint8(vswitch.PortKindVeth)
		return int(idx)
	}
	_, err := StartLocalSwitch(c, cfg)
	must(err)
	idx := interrupt(false)
	removeTapIngress(t, c, cfg.TapDeviceName(0))
	if err := provision(); err != nil {
		t.Errorf("retry unpublished TAP: %v", err)
	} else {
		if l := device(); l == nil || l.Attrs().Index != idx {
			t.Fatal("replaced owned TAP")
		}
		interrupt(true)
		must(provision())
		interrupt(false)
	}
	must(StopLocalSwitch(c))
	if device() != nil {
		t.Fatal("unpublished TAP still present after Stop")
	}
	_, err = StartLocalSwitch(c, cfg)
	must(err)
	interrupt(false)
	_, err = RepairLink(c, cfg)
	must(err)
	if device() == nil {
		t.Fatal("repair failed to recreate TAP")
	}
	interrupt(true)
	link := device()
	alias := link.Attrs().Alias
	setAlias := func(value string) error {
		return inNamespace(c.SwitchNS, func() error { return netlink.LinkSetAlias(link, value) })
	}
	for _, other := range []string{"", "different-owner"} {
		must(setAlias(other))
		if provision() == nil || StopLocalSwitch(c) == nil || device() == nil {
			t.Fatal("claimed or removed an unowned TAP")
		}
	}
	must(setAlias(alias))
	must(provision())
	interrupt(false)
	must(inNamespace(c.OwnerNS, func() error { return vswitch.StopReleased(c.Switch) }))
	if device() != nil {
		t.Fatal("direct StopReleased left owned TAP")
	}
	must(StopLocalSwitch(c))
}

func setManagedPortDown(c LinkConfig, name string) error {
	return inNamespace(c.SwitchNS, func() error {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		return netlink.LinkSetDown(l)
	})
}

func removeTapIngress(t *testing.T, c LinkConfig, name string) {
	t.Helper()
	err := inNamespace(c.SwitchNS, func() error {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		qs, err := netlink.QdiscList(l)
		if err != nil {
			return err
		}
		for _, q := range qs {
			if q.Type() == "clsact" {
				return netlink.QdiscDel(q)
			}
		}
		return errors.New("missing clsact")
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLocalLinkManagedTapIngress(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "b")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	cfg := testLocalSender(c)
	cfg.NumPorts = 2
	_, err := StartLocalSwitch(c, cfg)
	must(err)
	ready := func(want bool) {
		t.Helper()
		s, err := vswitch.Status(c.Switch)
		must(err)
		if s.IsReady() != want {
			t.Fatalf("ready=%v, want %v: %+v", s.IsReady(), want, s.Conditions)
		}
		if !want {
			for _, cond := range s.Conditions {
				if cond.Reason == "IngressBlockMissing" {
					return
				}
			}
			t.Fatalf("unexpected conditions: %+v", s.Conditions)
		}
	}
	ready(true)
	name := cfg.TapDeviceName(0)
	removeTapIngress(t, c, name)
	ready(false)
	l, err := findLink(c.SwitchNS, name)
	must(err)
	must(inNamespace(c.SwitchNS, func() error { return cnl.AddClsactWithBlock(l.Attrs().Index, vswitch.PortIngressBlockID+1) }))
	ready(false)
	removeTapIngress(t, c, name)
	_, err = vswitch.Reserve(c.Switch, vswitch.ReserveOptions{Port: 1})
	must(err)
	must(setManagedPortDown(c, name))
	_, err = vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindTap, Port: 1})
	must(err)
	ready(true)
	// A retained switch predating port markers must also restore IFF_UP.
	sw, err := vswitch.Open(c.Switch)
	must(err)
	meta := sw.Metadata()
	meta.ManagedPorts = false
	must(vswitch.SaveMetadata(sw.Maps().Metadata, meta))
	must(sw.Close())
	_, err = vswitch.Reserve(c.Switch, vswitch.ReserveOptions{Port: 1})
	must(err)
	must(setManagedPortDown(c, name))
	_, err = vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindTap, Port: 1})
	must(err)
	ready(true)
	cfg.DefaultMode = vswitch.PortKind(99)
	cfg.PortNetNS = c.GatewayNS
	if _, err := RepairLink(c, cfg); err == nil {
		t.Fatal("accepted invalid repair mode")
	}
	if after, err := findLink(c.SwitchNS, name); err != nil || after == nil || after.Attrs().Index != l.Attrs().Index {
		t.Fatalf("repair modified old TAP: %v", err)
	}
	ready(true)
	must(StopLocalSwitch(c))
}

func TestLocalLinkManagedPendingSlots(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "z")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	_, err := PrepareLink(c)
	must(err)
	cfg := testLocalSender(c)
	cfg.NumPorts = 1
	start := func() error {
		return inNamespace(c.OwnerNS, func() error { _, err := vswitch.StartReserved(cfg); return err })
	}
	for _, resume := range []bool{false, true} {
		must(start())
		sw, err := vswitch.Open(c.Switch)
		must(err)
		pending := *sw.Metadata()
		pending.ManagedStarting = true
		must(vswitch.SaveMetadata(sw.Maps().Metadata, &pending))
		if !sw.MmapSlots().TryUnreserve(0) {
			t.Fatal("expected reserved slot")
		}
		must(sw.Close())
		sw, err = vswitch.Open(c.Switch)
		must(err)
		opts := vswitch.AttachOptions{Port: 1, InnerIP: net.ParseIP("169.254.1.2")}
		if _, err = sw.Attach(opts); err == nil {
			t.Fatal("claimed pending port")
		}
		status, err := sw.Status()
		must(err)
		if status.IsReady() || status.PortsAvailable != 0 || status.PortsUsed != 0 || start() == nil {
			t.Fatalf("pending switch admitted work: %+v", status)
		}
		if _, err := cfg.WithRetainedTransit(); err == nil {
			t.Fatal("consumed a pending static Transit")
		}
		if _, err := vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindTap}); err == nil {
			t.Fatal("provisioned a pending slot")
		}
		if resume {
			pending.ManagedStarting = false
			must(vswitch.SaveMetadata(sw.Maps().Metadata, &pending))
			_, err = sw.Reserve(vswitch.ReserveOptions{Port: 1})
			must(err)
			_, err = vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindTap})
			must(err)
			status, err = sw.Status()
			must(err)
			if !status.IsReady() || status.PortsAvailable != 1 {
				t.Fatalf("pending handle did not refresh: %+v", status)
			}
			_, err = sw.Attach(opts)
			must(err)
			must(sw.Detach(vswitch.DetachOptions{Port: 1, SkipDevice: true}))
		}
		must(sw.Close())
		must(StopLocalSwitch(c))
	}
}

func TestLocalLinkManagedTransitDrift(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "d")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	_, err := PrepareLink(c)
	must(err)
	cfg := testLocalSender(c)
	cfg.NumPorts = 1
	must(inNamespace(c.OwnerNS, func() error { _, err := vswitch.StartReserved(cfg); return err }))
	check := func(want bool) {
		t.Helper()
		status, err := vswitch.Status(c.Switch)
		must(err)
		if status.IsReady() != want {
			t.Errorf("want ready=%v, got %+v", want, status.Conditions)
		}
		if !want {
			for _, c := range status.Conditions {
				if c.Type == vswitch.ConditionTransitDeviceReady && c.Reason == "TransitAddressMismatch" {
					return
				}
			}
			t.Errorf("no address diagnostic: %+v", status.Conditions)
		}
	}
	change := func(cidr string, add bool) error {
		return inNamespace(c.SwitchNS, func() error {
			l, err := netlink.LinkByName(c.Transit)
			if err != nil {
				return err
			}
			a, err := netlink.ParseAddr(cidr)
			if err != nil {
				return err
			}
			if add {
				return netlink.AddrAdd(l, a)
			}
			return netlink.AddrDel(l, a)
		})
	}
	const expected = "198.18.0.2/24"
	for _, provision := range []bool{false, true} {
		if provision {
			_, err := vswitch.ProvisionPorts(c.Switch, vswitch.ProvisionOptions{Mode: vswitch.PortKindTap})
			must(err)
		}
		check(true)
		must(change(expected, false))
		check(false)
		must(change("198.18.0.2/25", true))
		check(false)
		must(change("198.18.0.2/25", false))
		must(change("198.18.0.3/24", true))
		check(false)
		must(change(expected, true))
		check(true)
		must(change("198.18.0.3/24", false))
		// Removing the primary address can also remove secondary addresses.
		if err := change(expected, true); err != nil && !errors.Is(err, unix.EEXIST) {
			t.Fatal(err)
		}
		check(true)
	}
	must(StopLocalSwitch(c))
}

func TestLocalLinkManagedRepairCollision(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "m")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	cfg := testLocalSender(c)
	cfg.NumPorts = 2
	me, err := vswitch.ParseMgmtExtract(":mg0:169.254.169.254")
	must(err)
	cfg.MgmtExtracts = []*vswitch.MgmtExtract{me}
	_, err = StartLocalSwitch(c, cfg)
	must(err)
	before := freeTaps(t, c)
	peer, err := findLink(c.OwnerNS, "mg0")
	must(err)
	pair, err := findLink(c.GatewayNS, c.Gateway)
	must(err)
	for _, tc := range []struct {
		mode    vswitch.PortKind
		ns, dev string
	}{
		{vswitch.PortKindTap, c.SwitchNS, cfg.TapDeviceName(2)},
		{vswitch.PortKindVeth, c.SwitchNS, cfg.PeerDeviceName(2)},
		{vswitch.PortKindVeth, c.GatewayNS, cfg.PortDeviceName(2)},
	} {
		next := *cfg
		next.NumPorts, next.DefaultMode, next.PortNetNS = 3, tc.mode, c.GatewayNS
		dummy(t, tc.ns, tc.dev, false)
		foreign, err := findLink(tc.ns, tc.dev)
		must(err)
		if _, err = RepairLink(c, &next); err == nil || !strings.Contains(err.Error(), tc.dev) {
			t.Fatalf("repair did not diagnose %s: %v", tc.dev, err)
		}
		unchanged, err := findLink(tc.ns, tc.dev)
		must(err)
		gateway, err := findLink(c.GatewayNS, c.Gateway)
		must(err)
		if foreign == nil || unchanged == nil || unchanged.Attrs().Index != foreign.Attrs().Index || gateway == nil || gateway.Attrs().Index != pair.Attrs().Index || freeTaps(t, c) != before {
			t.Fatalf("collision on %s disrupted old deployment", tc.dev)
		}
		dummy(t, tc.ns, tc.dev, true)
	}
	replacement, err := vswitch.ParseMgmtExtract(":mg1:169.254.169.254")
	must(err)
	cfg.MgmtExtracts = []*vswitch.MgmtExtract{replacement}
	for _, ns := range []string{c.OwnerNS, c.GatewayNS} {
		replacement.NetNS = ns
		if ns == c.OwnerNS {
			replacement.NetNS = ""
		}
		dummy(t, ns, "mg1", false)
		if _, err := RepairLink(c, cfg); err == nil {
			t.Fatal("accepted occupied target")
		}
		got, err := findLink(c.OwnerNS, "mg0")
		must(err)
		gateway, err := findLink(c.GatewayNS, c.Gateway)
		must(err)
		if got == nil || got.Attrs().Index != peer.Attrs().Index || gateway == nil || gateway.Attrs().Index != pair.Attrs().Index || freeTaps(t, c) != before {
			t.Fatal("repair disrupted existing devices")
		}
		dummy(t, ns, "mg1", true)
	}
	_, err = RepairLink(c, cfg)
	must(err)
	_, err = RepairLink(c, cfg)
	must(err)
	must(StopLocalSwitch(c))
}

func TestLocalLinkManagedRetainedIdentity(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "i")
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	cfg := testLocalSender(c)
	cfg.NumPorts = 1
	_, err := StartLocalSwitch(c, cfg)
	must(err)
	me, err := vswitch.ParseMgmtExtract(":mg0:169.254.169.254")
	must(err)
	for name, change := range map[string]func(*vswitch.Config){
		"switch MAC": func(q *vswitch.Config) { q.MACAddr = net.HardwareAddr{2, 0, 0, 0, 0, 7} },
		"port MAC":   func(q *vswitch.Config) { q.PortMAC = net.HardwareAddr{2, 0, 0, 0, 0, 8} },
		"source": func(q *vswitch.Config) {
			q.TransitAddr = &net.IPNet{IP: net.ParseIP("198.18.0.3"), Mask: net.CIDRMask(24, 32)}
		},
		"next hop":   func(q *vswitch.Config) { q.TransitNexthop = net.ParseIP("198.18.0.9") },
		"management": func(q *vswitch.Config) { q.MgmtExtracts = []*vswitch.MgmtExtract{me} },
	} {
		q := *cfg
		change(&q)
		if _, err := vswitch.StartReserved(&q); !vswitch.IsConfigMismatch(err) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := q.WithRetainedTransit(); !vswitch.IsConfigMismatch(err) {
			t.Errorf("retained %s: %v", name, err)
		}
	}
	_, err = vswitch.StartReserved(cfg)
	must(err)
	must(StopLocalSwitch(c))
}

func TestLocalLinkManagedStoppedRepair(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	for i, stop := range []bool{false, true} {
		c := testLink(t, fmt.Sprintf("z%d", i))
		must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
		cfg := testLocalSender(c)
		cfg.NumPorts = 1
		if stop {
			_, err := StartLocalSwitch(c, cfg)
			must(err)
			must(StopLocalSwitch(c))
		} else {
			_, err := PrepareLink(c)
			must(err)
		}
		pair, err := findLink(c.GatewayNS, c.Gateway)
		must(err)
		state := filepath.Join(c.StateDir, "state.json")
		before, err := os.ReadFile(state)
		must(err)
		me, err := vswitch.ParseMgmtExtract(":mg1:169.254.169.254")
		must(err)
		cfg.MgmtExtracts = []*vswitch.MgmtExtract{me}
		dummy(t, c.OwnerNS, "mg1", false)
		for range 2 {
			_, err = RepairLink(c, cfg)
			if err == nil || !strings.Contains(err.Error(), "mg1") || !strings.Contains(err.Error(), "occupied") {
				t.Errorf("stopped=%t conflict: %v", stop, err)
			}
			now, err := findLink(c.GatewayNS, c.Gateway)
			must(err)
			data, err := os.ReadFile(state)
			must(err)
			if now == nil || now.Attrs().Index != pair.Attrs().Index || !bytes.Equal(data, before) {
				t.Errorf("stopped=%t repair changed original installation", stop)
				break
			}
		}
		dummy(t, c.OwnerNS, "mg1", true)
		_, err = RepairLink(c, cfg)
		must(err)
		must(StopLocalSwitch(c))
	}
}

func TestLocalLinkManagedOwnerPortName(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := testLink(t, "a")
	cfg := testLocalSender(c)
	cfg.NumPorts = 1
	cfg.DefaultMode = vswitch.PortKindVeth
	c.Transit = cfg.PortDeviceName(0)
	cfg.TransitDev = c.Transit
	must(ensureNamespace(c.SwitchNS, &namespaceRecord{}, nil))
	must(ensureNamespace(c.OwnerNS, &namespaceRecord{}, nil))
	alias := filepath.Join("/var/run/netns", c.Name+"alias")
	must(os.WriteFile(alias, nil, 0600))
	must(unix.Mount(filepath.Join("/var/run/netns", c.OwnerNS), alias, "", unix.MS_BIND, ""))
	for _, ports := range []string{c.OwnerNS, filepath.Base(alias)} {
		cfg.PortNetNS = ports
		if err := checkSwitchConfig(c, cfg, true); err == nil || !strings.Contains(err.Error(), c.Transit) {
			t.Errorf("accepted %s collision in %s: %v", c.Transit, ports, err)
		}
	}
	must(unix.Unmount(alias, 0))
	must(os.Remove(alias))
	cfg.PortNetNS = c.GatewayNS
	_, err := StartLocalSwitch(c, cfg)
	must(err)
	st, err := CheckLink(c)
	must(err)
	if !st.PairValid || !st.SwitchRunning {
		t.Fatal("distinct port namespace rejected")
	}
	must(StopLocalSwitch(c))
}

func TestLocalLinkReloadIdentity(t *testing.T) {
	must := privateSwitch(t)
	if must == nil {
		return
	}
	c := validConfig()
	c.Interfaces = append(c.Interfaces, Interface{Name: "backup", Address: "192.0.3.1/24", MTU: 1500})
	add := func(name string) {
		dev := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: 1500, HardwareAddr: net.HardwareAddr{2, 1, 2, 3, 4, name[0]}}}
		must(netlink.LinkAdd(dev))
		must(netlink.LinkSetUp(dev))
	}
	for _, i := range c.Interfaces {
		add(i.Name)
	}
	next, err := snapshotConfig(c)
	must(err)
	p := &next.Areas[0].Pools[0]
	p.Interface, p.Addresses, p.NextHop = "backup", StringSet{"192.0.3.1"}, "192.0.3.2"
	must(c.Validate())
	must(next.Validate())
	replace := func() {
		dev, err := netlink.LinkByName("backup")
		must(err)
		must(netlink.LinkDel(dev))
		add("backup")
	}
	for _, order := range []string{"unchanged", "tick", "reload", "stage"} {
		ids, err := interfaceIdentities(c)
		must(err)
		shared := &sharedGateways{}
		failed := map[string]bool{}
		runner := &recordingRunner{}
		var control Runner = runner
		if order == "stage" {
			control = &replaceOnStage{Runner: runner, replace: replace}
		}
		engine, err := NewEngine(c, control)
		must(err)
		if order == "tick" || order == "reload" {
			replace()
		}
		if order == "tick" {
			must(shared.checkHealth(t.Context(), engine, &c, ids, failed, io.Discard))
		}
		_, rejected, fatal := shared.reload(t.Context(), engine, &c, &c, &next, ids, failed, io.Discard)
		must(fatal)
		if order == "unchanged" {
			must(rejected)
		} else if rejected == nil {
			t.Fatalf("%s accepted a new interface", order)
		}
		if order != "unchanged" && !failed["backup"] {
			t.Fatalf("%s left a replaced interface enabled until the next health check", order)
		}
		must(shared.checkHealth(t.Context(), engine, &c, ids, failed, io.Discard))
		transcript := strings.Join(runner.commands, "\n")
		if strings.Contains(transcript, "egress-geneve commit") != (order == "unchanged") ||
			failed["backup"] != (order != "unchanged") || len(failed) > 1 {
			t.Fatalf("%s: %v %v", order, failed, runner.commands)
		}
		if order != "unchanged" {
			_, rejected, fatal = shared.reload(t.Context(), engine, &c, &c, &c, ids, failed, io.Discard)
			must(fatal)
			must(rejected)
			if strings.Count(strings.Join(runner.commands, "\n"), "set interface state host-backup down") != 1 {
				t.Fatal("lost isolation")
			}
		}
	}
}

type replaceOnStage struct {
	Runner
	replace func()
}

func (r *replaceOnStage) Run(ctx context.Context, command string) (string, error) {
	if r.replace != nil && strings.HasPrefix(command, "egress-policy route ") {
		r.replace()
		r.replace = nil
	}
	return r.Runner.Run(ctx, command)
}
