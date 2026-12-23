package egress

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/kuasar-sandbox/connector/pkg/vswitch"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type LinkConfig struct {
	Name              string `json:"name"`
	OwnerNS           string `json:"owner_netns"`
	GatewayNS         string `json:"gateway_netns"`
	SwitchNS          string `json:"switch_netns"`
	Switch            string `json:"switch"`
	Transit           string `json:"transit"`
	Gateway           string `json:"gateway"`
	MTU               int    `json:"mtu"`
	StateDir          string `json:"state_dir"`
	GatewayRuntimeDir string `json:"gateway_runtime_dir"`
}
type namespaceRecord struct {
	Created bool   `json:"created"`
	Dev     uint64 `json:"dev"`
	Inode   uint64 `json:"inode"`
}
type linkState struct {
	Config         LinkConfig `json:"config"`
	Owner, Gateway namespaceRecord
	Installed      bool             `json:"installed"`
	PendingMAC     net.HardwareAddr `json:"pending_mac,omitempty"`
}
type LinkStatus struct {
	Owned            bool                `json:"owned"`
	SwitchEndpoint   string              `json:"switch_endpoint"`
	GatewayEndpoint  bool                `json:"gateway_endpoint"`
	PairValid        bool                `json:"pair_valid"`
	SwitchRunning    bool                `json:"switch_running"`
	ActivePorts      uint32              `json:"active_ports"`
	RecoveryRequired bool                `json:"recovery_required"`
	SwitchConditions []vswitch.Condition `json:"switch_conditions,omitempty"`
}

func (c *LinkConfig) Validate() error {
	for _, v := range []string{c.Name, c.GatewayNS, c.SwitchNS, c.Switch, c.Transit, c.Gateway} {
		if !identifier.MatchString(v) {
			return fmt.Errorf("invalid local link identifier %q", v)
		}
	}
	if c.OwnerNS != "" && !identifier.MatchString(c.OwnerNS) {
		return errors.New("invalid owner namespace")
	}
	if c.OwnerNS == c.GatewayNS || c.OwnerNS == c.SwitchNS || c.GatewayNS == c.SwitchNS || c.Transit == c.Gateway {
		return errors.New("local attachment requires distinct namespaces and endpoints")
	}
	if len(c.Transit) > 15 || len(c.Gateway) > 15 || c.MTU < 128 || c.MTU > 65535 {
		return errors.New("invalid local link device name or MTU")
	}
	if c.StateDir == "" {
		c.StateDir = filepath.Join("/run/connector-egress-links", c.Name)
	}
	for _, p := range []string{c.StateDir, c.GatewayRuntimeDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			return errors.New("link state and gateway runtime require absolute private directories")
		}
	}
	return nil
}

// PlannedChild returns the first component below root, "." for root itself,
// or "" for a path outside it. Both absolute paths may have missing tails.
// Callers validate directory permissions and symlinks separately. Compare
// existing ancestors by identity because EvalSymlinks cannot see bind mounts.
func PlannedChild(root, path string) (string, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(path) {
		return "", errors.New("expected absolute paths")
	}
	root, path = filepath.Clean(root), filepath.Clean(path)
	// Even a lexical descendant can cross a bind mount back to root.
	// Start from the leaf and prefer the closest matching directory.
	base := root
	info, err := os.Stat(base)
	for errors.Is(err, os.ErrNotExist) && base != "/" {
		base = filepath.Dir(base)
		info, err = os.Stat(base)
	}
	if err != nil {
		return "", err
	}
	for dir := path; ; dir = filepath.Dir(dir) {
		cur, err := os.Stat(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", err
		}
		if err == nil && os.SameFile(info, cur) {
			tail, err := filepath.Rel(dir, path)
			if err != nil {
				return "", err
			}
			rel, err := filepath.Rel(root, filepath.Join(base, tail))
			if err != nil || !filepath.IsLocal(rel) {
				return "", err
			}
			first, _, _ := strings.Cut(rel, "/")
			return first, nil
		}
		if dir == "/" {
			return "", nil
		}
	}
}

// Resolve the existing parent even when the last several components
// do not exist yet. Keep the configured spelling for durable ownership.
func plannedDirectory(path string) (string, error) {
	if strings.Contains(path+"/", "/../") {
		return "", fmt.Errorf("ambiguous directory %s", path)
	}
	base := filepath.Clean(path)
	var suffix string
	for {
		_, err := os.Lstat(base)
		if err == nil {
			if suffix == "" {
				if err := checkPrivateDirectory(base); err != nil {
					return "", err
				}
			}
			resolved, err := filepath.EvalSymlinks(base)
			if err != nil {
				return "", err
			}
			parent, err := os.Stat(resolved)
			if err != nil {
				return "", err
			}
			if !parent.IsDir() {
				return "", fmt.Errorf("directory parent %s is not a directory", base)
			}
			return filepath.Join(resolved, suffix), nil
		}
		if !errors.Is(err, os.ErrNotExist) || base == "/" {
			return "", err
		}
		suffix = filepath.Join(filepath.Base(base), suffix)
		base = filepath.Dir(base)
	}
}

// These names are written or locked by the Gateway supervisor.
var gatewayRuntimeFiles = []string{"owner.lock", "pid", "status.json", "startup.conf", "shared.json"}

// ValidateForPrepare rejects conflicts before creating a directory or a
// namespace. Keep reading older records for check, stop and uninstall.
func (c *LinkConfig) ValidateForPrepare() error {
	if err := c.Validate(); err != nil {
		return err
	}
	state, err := plannedDirectory(c.StateDir)
	if err != nil {
		return err
	}
	runtimeDir, err := plannedDirectory(c.GatewayRuntimeDir)
	if err != nil {
		return err
	}
	for _, set := range []struct {
		dir, other string
		files      []string
	}{
		{state, runtimeDir, []string{"lock", "state.json"}},
		{runtimeDir, state, gatewayRuntimeFiles},
	} {
		for _, root := range []string{"/run/netns", "/var/run/netns"} {
			name, err := PlannedChild(root, set.dir)
			if err != nil {
				return err
			}
			if name != "" && (name == "." || name == c.OwnerNS || name == c.GatewayNS || name == c.SwitchNS) {
				return fmt.Errorf("local link directory %s conflicts with namespace %s", set.dir, name)
			}
		}
		first, err := PlannedChild(set.dir, set.other)
		if err != nil {
			return err
		}
		for _, name := range set.files {
			path := filepath.Join(set.dir, name)
			if first == name {
				return fmt.Errorf("local link directory %s conflicts with file %s", set.other, path)
			}
			info, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("local link and gateway require a regular file at %s", path)
			}
		}
	}
	return nil
}

func LoadLink(path string) (LinkConfig, error) {
	var c LinkConfig
	f, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer f.Close()
	if e = Decode(f, &c); e != nil {
		return c, e
	}
	return c, c.Validate()
}
func linkLock(c LinkConfig) (*os.File, error) {
	if err := privateDirectory(c.StateDir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(c.StateDir, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func readLinkState(c LinkConfig) (*linkState, error) {
	f, err := os.Open(filepath.Join(c.StateDir, "state.json"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var s linkState
	if err = Decode(f, &s); err != nil {
		return nil, err
	}
	if s.Config != c {
		return nil, errors.New("existing link state belongs to a different configuration")
	}
	return &s, nil
}
func writeLinkState(s *linkState) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Config.StateDir, ".state-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(s.Config.StateDir, "state.json")); err != nil {
		return err
	}
	dir, err := os.Open(s.Config.StateDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func namespaceIdentity(ns netns.NsHandle) (namespaceRecord, error) {
	kind, err := unix.IoctlRetInt(int(ns), unix.NS_GET_NSTYPE)
	if err != nil {
		return namespaceRecord{}, err
	}
	if kind != unix.CLONE_NEWNET {
		return namespaceRecord{}, errors.New("expected a network namespace")
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(ns), &st); err != nil {
		return namespaceRecord{}, err
	}
	return namespaceRecord{Dev: uint64(st.Dev), Inode: st.Ino}, nil
}

// An empty owner uses the deployment manager's current, retained namespace.
// Its inode is recorded and verified just like a named owner on every operation.
func linkNamespace(name string) (netns.NsHandle, error) {
	if name == "" {
		return netns.Get()
	}
	return netns.GetFromName(name)
}
func ensureNamespace(name string, record *namespaceRecord, persist func() error) error {
	ns, err := linkNamespace(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		if record.Inode != 0 {
			return fmt.Errorf("managed namespace %s disappeared; explicit repair required", name)
		}
		// Create an anonymous namespace on a dedicated OS thread. Until
		// publication a crash only releases the thread and its handle.
		// Persist the actual identity before iproute2 exposes any name.
		return namespaceThread(func() error {
			created, err := netns.New()
			if err != nil {
				return err
			}
			defer created.Close()
			identity, err := namespaceIdentity(created)
			if err != nil {
				return err
			}
			identity.Created = true
			*record = identity
			if persist != nil {
				if err := persist(); err != nil {
					return err
				}
			}
			// Let iproute2 establish the shared /run/netns mount. Attach
			// uses exclusive creation and does not replace a racing owner.
			output, err := exec.Command("ip", "netns", "attach", name, fmt.Sprint(unix.Gettid())).CombinedOutput()
			if err != nil {
				return fmt.Errorf("publish network namespace %s: %w: %s", name, err, output)
			}
			return verifyNamespace(name, *record)
		})
	}
	defer ns.Close()
	actual, err := namespaceIdentity(ns)
	if err != nil {
		return err
	}
	if record.Created && record.Inode == 0 {
		return fmt.Errorf("namespace %s appeared during repair", name)
	}
	if record.Inode != 0 && (record.Inode != actual.Inode || record.Dev != actual.Dev) {
		return fmt.Errorf("namespace %s was replaced", name)
	}
	record.Dev = actual.Dev
	record.Inode = actual.Inode
	return nil
}
func verifyNamespace(name string, record namespaceRecord) error {
	ns, err := linkNamespace(name)
	if err != nil {
		return err
	}
	defer ns.Close()
	actual, err := namespaceIdentity(ns)
	if err != nil {
		return err
	}
	if actual.Inode != record.Inode || actual.Dev != record.Dev {
		return fmt.Errorf("namespace %s ownership changed", name)
	}
	return nil
}
func inNamespace(name string, f func() error) error {
	ns, err := linkNamespace(name)
	if err != nil {
		return err
	}
	defer ns.Close()
	return namespaceThread(func() error {
		if err := netns.Set(ns); err != nil {
			return err
		}
		return f()
	})
}

// A restoration failure must never return a thread in the wrong namespace to
// Go's scheduler. A goroutine exiting while locked destroys its OS thread.
func namespaceThread(f func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		original, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer original.Close()
		err = f()
		if restore := netns.Set(original); restore != nil {
			done <- fmt.Errorf("restore network namespace: %w (operation: %v)", restore, err)
			return
		}
		runtime.UnlockOSThread()
		done <- err
	}()
	return <-done
}
func findLink(namespace, name string) (netlink.Link, error) {
	var link netlink.Link
	err := inNamespace(namespace, func() error { var err error; link, err = netlink.LinkByName(name); return err })
	var notfound netlink.LinkNotFoundError
	if errors.As(err, &notfound) || errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return link, err
}
func alias(c LinkConfig, end string) string {
	identity := sha256.Sum256([]byte(filepath.Clean(c.StateDir)))
	return fmt.Sprintf("connector-egress:%s:%x:%s", c.Name, identity[:8], end)
}
func ownedLink(c LinkConfig, namespace, name, end string) (netlink.Link, error) {
	link, err := findLink(namespace, name)
	if err != nil || link == nil {
		return link, err
	}
	if link.Type() != "veth" || link.Attrs().Alias != alias(c, end) {
		return nil, fmt.Errorf("refusing foreign device %s/%s", namespace, name)
	}
	return link, nil
}

// Compare nsfs identities, including an unnamed owner. The switch may
// legitimately be absent until after the endpoints have been created.
func (s *linkState) checkDistinctNamespaces() error {
	same := func(a, b namespaceRecord) bool { return a.Dev == b.Dev && a.Inode == b.Inode }
	if same(s.Owner, s.Gateway) {
		return errors.New("owner and gateway require distinct network namespaces")
	}
	ns, err := linkNamespace(s.Config.SwitchNS)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer ns.Close()
	sw, err := namespaceIdentity(ns)
	if err != nil {
		return err
	}
	if same(sw, s.Owner) || same(sw, s.Gateway) {
		return errors.New("switch, owner and gateway require distinct network namespaces")
	}
	return nil
}

func inspectLink(s *linkState) (LinkStatus, error) {
	c := s.Config
	status := LinkStatus{Owned: true}
	if err := verifyNamespace(c.OwnerNS, s.Owner); err != nil {
		return status, err
	}
	if err := verifyNamespace(c.GatewayNS, s.Gateway); err != nil {
		return status, err
	}
	left, err := ownedLink(c, c.OwnerNS, c.Transit, "switch")
	if err != nil {
		return status, err
	}
	moved, err := ownedLink(c, c.SwitchNS, c.Transit, "switch")
	if err != nil {
		return status, err
	}
	if left != nil && moved != nil {
		return status, errors.New("duplicate switch endpoints")
	}
	if left != nil {
		status.SwitchEndpoint = c.OwnerNS
		if c.OwnerNS == "" {
			status.SwitchEndpoint = "current-owner"
		}
	} else if moved != nil {
		left = moved
		status.SwitchEndpoint = c.SwitchNS
	}
	right, err := ownedLink(c, c.GatewayNS, c.Gateway, "gateway")
	if err != nil {
		return status, err
	}
	status.GatewayEndpoint = right != nil
	if left != nil && right != nil {
		// vSwitch may lower its endpoint through its existing MTU auto mode.
		// The gateway endpoint keeps the provisioned ceiling.
		status.PairValid = left.Attrs().ParentIndex == right.Attrs().Index && right.Attrs().ParentIndex == left.Attrs().Index && left.Attrs().MTU >= 128 && left.Attrs().MTU <= c.MTU && right.Attrs().MTU == c.MTU
	}
	// Unnamed management peers are relative to the original owner.
	var sw *vswitch.StatusOutput
	err = inNamespace(c.OwnerNS, func() error {
		if err := verifyNamespace("", s.Owner); err != nil {
			return err
		}
		var statusErr error
		sw, statusErr = vswitch.Status(c.Switch)
		return statusErr
	})
	if err == nil {
		status.SwitchRunning = true
		status.ActivePorts = sw.PortsUsed
		status.SwitchConditions = sw.Conditions
		if sw.TransitDevMode == "shared" || sw.SwitchNetNS != c.SwitchNS || sw.TransitDev != c.Transit {
			return status, errors.New("vSwitch configuration does not own this transit attachment")
		}
	} else if !vswitch.IsNotExist(err) {
		return status, err
	}
	status.RecoveryRequired = !status.PairValid || status.SwitchRunning != (moved != nil)
	return status, nil
}
func PrepareLink(c LinkConfig) (LinkStatus, error) {
	if err := c.ValidateForPrepare(); err != nil {
		return LinkStatus{}, err
	}
	lock, err := linkLock(c)
	if err != nil {
		return LinkStatus{}, err
	}
	defer lock.Close()
	return prepareLink(c)
}
func prepareLink(c LinkConfig) (result LinkStatus, retErr error) {
	s, err := readLinkState(c)
	fresh := errors.Is(err, os.ErrNotExist)
	if errors.Is(err, os.ErrNotExist) {
		s = &linkState{Config: c}
	} else if err != nil {
		return LinkStatus{}, err
	}
	if !fresh && !s.Installed {
		// Do not replace a pending plan before confirming that its
		// devices are absent. A retry must not adopt renamed endpoints.
		if _, err := verifiedPair(s); err != nil {
			return LinkStatus{}, err
		}
	}
	// Failed first deployment owns no running switch. Reclaim only namespaces
	// created by this attempt; a cleanup failure leaves its durable ownership
	// record available for a safe uninstall retry.
	defer func() {
		if !fresh || retErr == nil || s.Installed {
			return
		}
		var cleanup error
		for _, entry := range []struct {
			name   string
			record namespaceRecord
		}{{c.GatewayNS, s.Gateway}, {c.OwnerNS, s.Owner}} {
			if entry.record.Created {
				cleanup = errors.Join(cleanup, removeOwnedNamespace(entry.name, entry.record))
			}
		}
		if cleanup == nil {
			if e := os.Remove(filepath.Join(c.StateDir, "state.json")); e != nil && !errors.Is(e, os.ErrNotExist) {
				cleanup = e
			}
		}
		retErr = errors.Join(retErr, cleanup)
	}()
	persist := func() error { return writeLinkState(s) }
	if err = ensureNamespace(c.OwnerNS, &s.Owner, persist); err != nil {
		return LinkStatus{}, err
	}
	if err = ensureNamespace(c.GatewayNS, &s.Gateway, persist); err != nil {
		return LinkStatus{}, err
	}
	if err = s.checkDistinctNamespaces(); err != nil {
		return LinkStatus{}, err
	}
	if err = writeLinkState(s); err != nil {
		return LinkStatus{}, err
	}
	status, err := inspectLink(s)
	if err != nil {
		return status, err
	}
	if status.PairValid && s.Installed {
		if status.RecoveryRequired {
			return status, errors.New("local Transit is in the wrong namespace; retry link stop")
		}
		return status, nil
	}
	if s.Installed || status.SwitchRunning || status.SwitchEndpoint != "" || status.GatewayEndpoint {
		return status, errors.New("attachment damaged or partially installed; stop Egress and drain vSwitch before explicit repair")
	}
	// LinkAdd may not apply IFLA_IFALIAS on creation. Keep a matching
	// pair of locally administered addresses until both aliases are set.
	s.PendingMAC = make(net.HardwareAddr, 6)
	rand.Read(s.PendingMAC)
	s.PendingMAC[0] = s.PendingMAC[0]&0xfc | 2
	if err = writeLinkState(s); err != nil {
		return status, err
	}
	eg, err := netns.GetFromName(c.GatewayNS)
	if err != nil {
		return status, err
	}
	defer eg.Close()
	err = inNamespace(c.OwnerNS, func() (err error) {
		link := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: c.Transit, MTU: c.MTU, Alias: alias(c, "switch"), HardwareAddr: s.PendingMAC},
			PeerName:  c.Gateway, PeerNamespace: netlink.NsFd(eg), PeerHardwareAddr: s.pendingGatewayMAC(),
		}
		if err = netlink.LinkAdd(link); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				_ = netlink.LinkDel(link)
			}
		}()
		if err = netlink.LinkSetAlias(link, alias(c, "switch")); err != nil {
			return err
		}
		if err = disableOffloads(c.Transit); err != nil {
			return err
		}
		err = inNamespace(c.GatewayNS, func() error {
			peer, e := netlink.LinkByName(c.Gateway)
			if e != nil {
				return e
			}
			if e = netlink.LinkSetAlias(peer, alias(c, "gateway")); e != nil {
				return e
			}
			if e = netlink.LinkSetMTU(peer, c.MTU); e != nil {
				return e
			}
			if e = disableOffloads(c.Gateway); e != nil {
				return e
			}
			return netlink.LinkSetUp(peer)
		})
		return err
	})
	if err != nil {
		return status, err
	}
	s.PendingMAC = nil
	s.Installed = true
	if err = writeLinkState(s); err != nil {
		return status, err
	}
	return inspectLink(s)
}
func CheckLink(c LinkConfig) (LinkStatus, error) {
	if err := c.Validate(); err != nil {
		return LinkStatus{}, err
	}
	lock, err := linkLock(c)
	if err != nil {
		return LinkStatus{}, err
	}
	defer lock.Close()
	s, err := readLinkState(c)
	if err != nil {
		return LinkStatus{}, err
	}
	if !s.Installed {
		_, err := verifiedPair(s)
		return LinkStatus{Owned: err == nil, RecoveryRequired: true}, err
	}
	return inspectLink(s)
}

// The caller of Start is the owner of the managed pair. Its transit
// device exists there during management creation, then moves to SwitchNS.
// Different names can already denote the same namespace at repair time.
func sameLinkNamespace(a, b string, atOwner bool) (bool, error) {
	if a == b {
		return true, nil
	}
	// A validating Gateway may itself be running in GatewayNS. Only
	// start/repair can treat the current handle as the unnamed owner.
	if !atOwner && (a == "" || b == "") {
		return false, nil
	}
	left, err := linkNamespace(a)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer left.Close()
	right, err := linkNamespace(b)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer right.Close()
	return left.Equal(right), nil
}

// Match the exact generated spelling without enumerating every port.
// Only synchronous start and repair specify an initial provisioning mode.
func provisionedNamespace(sw *vswitch.Config, name string) string {
	suffix, ok := strings.CutPrefix(name, sw.Name+"-")
	if !ok || len(suffix) < 2 {
		return ""
	}
	n, err := strconv.ParseUint(suffix[1:], 10, 32)
	if err != nil || n == 0 || n > uint64(sw.NumPorts) {
		return ""
	}
	id := int(n - 1)
	if sw.DefaultMode == vswitch.PortKindTap {
		if name == sw.TapDeviceName(id) {
			return sw.SwitchNetNS
		}
	} else if name == sw.PeerDeviceName(id) {
		return sw.SwitchNetNS
	} else if name == sw.PortDeviceName(id) {
		return sw.PortNetNS
	}
	return ""
}

func checkLocalDeviceNames(c LinkConfig, sw *vswitch.Config, atOwner bool) error {
	used := map[string][]string{sw.DummyDeviceName(): {c.SwitchNS}}
	for i := range sw.MgmtExtracts {
		used[sw.MgmtDeviceName(i)] = []string{c.SwitchNS}
	}
	claim := func(kind, name, target string) error {
		others := used[name]
		if atOwner {
			if ns := provisionedNamespace(sw, name); ns != "" {
				others = append(others, ns)
			}
		}
		for _, ns := range others {
			same, err := sameLinkNamespace(target, ns, atOwner)
			if err != nil {
				return fmt.Errorf("check %s device %s: %w", kind, name, err)
			}
			if same {
				return fmt.Errorf("%s device %s conflicts with another device in namespace %q", kind, name, target)
			}
		}
		used[name] = append(used[name], target)
		return nil
	}
	if err := claim("transit", c.Transit, c.SwitchNS); err != nil {
		return err
	}
	// The owner holds Transit only during management creation. By the
	// time ports are provisioned the device has moved into the switch.
	used[c.Transit] = append(used[c.Transit], c.OwnerNS)
	if err := claim("gateway", c.Gateway, c.GatewayNS); err != nil {
		return err
	}
	for _, me := range sw.MgmtExtracts {
		if me == nil {
			return errors.New("missing management extraction")
		}
		target := me.NetNS
		if target == "" {
			target = c.OwnerNS
		}
		if err := claim("management", me.Dev, target); err != nil {
			return err
		}
	}
	return nil
}

// Only endpoints that the subsequent locked release can prove belong
// to the old switch may occupy names in the replacement plan.
func checkRepairManagement(c LinkConfig, cfg *vswitch.Config, old *vswitch.SwitchMetadata, missing map[string]uint64) error {
	target := func(ns string) string {
		if ns == "" {
			return c.OwnerNS
		}
		return ns
	}
	type endpoint struct{ ns, name string }
	owned := map[endpoint]int{}
	if old != nil {
		for i, me := range old.MgmtExtracts {
			swID, peerID := 0, 0
			if i+1 < len(old.WorkerLinks) {
				stamp := old.WorkerLinks[i+1]
				if stamp.RetiredNamespace != 0 {
					continue
				}
				swID, peerID = stamp.Index, stamp.Peer
			} else if old.ManagedStarting {
				continue
			}
			owned[endpoint{c.SwitchNS, cfg.MgmtDeviceName(i)}] = swID
			owned[endpoint{target(me.NetNS), me.Dev}] = peerID
		}
	}
	for i, me := range cfg.MgmtExtracts {
		for _, ep := range []endpoint{{c.SwitchNS, cfg.MgmtDeviceName(i)}, {target(me.NetNS), me.Dev}} {
			if missing[ep.ns] != 0 {
				continue
			}
			link, err := findLink(ep.ns, ep.name)
			if err != nil {
				return fmt.Errorf("inspect management target %s/%s: %w", ep.ns, ep.name, err)
			}
			if link == nil {
				continue
			}
			id, ok := owned[ep]
			if !ok || link.Type() != "veth" || id != 0 && link.Attrs().Index != id {
				return fmt.Errorf("management target %s/%s is occupied", ep.ns, ep.name)
			}
		}
	}
	return nil
}

// Start and repair can create the owner and gateway. All other required
// namespaces must already be usable before either operation changes the pair.
func checkExternalNamespaces(c LinkConfig, sw *vswitch.Config) error {
	names := []string{c.SwitchNS}
	if sw.DefaultMode != vswitch.PortKindTap {
		names = append(names, sw.PortNetNS)
	}
	for _, me := range sw.MgmtExtracts {
		names = append(names, me.NetNS)
	}
	for _, name := range names {
		if name == "" || name == c.OwnerNS || name == c.GatewayNS {
			continue
		}
		ns, err := linkNamespace(name)
		if err == nil {
			_, err = namespaceIdentity(ns)
			ns.Close()
		}
		if err != nil {
			return fmt.Errorf("required external network namespace %q: %w", name, err)
		}
	}
	return nil
}

func checkSwitchConfig(c LinkConfig, sw *vswitch.Config, atOwner bool) error {
	if sw == nil || sw.TransitDevMode == "shared" || sw.Name != c.Switch || sw.SwitchNetNS != c.SwitchNS || sw.TransitDev != c.Transit {
		return errors.New("switch config does not match managed link")
	}
	if sw.TransitAddr == nil && !sw.TransitAddrAuto {
		return errors.New("managed local link requires transit_dev_addr or explicit auto")
	}
	if sw.TransitAddr != nil {
		if sw.TransitAddrAuto {
			return errors.New("managed local link requires exactly one transit address mode")
		}
		if _, err := ipv4(sw.TransitAddr.IP.String()); err != nil {
			return fmt.Errorf("invalid transit_dev_addr: %w", err)
		}
		if _, err := ipv4(sw.TransitNexthop.String()); err != nil || sw.TransitNexthop.Equal(sw.TransitAddr.IP) {
			return fmt.Errorf("invalid managed transit next hop %s", sw.TransitNexthop)
		}
	}
	if err := checkLocalDeviceNames(c, sw, atOwner); err != nil {
		return err
	}
	return sw.ValidateTransitLimit(c.MTU)
}
func StartLocalSwitch(c LinkConfig, sw *vswitch.Config) (*vswitch.StartOutput, error) {
	if err := c.ValidateForPrepare(); err != nil {
		return nil, err
	}
	if sw == nil {
		return nil, errors.New("missing switch config")
	}
	if err := sw.Validate(); err != nil {
		return nil, err
	}
	if err := checkSwitchConfig(c, sw, true); err != nil {
		return nil, err
	}
	if err := checkExternalNamespaces(c, sw); err != nil {
		return nil, err
	}
	lock, err := linkLock(c)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	state, err := prepareLink(c)
	if err != nil {
		return nil, err
	}
	if state.SwitchRunning {
		return nil, errors.New("switch already running; use link check")
	}
	var result *vswitch.StartOutput
	err = inNamespace(c.OwnerNS, func() error { var e error; result, e = vswitch.Start(sw); return e })
	return result, err
}
func StopLocalSwitch(c LinkConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	lock, err := linkLock(c)
	if err != nil {
		return err
	}
	defer lock.Close()
	s, err := readLinkState(c)
	if err != nil {
		return err
	}
	if !s.Installed {
		return errors.New("incomplete local pair installation")
	}
	pair, err := verifiedPair(s)
	if err != nil {
		return err
	}
	if current, e := vswitch.Status(c.Switch); e == nil {
		if current.TransitDevMode == "shared" || current.SwitchNetNS != c.SwitchNS || current.TransitDev != c.Transit {
			return errors.New("vSwitch does not belong to managed attachment")
		}
	} else if !vswitch.IsNotExist(e) {
		return e
	} else {
		if pair == nil || pair.location == c.OwnerNS {
			return nil
		}
		// Older stops could unpin the switch after a failed return. Recover
		// the still-owned pair without recreating the switch or either link.
		owner, err := linkNamespace(c.OwnerNS)
		if err != nil {
			return err
		}
		defer owner.Close()
		id, err := namespaceIdentity(owner)
		if err != nil {
			return err
		}
		if id.Dev != s.Owner.Dev || id.Inode != s.Owner.Inode {
			return errors.New("owner namespace changed")
		}
		return pair.withTransit(s, func(link netlink.Link) error { return netlink.LinkSetNsFd(link, int(owner)) })
	}
	return inNamespace(c.OwnerNS, func() error {
		if err := verifyNamespace("", s.Owner); err != nil {
			return err
		}
		err := vswitch.Stop(c.Switch, vswitch.StopOptions{})
		if vswitch.IsNotExist(err) {
			return nil
		}
		return err
	})
}
func stoppedGateway(c LinkConfig) (*os.File, error) {
	if err := privateDirectory(c.GatewayRuntimeDir); err != nil {
		return nil, err
	}
	path := filepath.Join(c.GatewayRuntimeDir, "owner.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	// A legacy prepare could create the pair directory at or below
	// owner.lock. Only uninstall reaches this case, with matching state
	// and the link lock held. Lock the existing directory itself. Never
	// replace the directory, tolerate an unrelated one or skip flock.
	if errors.Is(err, syscall.EISDIR) {
		state, e := plannedDirectory(c.StateDir)
		if e != nil {
			return nil, e
		}
		gateway, e := plannedDirectory(c.GatewayRuntimeDir)
		if e != nil {
			return nil, e
		}
		child, e := PlannedChild(filepath.Join(gateway, "owner.lock"), state)
		if e != nil || child == "" {
			return nil, errors.New("ambiguous legacy owner.lock directory")
		}
		f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	}
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("stop Egress before replacing or uninstalling its transit attachment")
	}
	info, err := f.Stat()
	current, lookupErr := os.Lstat(path)
	if err != nil || lookupErr != nil || !os.SameFile(info, current) {
		f.Close()
		return nil, errors.New("gateway owner.lock changed")
	}
	return f, nil
}
func (s *linkState) pendingGatewayMAC() net.HardwareAddr {
	mac := append(net.HardwareAddr(nil), s.PendingMAC...)
	mac[5] ^= 1
	return mac
}

// Endpoints can be renamed without changing the peer relationship.
// An original alias or planned address under another name is a conflict,
// never authority to remove a device or to discard the record.
func confirmPairAbsent(s *linkState) error {
	c := s.Config
	if s.PendingMAC != nil && len(s.PendingMAC) != 6 {
		return errors.New("invalid partial local pair address")
	}
	for _, name := range []string{c.OwnerNS, c.GatewayNS, c.SwitchNS} {
		err := inNamespace(name, func() error {
			devices, err := netlink.LinkList()
			if err != nil {
				return err
			}
			for _, dev := range devices {
				a := dev.Attrs()
				if a.Alias == alias(c, "switch") || a.Alias == alias(c, "gateway") ||
					(s.PendingMAC != nil && (bytes.Equal(a.HardwareAddr, s.PendingMAC) || bytes.Equal(a.HardwareAddr, s.pendingGatewayMAC()))) {
					return fmt.Errorf("possible renamed local pair endpoint %s/%s", name, a.Name)
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

type localPair struct {
	left, right netlink.Link
	location    string
}

// Verify both ends before destructive operations. Legacy partial records
// may predate the gateway snapshot or contain only the first alias.
func verifiedPair(s *linkState) (*localPair, error) {
	c := s.Config
	if err := verifyNamespace(c.OwnerNS, s.Owner); err != nil && !(s.Owner.Created && errors.Is(err, os.ErrNotExist)) {
		return nil, err
	}
	known := s.Gateway != (namespaceRecord{})
	if known {
		if err := verifyNamespace(c.GatewayNS, s.Gateway); err != nil && !(s.Gateway.Created && errors.Is(err, os.ErrNotExist)) {
			return nil, err
		}
	}
	moved, err := findLink(c.SwitchNS, c.Transit)
	if err != nil {
		return nil, err
	}
	left, err := findLink(c.OwnerNS, c.Transit)
	if err != nil {
		return nil, err
	}
	location := c.OwnerNS
	if moved != nil {
		if !s.Installed || left != nil {
			return nil, errors.New("unexpected or conflicting switch endpoint")
		}
		left, location = moved, c.SwitchNS
	}
	right, err := findLink(c.GatewayNS, c.Gateway)
	if err != nil {
		return nil, err
	}
	if left == nil && right == nil {
		return nil, confirmPairAbsent(s)
	}
	if !known || left == nil || right == nil || left.Type() != "veth" || right.Type() != "veth" ||
		left.Attrs().ParentIndex != right.Attrs().Index || right.Attrs().ParentIndex != left.Attrs().Index {
		return nil, errors.New("cannot verify local pair endpoints")
	}
	l, r := left.Attrs(), right.Attrs()
	pair := &localPair{left: left, right: right, location: location}
	if s.Installed {
		if l.Alias != alias(c, "switch") || r.Alias != alias(c, "gateway") {
			return nil, errors.New("installed local pair has a foreign alias")
		}
		return pair, nil
	}
	if r.Alias != "" && r.Alias != alias(c, "gateway") || l.Alias != "" && l.Alias != alias(c, "switch") {
		return nil, errors.New("partial local pair has a foreign alias")
	}
	if s.PendingMAC != nil {
		if len(s.PendingMAC) != 6 || !bytes.Equal(l.HardwareAddr, s.PendingMAC) || !bytes.Equal(r.HardwareAddr, s.pendingGatewayMAC()) {
			return nil, errors.New("partial local pair addresses changed")
		}
	} else if l.Alias != alias(c, "switch") {
		return nil, errors.New("partial local pair has no owner marker")
	}
	return pair, nil
}

// Recheck the switch end and its peer namespace at the point of use.
// If both links have been renamed, verifiedPair refuses to forget them.
func (p *localPair) withTransit(s *linkState, change func(netlink.Link) error) error {
	c := s.Config
	gateway, err := linkNamespace(c.GatewayNS)
	if err != nil {
		return err
	}
	defer gateway.Close()
	identity, err := namespaceIdentity(gateway)
	if err != nil {
		return err
	}
	if identity.Dev != s.Gateway.Dev || identity.Inode != s.Gateway.Inode {
		return errors.New("gateway namespace changed")
	}
	return inNamespace(p.location, func() error {
		if p.location == c.OwnerNS {
			if err := verifyNamespace("", s.Owner); err != nil {
				return err
			}
		}
		current, err := netlink.LinkByName(c.Transit)
		if err != nil {
			return err
		}
		a, b := current.Attrs(), p.left.Attrs()
		peerID, err := netlink.GetNetNsIdByFd(int(gateway))
		if err != nil {
			return err
		}
		if current.Type() != "veth" || a.Index != b.Index || a.ParentIndex != p.right.Attrs().Index || a.Alias != b.Alias || !bytes.Equal(a.HardwareAddr, b.HardwareAddr) || peerID < 0 || a.NetNsID != peerID {
			return errors.New("local pair changed during cleanup")
		}
		return change(current)
	})
}

func removePair(s *linkState) error {
	pair, err := verifiedPair(s)
	if err != nil || pair == nil {
		return err
	}
	return pair.withTransit(s, netlink.LinkDel)
}

// Repair requires Egress to be stopped and uses vSwitch's atomic normal Stop
// gate: it refuses allocated ports and reserves free ports before teardown.
func RepairLink(c LinkConfig, sw *vswitch.Config) (*vswitch.StartOutput, error) {
	if err := c.ValidateForPrepare(); err != nil {
		return nil, err
	}
	if sw == nil {
		return nil, errors.New("missing switch config")
	}
	if err := sw.Validate(); err != nil {
		return nil, err
	}
	if err := checkSwitchConfig(c, sw, true); err != nil {
		return nil, err
	}
	lock, err := linkLock(c)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	gateway, err := stoppedGateway(c)
	if err != nil {
		return nil, err
	}
	defer gateway.Close()
	s, err := readLinkState(c)
	if err != nil {
		return nil, err
	}
	if !s.Installed {
		return nil, errors.New("incomplete local pair installation: check, uninstall and prepare before starting the switch")
	}
	if err := s.checkDistinctNamespaces(); err != nil {
		return nil, err
	}
	// Only the namespaces created by this installation can be rebuilt.
	// Bind a missing management peer to its original namespace before
	// allowing ensureNamespace to publish any replacement.
	missing := map[string]uint64{}
	for _, entry := range []struct {
		name   string
		record namespaceRecord
	}{{c.OwnerNS, s.Owner}, {c.GatewayNS, s.Gateway}} {
		if err = verifyNamespace(entry.name, entry.record); err != nil {
			if !errors.Is(err, os.ErrNotExist) || !entry.record.Created || entry.name == "" || entry.record.Inode == 0 {
				return nil, err
			}
			missing[entry.name] = entry.record.Inode
		}
	}
	var old *vswitch.SwitchMetadata
	if running, openErr := vswitch.Open(c.Switch); openErr == nil {
		old = running.Metadata()
		_, statusErr := running.Status()
		running.Close()
		if statusErr != nil {
			return nil, statusErr
		}
		if old.Shared != nil || old.SwitchNetNS != c.SwitchNS || old.TransitDev != c.Transit {
			return nil, errors.New("vSwitch does not belong to managed attachment")
		}
	} else if !vswitch.IsNotExist(openErr) {
		return nil, openErr
	}
	if _, err = verifiedPair(s); err != nil {
		return nil, err
	}
	if err := checkExternalNamespaces(c, sw); err != nil {
		return nil, err
	}
	if err := checkRepairManagement(c, sw, old, missing); err != nil {
		return nil, err
	}
	drain := func() error {
		if missing[c.OwnerNS] == 0 {
			if err := verifyNamespace("", s.Owner); err != nil {
				return err
			}
		}
		_, err := vswitch.ReleasePortsForRepair(c.Switch, c.OwnerNS, missing)
		if vswitch.IsNotExist(err) {
			return nil
		}
		return err
	}
	if missing[c.OwnerNS] == 0 {
		err = inNamespace(c.OwnerNS, drain)
	} else {
		err = drain()
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range []struct {
		name   string
		record *namespaceRecord
	}{{c.OwnerNS, &s.Owner}, {c.GatewayNS, &s.Gateway}} {
		if err = verifyNamespace(entry.name, *entry.record); err != nil {
			if !errors.Is(err, os.ErrNotExist) || !entry.record.Created || missing[entry.name] != entry.record.Inode {
				return nil, err
			}
			entry.record.Inode, entry.record.Dev = 0, 0
			if err = ensureNamespace(entry.name, entry.record, func() error { return writeLinkState(s) }); err != nil {
				return nil, err
			}
			if err = writeLinkState(s); err != nil {
				return nil, err
			}
		}
	}
	err = inNamespace(c.OwnerNS, func() error {
		if err := verifyNamespace("", s.Owner); err != nil {
			return err
		}
		if err := verifyNamespace(c.GatewayNS, s.Gateway); err != nil {
			return err
		}
		err := vswitch.StopReleased(c.Switch)
		if vswitch.IsNotExist(err) {
			return nil
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if err = removePair(s); err != nil {
		return nil, err
	}
	s.Installed = false
	if err = writeLinkState(s); err != nil {
		return nil, err
	}
	if _, err = prepareLink(c); err != nil {
		return nil, err
	}
	var result *vswitch.StartOutput
	err = inNamespace(c.OwnerNS, func() error { var e error; result, e = vswitch.Start(sw); return e })
	return result, err
}
func removeOwnedNamespace(name string, record namespaceRecord) error {
	if !record.Created {
		return nil
	}
	if err := verifyNamespace(name, record); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	pids, err := exec.Command("ip", "netns", "pids", name).Output()
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(pids)) > 0 {
		return fmt.Errorf("namespace %s still has processes", name)
	}
	err = inNamespace(name, func() error {
		links, e := netlink.LinkList()
		if e != nil {
			return e
		}
		for _, l := range links {
			if l.Attrs().Flags&net.FlagLoopback == 0 {
				return fmt.Errorf("namespace %s still contains device %s", name, l.Attrs().Name)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return netns.DeleteNamed(name)
}
func UninstallLink(c LinkConfig) error { return uninstallLink(c, nil) }

// UninstallLinkWithBlockedRuntime is for a stopped deployment whose own
// retained regular file prevented GatewayRuntimeDir from ever being created.
// The manager must hold its deployment lock, verify that consumers are gone
// and pass the open file from that generation. An existing runtime directory
// (including one with a busy owner.lock) is never accepted on this path.
func UninstallLinkWithBlockedRuntime(c LinkConfig, blocker *os.File) error {
	if blocker == nil {
		return errors.New("missing deployment file")
	}
	return uninstallLink(c, blocker)
}

func verifyBlockedRuntime(dir string, blocker *os.File) error {
	expected, err := blocker.Stat()
	if err != nil {
		return err
	}
	st, ok := expected.Sys().(*syscall.Stat_t)
	if !ok || !expected.Mode().IsRegular() || st.Uid != uint32(os.Geteuid()) || expected.Mode().Perm()&0077 != 0 {
		return errors.New("invalid deployment file")
	}
	if strings.Contains(dir+"/", "/../") {
		return errors.New("ambiguous gateway runtime path")
	}
	path := "/"
	for _, part := range strings.Split(filepath.Clean(dir), "/") {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.IsDir() {
			continue
		}
		if info.Mode().IsRegular() && os.SameFile(info, expected) {
			return nil
		}
		break
	}
	return errors.New("gateway runtime is not blocked by the retained file")
}

func uninstallLink(c LinkConfig, blocker *os.File) error {
	if err := c.Validate(); err != nil {
		return err
	}
	lock, err := linkLock(c)
	if err != nil {
		return err
	}
	defer lock.Close()
	s, err := readLinkState(c)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if blocker == nil {
		gateway, err := stoppedGateway(c)
		if err != nil {
			return err
		}
		defer gateway.Close()
	} else if err := verifyBlockedRuntime(c.GatewayRuntimeDir, blocker); err != nil {
		return err
	}
	status, err := vswitch.Status(c.Switch)
	if err == nil {
		return fmt.Errorf("stop managed vSwitch before uninstall (active ports %d)", status.PortsUsed)
	}
	if !vswitch.IsNotExist(err) {
		return err
	}
	if err = removePair(s); err != nil {
		return err
	}
	s.PendingMAC = nil
	s.Installed = false
	if err = writeLinkState(s); err != nil {
		return err
	}
	// Borrowed namespaces and all Pool interfaces are always preserved.
	if err = removeOwnedNamespace(c.GatewayNS, s.Gateway); err != nil {
		return err
	}
	if err = removeOwnedNamespace(c.OwnerNS, s.Owner); err != nil {
		return err
	}
	return os.Remove(filepath.Join(c.StateDir, "state.json"))
}
