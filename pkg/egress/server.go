package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func runtimeEnv() []string {
	return append(os.Environ(), "TERM=dumb", "CONNECTOR_EGRESS_PRIVATE_MEMORY=1")
}

// Resolve only when starting the child. Config retains the user's optional
// override so reloading the same file does not compare it with a derived path.
func dataplaneExecutable(configured string) (string, error) {
	path := configured
	if path == "" {
		control, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("locate connector-ctl executable: %w", err)
		}
		// Source builds expose bin/connector-ctl as a link to bin/<arch>.
		// The matching dataplane is beside the actual control executable.
		control, err = filepath.EvalSymlinks(control)
		if err != nil {
			return "", fmt.Errorf("resolve connector-ctl executable: %w", err)
		}
		path = filepath.Join(filepath.Dir(control), "connector-vpp")
	}
	info, err := os.Stat(path)
	if err != nil {
		if configured == "" {
			return "", fmt.Errorf("default Egress dataplane %q is unavailable: %w; install connector-vpp alongside connector-ctl or set vpp explicitly", path, err)
		}
		return "", fmt.Errorf("Egress dataplane %q is unavailable: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", fmt.Errorf("Egress dataplane %q is not a regular executable file", path)
	}
	return path, nil
}

func privateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return checkPrivateDirectory(path)
}

func checkPrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || !ok || st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be a private directory owned by the current user", path)
	}
	return nil
}

func startup(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "unix { nodaemon interactive runtime-dir %s }\n", c.RuntimeDir)
	fmt.Fprintf(&b, "api-segment { prefix connector-egress-%d }\n", os.Getpid())
	fmt.Fprintf(&b, "statseg { socket-name none size %s page-size 4k }\n", c.StatsSize)
	fmt.Fprintf(&b, "memory { main-heap-size %s main-heap-page-size 4k }\nbuffers { buffers-per-numa 16384 page-size 4k }\n", c.HeapSize)
	if c.MainCore != nil || len(c.Workers) > 0 {
		b.WriteString("cpu { ")
		if c.MainCore != nil {
			fmt.Fprintf(&b, "main-core %d ", *c.MainCore)
		}
		if len(c.Workers) > 0 {
			parts := []string{}
			for _, cpu := range c.Workers {
				parts = append(parts, strconv.FormatUint(uint64(cpu), 10))
			}
			b.WriteString("corelist-workers " + strings.Join(parts, ","))
		}
		b.WriteString(" }\n")
	}
	return b.String()
}
func checkInterfaces(c Config, requireUp bool) error {
	return checkActiveInterfaces(c, requireUp, nil)
}

func checkActiveInterfaces(c Config, requireUp bool, disabled map[string]bool) error {
	for _, i := range c.Interfaces {
		// A disabled VPP interface stays down until restart. Linux drift on
		// this path must not prevent evacuation to a healthy interface.
		if disabled[i.Name] {
			continue
		}
		link, err := netlink.LinkByName(i.Name)
		if err != nil {
			return err
		}
		if link.Attrs().MTU != int(i.MTU) {
			return fmt.Errorf("Linux interface %s MTU is %d, expected %d", i.Name, link.Attrs().MTU, i.MTU)
		}
		if requireUp && link.Attrs().Flags&net.FlagUp == 0 {
			return fmt.Errorf("Linux interface %s is down", i.Name)
		}
		addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		owned := map[string]bool{netip.MustParsePrefix(i.Address).Addr().String(): true}
		for _, area := range c.Areas {
			for _, pool := range area.Pools {
				if pool.Interface == i.Name {
					for _, a := range pool.Addresses {
						owned[a] = true
					}
				}
			}
		}
		for _, a := range addresses {
			if owned[a.IP.String()] {
				return fmt.Errorf("Linux interface %s duplicates Egress address %s", i.Name, a.IP)
			}
		}
	}
	return nil
}

type interfaceIdentity struct {
	index     int
	kind, mac string
}

func deviceIdentity(link netlink.Link) interfaceIdentity {
	a := link.Attrs()
	return interfaceIdentity{a.Index, link.Type(), a.HardwareAddr.String()}
}

func interfaceIdentities(c Config) (map[string]interfaceIdentity, error) {
	result := map[string]interfaceIdentity{}
	for _, i := range c.Interfaces {
		link, err := netlink.LinkByName(i.Name)
		if err != nil {
			return nil, err
		}
		// A veth peer can receive a different index when vSwitch moves it into
		// its namespace. Only this dataplane endpoint's identity is immutable.
		result[i.Name] = deviceIdentity(link)
	}
	return result, nil
}

// Serve owns a file-configured native process. SIGHUP reloads the source
// files; diagnostics are output files, never an alternate configuration source.
func Serve(ctx context.Context, path string, log io.Writer) error {
	return ServeWithSharedState(ctx, path, log, "")
}

// ServeWithSharedState pins shared interface ownership to a prepared deployment.
func ServeWithSharedState(ctx context.Context, path string, log io.Writer, state string) error {
	return serve(ctx, path, log, state, nil)
}

// Serve runs a managed Gateway. Pin the sender at startup and check the
// parsed candidate itself before reserving or replacing any resources.
func (r LocalReceiver) Serve(ctx context.Context, path string, log io.Writer, state string) error {
	return serve(ctx, path, log, state, &r)
}

func serve(ctx context.Context, path string, log io.Writer, state string, receiver *LocalReceiver) (result error) {
	reloads := make(chan os.Signal, 1)
	signal.Notify(reloads, syscall.SIGHUP)
	defer signal.Stop(reloads)
	load := func() (*Config, error) {
		c, err := LoadConfig(path)
		if err == nil && receiver != nil {
			err = receiver.ValidateActive(c)
		}
		return c, err
	}
	c, err := load()
	if err != nil {
		return err
	}
	if state != "" {
		if err := checkJournalPath(c, state); err != nil {
			return err
		}
	}
	dataplane, err := dataplaneExecutable(c.VPP)
	if err != nil {
		return err
	}
	if err = privateDirectory(c.RuntimeDir); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(c.RuntimeDir, "owner.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("gateway already running: %w", err)
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	source := c
	var journal *sharedJournal
	if state != "" {
		owner, err := lockJournal(state)
		if err != nil {
			return err
		}
		defer owner.Close()
		journal, err = loadJournal(state)
		if err != nil {
			return err
		}
		if err = journal.verify(source); err != nil {
			return err
		}
		if err = journal.cleanup(); err != nil {
			return err
		}
	}
	shared, err := sharedSetup(source, journal)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, shared.close()) }()
	c, err = shared.materialize(source)
	if err != nil {
		return err
	}
	if err = checkInterfaces(*c, true); err != nil {
		return err
	}
	identities, err := interfaceIdentities(*c)
	if err != nil {
		return err
	}

	conf := filepath.Join(c.RuntimeDir, "startup.conf")
	if err = writeOutput(conf, []byte(startup(*c))); err != nil {
		return err
	}
	process := exec.Command(dataplane, "-c", conf)
	process.Env = runtimeEnv()
	process.Stderr = log
	process.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	// VPP's stdin CLI reads and writes the same descriptor. An unnamed
	// socket pair supplies that duplex stream without bind/listen or a path.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parent := os.NewFile(uintptr(fds[0]), "native-parent")
	child := os.NewFile(uintptr(fds[1]), "native-child")
	conn, err := net.FileConn(parent)
	_ = parent.Close()
	if err != nil {
		child.Close()
		return err
	}
	defer conn.Close()
	process.Stdin = child
	process.Stdout = log
	err = process.Start()
	_ = child.Close()
	if err != nil {
		return err
	}
	finished := make(chan error, 1)
	go func() { finished <- process.Wait() }()
	stopped := false
	defer func() {
		_ = conn.Close()
		if !stopped {
			_ = process.Process.Signal(syscall.SIGTERM)
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				_ = process.Process.Kill()
				<-finished
			}
		}
	}()
	runner := newPipeRunner(conn)
	if _, err = runner.Run(ctx, "show version"); err != nil {
		return fmt.Errorf("native startup: %w", err)
	}
	engine, err := NewEngine(*c, runner)
	if err != nil {
		return err
	}
	engine.interfaceMACs = make(map[string]string, len(identities))
	for name, identity := range identities {
		mac, parseErr := net.ParseMAC(identity.mac)
		if parseErr != nil || len(mac) != 6 {
			return fmt.Errorf("interface %s requires an Ethernet MAC address", name)
		}
		engine.interfaceMACs[name] = mac.String()
	}
	engine.neighbors = map[string]string{}
	for _, r := range shared.all {
		engine.neighbors[r.Private.Name] = r.Host.MAC
	}
	if err = engine.Setup(ctx); err != nil {
		return fmt.Errorf("configure Egress: %w", err)
	}
	events, unwatch, err := shared.watch()
	if err != nil {
		return err
	}
	defer unwatch()
	if err = shared.refresh(ctx, engine, nil); err != nil {
		return err
	}
	fragCtx, stopFragments := context.WithCancel(ctx)
	fragErr := shared.run(fragCtx)
	defer func() { stopFragments(); shared.wg.Wait() }()
	if err = shared.publish(source, c); err != nil {
		return err
	}
	_ = writeOutput(filepath.Join(c.RuntimeDir, "pid"), []byte(strconv.Itoa(os.Getpid())+"\n"))
	generation := uint64(1)
	lastError := ""
	failedInterfaces := map[string]bool{}
	publish := func() {
		snapshot, e := engine.Snapshot(ctx)
		if e != nil {
			fmt.Fprintf(log, "Egress diagnostics: %v\n", e)
			return
		}
		snapshot["pid"] = os.Getpid()
		snapshot["native_pid"] = process.Process.Pid
		snapshot["configuration_generation"] = generation
		snapshot["reload_error"] = lastError
		snapshot["interfaces"] = InterfaceStatus(*c)
		if receiver != nil {
			snapshot["local_receiver_lease"] = receiver.checkLease(source)
		}
		if len(shared.all) > 0 {
			state := map[string]any{}
			for name, r := range shared.links {
				up, carrier := r.LinkState()
				details := map[string]any{
					"up": up, "carrier": carrier,
					"uplink_mtu": shared.paths[r.Private.Name].mtu, "mtu_error": shared.paths[r.Private.Name].failure,
					"address": r.Addresses[0].Addr(), "ifindex": r.Main.Index, "geneve_interface": r.Private.Name, "geneve_port_count": len(genevePorts(source, name))}
				r.ReportDrops(details)
				state[name] = details
			}
			for name, r := range shared.pools {
				details := r.PoolCapacity()
				r.ReportDrops(details)
				details["up"], details["carrier"] = r.LinkState()
				details["ifindex"] = r.Main.Index
				details["address"] = r.Addresses[0].Addr()
				details["pool_interface"] = r.Private.Name
				details["uplink_mtu"] = shared.paths[r.Private.Name].mtu
				details["mtu_error"] = shared.paths[r.Private.Name].failure
				details["receive_mtu"] = nativeInterface(r).MTU
				state[name+"/pool"] = details
			}
			snapshot["shared_uplinks"] = state
		}
		snapshot["disabled_interfaces"] = failedInterfaces
		raw, e := json.Marshal(snapshot)
		if e == nil {
			e = writeOutput(filepath.Join(c.RuntimeDir, "status.json"), append(raw, '\n'))
		}
		if e != nil {
			fmt.Fprintf(log, "Egress diagnostic output: %v\n", e)
		}
	}
	publish()
	fmt.Fprintln(log, "Egress configured from files; traffic creates forwarding state automatically")
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case failure := <-fragErr:
			if err := shared.disable(ctx, engine, failedInterfaces, failure.relay.Private.Name,
				fmt.Errorf("shared reassembly: %w", failure.err), log); err != nil {
				return err
			}
			publish()
		case err = <-finished:
			stopped = true
			return fmt.Errorf("native dataplane stopped: %v", err)
		case <-reloads:
			candidate, e := load()
			var next *Config
			if e == nil {
				next, e, err = shared.reload(ctx, engine, source, c, candidate, identities, failedInterfaces, log)
				if err != nil {
					return err
				}
			}
			if e != nil {
				if rollback := shared.publish(source, c); rollback != nil {
					return fmt.Errorf("restore shared leases: %w", rollback)
				}
				lastError = e.Error()
				fmt.Fprintf(log, "Egress reload rejected; current configuration retained: %v\n", e)
			} else {
				source = candidate
				c = next
				generation++
				lastError = ""
				fmt.Fprintf(log, "Egress configuration reloaded: %d\n", generation)
			}
			if e = shared.drain(ctx, engine); e != nil {
				return e
			}
			if e = engine.Failure(); e != nil {
				return e
			}
			publish()
		case <-events:
			if err = shared.refresh(ctx, engine, failedInterfaces); err != nil {
				return err
			}
		case <-tick.C:
			if err = shared.refresh(ctx, engine, failedInterfaces); err != nil {
				return err
			}
			if err = shared.drain(ctx, engine); err != nil {
				return err
			}
			if err = engine.Failure(); err != nil {
				return err
			}
			if err = shared.checkHealth(ctx, engine, c, identities, failedInterfaces, log); err != nil {
				return err
			}
			publish()
		}
	}
}

// A reload can run before the next health tick. Observe and isolate
// changed devices before allocating resources or checking the new policy.
func (s *sharedGateways) reload(ctx context.Context, engine *Engine, source, current, candidate *Config,
	identities map[string]interfaceIdentity, failed map[string]bool, log io.Writer) (next *Config, rejected, fatal error) {
	if err := s.checkHealth(ctx, engine, current, identities, failed, log); err != nil {
		return nil, nil, err
	}
	if !slices.Equal(source.SharedInterfaces(), candidate.SharedInterfaces()) {
		return nil, errors.New("changing shared interfaces requires restart"), nil
	}
	next, err := s.materialize(candidate)
	if err != nil {
		return nil, err, nil
	}
	if err := checkReloadPaths(current, next, failed); err != nil {
		return nil, err, nil
	}
	if err := s.reserve(candidate); err != nil {
		return nil, err, nil
	}
	if err := checkActiveInterfaces(*next, false, failed); err != nil {
		return nil, err, nil
	}
	// Native staging can be long. Abort before commit on any new
	// replacement. Already isolated devices may stay absent during evacuation.
	var changed string
	var cause error
	verify := func() error {
		for _, iface := range next.Interfaces {
			if failed[iface.Name] {
				continue
			}
			if err := s.verifyDevice(iface.Name, identities[iface.Name]); err != nil {
				changed, cause = iface.Name, err
				return err
			}
		}
		return nil
	}
	rejected, fatal = s.commitReload(ctx, engine, candidate, next, verify)
	// Disable only after the rejected native transaction has released
	// its reassembly gates. Keep even a transient identity failure sticky.
	if fatal == nil && cause != nil {
		fatal = s.disable(ctx, engine, failed, changed, cause, log)
	}
	return next, rejected, fatal
}

func (s *sharedGateways) verifyDevice(name string, expected interfaceIdentity) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	if deviceIdentity(link) != expected {
		return fmt.Errorf("device identity changed: %s", name)
	}
	for _, r := range s.all {
		if r.Private.Name == name {
			return r.CheckHealth(s.paths[name].failure != "")
		}
	}
	return nil
}

func (s *sharedGateways) checkHealth(ctx context.Context, engine *Engine, c *Config, identities map[string]interfaceIdentity, failed map[string]bool, log io.Writer) error {
	for _, iface := range c.Interfaces {
		if failed[iface.Name] {
			continue
		}
		err := s.verifyDevice(iface.Name, identities[iface.Name])
		if err == nil {
			single := *c
			single.Interfaces = []Interface{iface}
			err = checkInterfaces(single, false)
		}
		if err != nil {
			if err := s.disable(ctx, engine, failed, iface.Name, err, log); err != nil {
				return err
			}
		}
	}
	return nil
}

// Match materialized device names. Keep existing disabled bindings during
// unrelated policy changes, but never add or retarget traffic to them.
func checkReloadPaths(current, next *Config, disabled map[string]bool) error {
	if len(disabled) == 0 {
		return nil
	}
	type poolKey struct {
		vni  uint32
		name string
	}
	remaining := reloadWorkLimit
	oldPools := map[poolKey]Pool{}
	oldAreas := map[uint32]Area{}
	for _, a := range current.Areas {
		for _, p := range a.Pools {
			if disabled[p.Interface] {
				oldPools[poolKey{a.VNI, p.Name}] = p
				oldAreas[a.VNI] = a
			}
		}
	}
	for _, a := range next.Areas {
		down := map[string]string{}
		for _, p := range a.Pools {
			if !disabled[p.Interface] {
				continue
			}
			if !reflect.DeepEqual(oldPools[poolKey{a.VNI, p.Name}], p) {
				return fmt.Errorf("area %d Pool %s references disabled interface %s", a.VNI, p.Name, p.Interface)
			}
			down[p.Name] = p.Interface
		}
		if len(down) == 0 {
			continue
		}
		// Reusing a Pool name must not route additional destinations to
		// the disabled path. Existing references can be removed.
		old := oldAreas[a.VNI]
		if err := checkEffectivePaths(old, a, down, &remaining); err != nil {
			return err
		}
		routes := make(map[Route]bool, len(old.Routes))
		for _, r := range old.Routes {
			routes[r] = true
		}
		dnat := make(map[DNAT]bool, len(old.DNAT))
		for _, r := range old.DNAT {
			dnat[r] = true
		}
		for _, r := range a.Routes {
			if dev := down[r.Pool]; dev != "" && !routes[r] {
				return fmt.Errorf("area %d route to Pool %s references disabled interface %s", a.VNI, r.Pool, dev)
			}
		}
		for _, r := range a.DNAT {
			if dev := down[r.Pool]; dev != "" && !dnat[r] {
				return fmt.Errorf("area %d DNAT to Pool %s references disabled interface %s", a.VNI, r.Pool, dev)
			}
		}
	}
	oldAttachments := map[string]Attachment{}
	for _, a := range current.Attachments {
		if disabled[a.Interface] {
			oldAttachments[a.Name] = a
		}
	}
	for _, a := range next.Attachments {
		if disabled[a.Interface] && !reflect.DeepEqual(oldAttachments[a.Name], a) {
			return fmt.Errorf("attachment %s references disabled interface %s", a.Name, a.Interface)
		}
	}
	return nil
}

// Only a known rejection permits restoring the previous leases. A missing
// commit reply is fatal even if subsequent abort commands succeed.
func (s *sharedGateways) commitReload(ctx context.Context, engine *Engine, source, next *Config, verify func() error) (rejected, fatal error) {
	err := uplink.CommitReload(s.all, func(begin func() error) (bool, error) {
		rejected = engine.reload(ctx, *next, func() error {
			if verify != nil {
				if err := verify(); err != nil {
					return err
				}
			}
			return begin()
		})
		if rejected != nil {
			return false, nil
		}
		return true, s.publish(source, next)
	})
	if err != nil {
		err = fmt.Errorf("publish shared leases: %w", err)
	}
	if fatal = errors.Join(engine.Failure(), err); fatal != nil {
		return nil, fatal
	}
	return rejected, nil
}

// The control loop serializes reassembly failures with health checks and
// reloads. A failed hook must stop intercepting before its VPP interface
// goes down. Only an unconfirmed isolation requires a gateway shutdown.
func (s *sharedGateways) disable(ctx context.Context, engine *Engine, failed map[string]bool, name string, cause error, log io.Writer) error {
	if failed[name] {
		return nil
	}
	for _, r := range s.all {
		if r.Private.Name == name {
			if err := r.Isolate(); err != nil {
				return fmt.Errorf("isolate %s after %v: %w", r.Main.Name, cause, err)
			}
			break
		}
	}
	if err := engine.empty(ctx, "set interface state host-"+name+" down"); err != nil {
		return fmt.Errorf("disable %s after %v: %w", name, cause, err)
	}
	failed[name] = true
	fmt.Fprintf(log, "Egress interface %s disabled pending controlled repair: %v\n", name, cause)
	return nil
}

func writeOutput(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".egress-output-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// InterfaceStatus deliberately distinguishes administrative state from evidence
// of bidirectional Geneve delivery; a carrier alone is never readiness proof.
func InterfaceStatus(c Config) []map[string]any {
	result := []map[string]any{}
	for _, i := range c.Interfaces {
		state := map[string]any{"interface": i.Name}
		if !i.shared() {
			state["dataplane_address"] = netip.MustParsePrefix(i.Address).Addr().String()
		} else {
			state["shared"] = true
		}
		link, err := netlink.LinkByName(i.Name)
		if err != nil {
			state["error"] = err.Error()
		} else {
			state["up"] = link.Attrs().Flags&net.FlagUp != 0
			state["carrier"] = link.Attrs().RawFlags&unix.IFF_LOWER_UP != 0
			state["ifindex"] = link.Attrs().Index
			state["mtu"] = link.Attrs().MTU
		}
		result = append(result, state)
	}
	return result
}
