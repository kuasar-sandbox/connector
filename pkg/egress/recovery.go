// SPDX-License-Identifier: Apache-2.0
package egress

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"
	"golang.org/x/sys/unix"
)

// A deployment owns the journal. Its path is unique to the deployment
// generation and independent of the short-lived gateway runtime directory.
type sharedIdentity struct {
	Namespace uint64
	Main      uplink.Device
	Address   netip.Prefix
}

type sharedJournal struct {
	Version    int
	Name       string
	RuntimeDir string
	Owners     []sharedIdentity
	Bindings   []*uplink.Binding
	path       string
}

func (c *Config) SharedInterfaces() []string {
	var names []string
	for _, i := range c.Interfaces {
		if i.shared() {
			names = append(names, i.Name)
		}
	}
	slices.Sort(names)
	return names
}

func identify(b *uplink.Binding) (sharedIdentity, error) {
	if len(b.Addresses) != 1 {
		return sharedIdentity{}, fmt.Errorf("shared gateway %s requires one IPv4 address", b.Main.Name)
	}
	return sharedIdentity{b.Namespace, b.Main, b.Addresses[0]}, nil
}

func inspectOwners(names []string, cleanup bool) ([]sharedIdentity, error) {
	var owners []sharedIdentity
	for _, name := range names {
		var b *uplink.Binding
		var err error
		if cleanup {
			b, err = uplink.InspectForCleanup(name)
		} else {
			b, err = uplink.Inspect(name, nil)
		}
		if err != nil {
			return nil, err
		}
		owner, err := identify(b)
		if err != nil {
			return nil, err
		}
		owners = append(owners, owner)
	}
	return owners, nil
}

// Serialize startup and external cleanup even when /run has disappeared.
// Lock the stable directory inode across atomic replacement of the journal.
func lockJournal(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("shared state needs an absolute clean path")
	}
	dir := filepath.Dir(path)
	if err := privateDirectory(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("shared gateway ownership busy: %w", err)
	}
	return f, nil
}

func (j *sharedJournal) save(bindings []*uplink.Binding) error {
	if bindings == nil {
		bindings = []*uplink.Binding{}
	}
	j.Bindings = bindings
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return writeOutput(j.path, raw)
}

func loadJournal(path string) (*sharedJournal, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("invalid shared state file %s", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	j := &sharedJournal{path: path}
	if err = json.Unmarshal(raw, j); err != nil {
		return nil, err
	}
	if j.Version != 1 || len(j.Owners) == 0 || j.Bindings == nil || j.Name == "" || j.RuntimeDir == "" {
		return nil, errors.New("invalid shared gateway journal")
	}
	for i, o := range j.Owners {
		if o.Namespace == 0 || o.Main.Name == "" || o.Main.Index <= 0 || o.Main.MAC == "" ||
			!o.Address.IsValid() || !o.Address.Addr().Is4() ||
			(i > 0 && j.Owners[i-1].Main.Name >= o.Main.Name) {
			return nil, errors.New("invalid shared gateway owners")
		}
	}
	return j, nil
}

func (j *sharedJournal) verify(c *Config) error {
	var names []string
	for _, owner := range j.Owners {
		names = append(names, owner.Main.Name)
	}
	if c != nil && (j.Name != c.Name || j.RuntimeDir != c.RuntimeDir || !slices.Equal(names, c.SharedInterfaces())) {
		return errors.New("shared gateway deployment changed, prepare a new generation")
	}
	current, err := inspectOwners(names, c == nil)
	if err != nil {
		return err
	}
	for i, owner := range j.Owners {
		if owner != current[i] {
			return fmt.Errorf("shared gateway %s identity changed, explicit maintenance required", owner.Main.Name)
		}
	}
	return nil
}

func (j *sharedJournal) owns(b *uplink.Binding) bool {
	owner, err := identify(b)
	return err == nil && slices.Contains(j.Owners, owner)
}

// A deployment journal must survive a crash independently of runtime
// snapshots, even when the same directory has several mount points.
func checkJournalPath(c *Config, path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("shared state needs an absolute clean path")
	}
	runtime, err := plannedDirectory(c.RuntimeDir)
	if err != nil {
		return err
	}
	parent, err := plannedDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	journal := filepath.Join(parent, filepath.Base(path))
	first, err := PlannedChild(runtime, journal)
	if err != nil {
		return err
	}
	child, err := PlannedChild(journal, runtime)
	if err != nil {
		return err
	}
	if slices.Contains(gatewayRuntimeFiles, first) || child != "" {
		return fmt.Errorf("shared state %s conflicts with gateway runtime %s", path, c.RuntimeDir)
	}
	return nil
}

// PrepareShared captures the original interfaces in the actual gateway
// namespace before the first service launch. Never adopt a replacement.
func PrepareShared(c *Config, path string) error {
	if err := checkJournalPath(c, path); err != nil {
		return err
	}
	lock, err := lockJournal(path)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Lstat(path); err == nil {
		return CheckShared(c, path)
	} else if !os.IsNotExist(err) {
		return err
	}
	owners, err := inspectOwners(c.SharedInterfaces(), false)
	if err != nil {
		return err
	}
	if len(owners) == 0 {
		return errors.New("gateway has no shared interfaces")
	}
	j := &sharedJournal{Version: 1, Name: c.Name, RuntimeDir: c.RuntimeDir, Owners: owners, path: path}
	return j.save(nil)
}

func CheckShared(c *Config, path string) error {
	if err := checkJournalPath(c, path); err != nil {
		return err
	}
	j, err := loadJournal(path)
	if err != nil {
		return err
	}
	return j.verify(c)
}

func (j *sharedJournal) cleanup() error {
	if len(j.Bindings) == 0 {
		return nil
	}
	if err := j.verify(nil); err != nil {
		return err
	}
	for _, b := range j.Bindings {
		if b == nil || !j.owns(b) {
			return errors.New("shared gateway binding owner mismatch")
		}
		if b.Filter != 0 && b.FilterPriority == 0 {
			return errors.New("missing gateway filter priority in deployment journal")
		}
	}
	if err := cleanBindings(j.Bindings); err != nil {
		return err
	}
	return j.save(nil)
}

// Preflight every identity before touching the first binding. Both the
// deployment journal and standalone runtime records use this sequence.
func cleanBindings(bindings []*uplink.Binding) error {
	for _, b := range bindings {
		if err := b.VerifyRecovery(); err != nil {
			return err
		}
	}
	for _, b := range bindings {
		if b.Host.Index != 0 {
			if err := b.Remove(); err != nil {
				return err
			}
		}
		if err := b.VerifyRemoved(); err != nil {
			return err
		}
	}
	return nil
}

// RecoverShared uses only the retained journal. No policy files or runtime
// directory from the crashed container are needed.
func RecoverShared(path string) error {
	lock, err := lockJournal(path)
	if err != nil {
		return err
	}
	defer lock.Close()
	j, err := loadJournal(path)
	if err != nil {
		return err
	}
	return j.cleanup()
}
