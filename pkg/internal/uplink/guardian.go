package uplink

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Worker switches outlive Start and Serve. Pass the original open file
// descriptions to a small copy of this executable. This also works when
// vswitch is embedded in a Go binary without connector-ctl on PATH.
const guardian = "connector-uplink-guardian"

func init() {
	if len(os.Args) != 1 || os.Args[0] != guardian || os.Getenv("CONNECTOR_FD_HANDOFF") != "1" {
		return
	}
	if runGuardian() != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

type handoff struct {
	Binding Binding
	MapID   ebpf.MapID
	Ports   []uint16
}

// The name is private to this generation, even if the TAP is renamed.
// Bind the completion signal after the inherited lease descriptors. A normal
// exit releases it last. It never accepts connections or sends packets.
func (b *Binding) guardianSignal() (int, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	name := fmt.Sprintf("@connector.guardian.v1.%d.%s", b.Tap.Index, b.Tap.Name)
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: name}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func runGuardian() error {
	var h handoff
	if err := json.NewDecoder(os.Stdin).Decode(&h); err != nil {
		return err
	}
	if err := h.Binding.Check(); err != nil {
		return err
	}
	request, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	if err = unix.IoctlIfreq(3, unix.TUNGETIFF, request); err != nil {
		return err
	}
	if request.Name() != h.Binding.Tap.Name {
		return errors.New("unexpected reassembly TAP")
	}
	signal, err := h.Binding.guardianSignal()
	if err != nil {
		return err
	}
	defer unix.Close(signal)
	tap := os.NewFile(3, "fragments")
	defer tap.Close()
	leases, err := ebpf.NewMapFromFD(4)
	if err != nil {
		return err
	}
	defer leases.Close()
	info, err := leases.Info()
	if err != nil {
		return err
	}
	if id, ok := info.ID(); !ok || id != h.MapID || info.Type != ebpf.SkStorage {
		return errors.New("unexpected lease map")
	}
	fd := 5
	for _, p := range h.Binding.Addresses {
		for _, port := range h.Ports {
			sa, err := unix.Getsockname(fd)
			if err != nil {
				return err
			}
			a, ok := sa.(*unix.SockaddrInet4)
			kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
			if err != nil {
				return err
			}
			if kind != unix.SOCK_DGRAM || !ok || a.Addr != p.Addr().As4() || a.Port != int(port) {
				return errors.New("unexpected lease socket")
			}
			var active uint32
			if err = leases.Lookup(uint32(fd), &active); err != nil {
				return err
			}
			fd++
		}
	}
	for _, p := range h.Binding.Addresses {
		sa, e := unix.Getsockname(fd)
		owner, ok := sa.(*unix.SockaddrUnix)
		if e != nil || !ok || owner.Name != fragmentOwnerName(h.Binding.Main.Index, p.Addr()) {
			return errors.New("unexpected fragment owner socket")
		}
		fd++
	}
	// Close UDP leases and fragment owners before the nonpersistent TAP,
	// without relying on os.Exit to reclaim inherited raw descriptors.
	defer func() {
		for i := 5; i < fd; i++ {
			_ = unix.Close(i)
		}
	}()
	if _, err = os.Stdout.Write([]byte{1}); err != nil {
		return err
	}
	_ = os.Stdout.Close()
	// Removing the private link ends the switch lifetime. If killed, the
	// kernel removes each socket from UDP lookup before allowing a rebind.
	return new(fragmentGate).run(tap, func() bool { return h.Binding.Check() == nil })
}

func dup(fd int) (*os.File, error) {
	n, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(n), "uplink"), nil
}

// Persist hands the leases to their lifetime owner. On success the caller
// no longer owns r; Binding.Remove tears down the persistent data plane.
func (r *Relay) Persist(ports []uint16) error {
	leases := r.objects.Maps["leases"]
	info, err := leases.Info()
	if err != nil {
		return err
	}
	id, _ := info.ID()
	ports = append([]uint16(nil), ports...)
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	conf, err := json.Marshal(handoff{*r.Binding, id, ports})
	if err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/exe")
	cmd.Args[0] = guardian
	cmd.Env = []string{"CONNECTOR_FD_HANDOFF=1"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = bytes.NewReader(conf)
	cmd.ExtraFiles = []*os.File{r.tap}
	defer func() {
		for _, f := range cmd.ExtraFiles[1:] {
			f.Close()
		}
	}()
	f, err := dup(leases.FD())
	if err != nil {
		return err
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, f)
	for _, p := range r.Addresses {
		for _, port := range ports {
			fd, ok := r.sockets[netip.AddrPortFrom(p.Addr(), port)]
			if !ok {
				return errors.New("missing socket during handoff")
			}
			f, err = dup(fd)
			if err != nil {
				return err
			}
			cmd.ExtraFiles = append(cmd.ExtraFiles, f)
		}
	}
	for _, owner := range r.owners {
		f, err = dup(int(owner.Fd()))
		if err != nil {
			return err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, f)
	}
	ready, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer ready.Close()
	cmd.Stdout = w
	err = cmd.Start()
	w.Close()
	if err != nil {
		return fmt.Errorf("start shared uplink guardian: %w", err)
	}
	r.holder = cmd.Process
	go func() { _ = cmd.Wait() }()
	_ = ready.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ack [1]byte
	if _, err = io.ReadFull(ready, ack[:]); err != nil || ack[0] != 1 {
		_ = cmd.Process.Kill()
		return fmt.Errorf("shared uplink guardian rejected socket transfer (%v)", err)
	}
	if err = r.Publish(ports); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	for _, fd := range r.sockets {
		_ = unix.Close(fd)
	}
	r.sockets = nil
	// The guardian bound its generation-specific completion signal before
	// acknowledging the handoff. Only new, acknowledged writers can rely on it.
	r.GuardianConfirmed = true
	r.release()
	return nil
}
