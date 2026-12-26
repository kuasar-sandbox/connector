package tapfd

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ifReq mirrors the kernel struct ifreq used by TUNSETIFF. Only ifr_name (the
// first 16 bytes) and ifr_flags (the next 2 bytes) are populated; the rest is
// padding to reach the ABI struct size.
type ifReq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

const tunDevice = "/dev/net/tun"

// OpenTap opens /dev/net/tun and attaches to the existing persistent tap device
// named `tapName` via TUNSETIFF. Returns the new fd as an *os.File.
//
// The caller must already be inside the netns where the tap lives (use
// netns.Do() to enter switch-netns). The returned file owns the underlying fd
// and is non-blocking; the caller must Close() it (or transfer ownership
// elsewhere, e.g. via SCM_RIGHTS).
//
// extraFlags is the TUNSETIFF ifr_flags bitmask excluding IFF_TAP (added
// implicitly). The canonical value for virtio-net VMM handoff is
// unix.IFF_NO_PI|unix.IFF_VNET_HDR — the resulting queue fd carries a
// virtio-net header, the framing cloud-hypervisor / Firecracker / QEMU
// expect on a tap fd. The vnet_hdr flag attaches to
// this fd here, regardless of how the persistent device was created.
func OpenTap(tapName string, extraFlags uint16) (*os.File, error) {
	return openTap(tapName, extraFlags, false)
}

func openTap(tapName string, extraFlags uint16, allowTemplate bool) (*os.File, error) {
	if len(tapName) == 0 || len(tapName) >= 16 || strings.IndexByte(tapName, 0) >= 0 {
		return nil, fmt.Errorf("invalid tap name %q (must be 1..15 chars)", tapName)
	}

	fd, err := unix.Open(tunDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunDevice, err)
	}

	var req ifReq
	copy(req.Name[:], tapName)
	req.Flags = extraFlags | unix.IFF_TAP

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd),
		uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req))); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF %s: %w", tapName, errno)
	}

	// The standalone creator may request a kernel-assigned name.
	got := cstr(req.Name[:])
	if got != tapName && !allowTemplate {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF returned unexpected name %q (wanted %q)", got, tapName)
	}

	// Tap fds need explicit non-blocking mode because the kernel only
	// registers the device for poll() after TUNSETIFF, and Go's runtime
	// won't pollify a fd unless it was created with non-blocking semantics
	// from the start. See https://github.com/golang/go/issues/30426.
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set nonblock on %s: %w", tapName, err)
	}

	return os.NewFile(uintptr(fd), got), nil
}

// cstr trims trailing NULs from a fixed-size C-style byte array.
func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

const (
	// FramingVirtio includes the virtio-net header expected by VMMs.
	FramingVirtio = "virtio"
	// FramingEthernet delivers complete Ethernet frames without a prefix.
	FramingEthernet = "ethernet"
)

func framingFlags(framing string) (uint16, error) {
	switch framing {
	case "", FramingVirtio:
		return unix.IFF_NO_PI | unix.IFF_VNET_HDR, nil
	case FramingEthernet:
		return unix.IFF_NO_PI, nil
	default:
		return 0, fmt.Errorf("unsupported TAP framing %q", framing)
	}
}

// CheckFraming verifies a single-queue TAP's actual kernel flags. Receiving
// Ethernet consumers must also require the provider's explicit acknowledgement.
func CheckFraming(f *os.File, framing string) error {
	flags, err := framingFlags(framing)
	if err != nil {
		return err
	}
	req, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(int(f.Fd()), unix.TUNGETIFF, req); err != nil {
		return fmt.Errorf("TUNGETIFF: %w", err)
	}
	const mask = unix.IFF_TUN | unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_MULTI_QUEUE
	if req.Uint16()&mask != flags|unix.IFF_TAP {
		return fmt.Errorf("TAP framing %q: unexpected flags %#x", framing, req.Uint16())
	}
	return nil
}

// OpenTapWithFraming opens an existing TAP in the caller's network namespace.
// An empty framing preserves the legacy virtio-net handoff.
func OpenTapWithFraming(tapName, framing string) (*os.File, error) {
	// A net.InterfaceByName lookup dumps every link in a large switch.
	req, err := unix.NewIfreq(tapName)
	if err != nil {
		return nil, err
	}
	ctl, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(ctl)
	if err := unix.IoctlIfreq(ctl, unix.SIOCGIFINDEX, req); err != nil {
		return nil, fmt.Errorf("lookup TAP %s: %w", tapName, err)
	}
	index := req.Uint32()
	f, err := openFramedTap(tapName, framing, false)
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(ctl, unix.SIOCGIFINDEX, req); err != nil || req.Uint32() != index {
		f.Close()
		return nil, fmt.Errorf("TAP %s changed during open", tapName)
	}
	return f, nil
}

// OpenOrCreateTapWithFraming also allows a new nonpersistent TAP, including
// a kernel name template. File.Name reports the actual device name.
func OpenOrCreateTapWithFraming(tapName, framing string) (*os.File, error) {
	return openFramedTap(tapName, framing, true)
}

func openFramedTap(name, framing string, create bool) (*os.File, error) {
	flags, err := framingFlags(framing)
	if err != nil {
		return nil, err
	}
	f, err := openTap(name, flags, create)
	if err != nil {
		return nil, err
	}
	if err := CheckFraming(f, framing); err != nil {
		f.Close()
		return nil, err
	}
	// A persistent TAP can retain offloads from its previous virtio owner.
	// A raw consumer has no virtio-net header to describe partial checksums
	// or segmented frames. Only reset them after we own the exclusive queue.
	if framing == FramingEthernet {
		if err := unix.IoctlSetInt(int(f.Fd()), unix.TUNSETOFFLOAD, 0); err != nil {
			f.Close()
			return nil, fmt.Errorf("reset TAP offloads: %w", err)
		}
	}
	return f, nil
}
