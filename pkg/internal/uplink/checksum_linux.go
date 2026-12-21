package uplink

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A same-node tunnel may still carry CHECKSUM_PARTIAL for the inner
// TCP/UDP packet. AF_PACKET cannot tell VPP which nested header needs it.
// Make Linux finish the checksum on our Geneve veth before delivery. Never
// modify the borrowed uplink or the Pool receiver.
func completeTunnelChecksums(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	// SIOCETHTOOL takes an ifreq pointing to a struct ethtool_value.
	// Keep the data pointer visible to the GC across the system call.
	type value struct{ cmd, data uint32 }
	req := struct {
		name [unix.IFNAMSIZ]byte
		data *value
		_    [unsafe.Sizeof(unix.Ifreq{}) - unix.IFNAMSIZ - unix.SizeofPtr]byte
	}{data: &value{}}
	copy(req.name[:], name)
	for _, cmd := range []uint32{unix.ETHTOOL_STXCSUM, unix.ETHTOOL_GTXCSUM} {
		req.data.cmd = cmd
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&req)))
		if errno != 0 {
			return errno
		}
	}
	if req.data.data != 0 {
		return fmt.Errorf("TX checksum offload still enabled")
	}
	return nil
}
