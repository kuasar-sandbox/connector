// SPDX-License-Identifier: Apache-2.0
package uplink

import (
	"fmt"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// Fragments arrive before transport port demultiplexing. A second process
// could retain a first fragment across the original owner's reload. Bind an
// unlistened abstract Unix socket per device/address in this network namespace.
// This works across mount namespaces and the kernel releases it on last close.
type FragmentOwners []*os.File

func (g FragmentOwners) Close() {
	for _, f := range g {
		_ = f.Close()
	}
}

func fragmentOwnerName(index int, address netip.Addr) string {
	return fmt.Sprintf("@connector.fragments.v1.%d.%s", index, address)
}

func (b *Binding) ClaimFragments() (FragmentOwners, error) {
	var owners FragmentOwners
	for _, p := range b.Addresses {
		name := fragmentOwnerName(b.Main.Index, p.Addr())
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			owners.Close()
			return nil, err
		}
		owners = append(owners, os.NewFile(uintptr(fd), name))
		if err = unix.Bind(fd, &unix.SockaddrUnix{Name: name}); err != nil {
			owners.Close()
			return nil, fmt.Errorf("claim fragment reassembly on %s (%s), one independent receiver per address: %w", b.Main.Name, p.Addr(), err)
		}
	}
	return owners, nil
}
