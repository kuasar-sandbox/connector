package vswitch

import (
	nl "github.com/vishvananda/netlink"

	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/kuasar-sandbox/connector/pkg/dhcp"
	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
	"github.com/kuasar-sandbox/connector/pkg/netlink"
	"github.com/kuasar-sandbox/connector/pkg/netns"
)

// resetDeps resets all function variables to their original implementations.
// This should be called in test cleanup to avoid affecting other tests.
func resetDeps() {
	netnsGetByName = netns.GetByName
	netnsGetCurrent = netns.GetCurrent
	movePortFn = (*switchContext).movePort
	netnsMoveDevice = netns.MoveDevice
	netnsGetLinkInNs = netns.GetLinkInNs
	checkWorkerPeerFn = checkWorkerPeer
	netnsDoFn = func(ns *netns.NetNS, f func() error) error { return ns.Do(f) }

	bpfPinPathExists = bpf.PinPathExists
	bpfLoadObjects = bpf.LoadObjects
	bpfLoadPinnedMaps = bpf.LoadPinnedMaps
	bpfUnpinMaps = bpf.UnpinMaps

	dhcpRequest = dhcp.Request

	getSwitchConfigFn = GetSwitchConfig
	getSwitchMetadataFn = GetSwitchMetadata
	newMmappedSlotsFn = NewMmappedSlots
	newStatsManagerFn = NewStatsManager
	updateSwitchConfigFn = UpdateSwitchConfig
	saveMetadataFn = SaveMetadata
	recordWorkerLinkFn = recordWorkerLink
	netlinkCreateOwnedAnchor = netlink.CreateOwnedAnchor
	writeGeneveOptsFn = writeGeneveOpts
	validateAttachMTUFn = validateAttachMTU
	updateSwitchConfigFieldsFn = updateSwitchConfigFields
	updateSwitchMetadataFieldsFn = updateSwitchMetadataFields
	openSwitchFn = openSwitch
	bpfObjectsPinMaps = func(objects *bpf.Objects, name string) error { return objects.PinMaps(name) }
	bpfEnsureBPFFS = bpf.EnsureBPFFS
	acquireControlLockFn = AcquireControlLock
	verifyCurrentSwitchFn = verifyCurrentSwitch

	unixMmap = unix.Mmap
	unixMunmap = unix.Munmap

	osMkdir = os.Mkdir
	osOpen = os.Open
	syscallFlock = syscall.Flock

	netlinkLinkList = netlink.LinkList
	netlinkLinkByName = netlink.LinkByName
	netlinkLinkExists = netlink.LinkExists
	netlinkIsLinkUp = netlink.IsLinkUp
	netlinkIsLinkAdminUp = netlink.IsLinkAdminUp
	netlinkIsLinkDown = netlink.IsLinkDown
	netlinkHasTCFilter = netlink.HasTCFilter
	netlinkCheckIngressProgram = netlink.CheckIngressProgram
	netlinkCheckNamedBlockProgram = netlink.CheckNamedBlockProgram

	netlinkGetMTUInNs = netlink.GetMTUInNs
	netlinkSetMTUInNs = netlink.SetMTUInNs
	netlinkSetMTU = netlink.SetMTU
	netlinkDeleteVethPair = netlink.DeleteVethPair
	netlinkDelLinkByIndex = netlink.DeleteLinkByIndex
	netlinkDelLinkByIndexInNs = netlink.DeleteLinkByIndexInNs
	netlinkCreateVethPairs = netlink.CreateVethPairs
	netlinkCreateVethPair = netlink.CreateVethPair
	netlinkSetPortUp = nl.LinkSetUp
	netlinkSetLinkUp = netlink.SetLinkUp
	netlinkAttachTC = netlink.AttachTC
	netlinkSetHardwareAddr = netlink.SetHardwareAddr
	netlinkAddAddr = netlink.AddAddr
	netlinkListIPv4 = listTransitIPv4
	netlinkAddDefaultRoute = netlink.AddDefaultRoute
	netlinkAddDeviceRoute = netlink.AddDeviceRoute
	netlinkGetLinkIndexInNs = netlink.GetLinkIndexInNs
	netlinkDeleteLinkByNameInNs = netlink.DeleteLinkByNameInNs
	netlinkAddClsactWithBlock = netlink.AddClsactWithBlock
	netlinkAddBlockFilter = netlink.AddBlockFilter
	netlinkIngressBlockLinks = netlink.IngressBlockLinks
	netlinkHasBlockFilter = netlink.HasBlockFilter
}
