package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	// TC filter priority for our programs
	TCFilterPriority = 1
)

// Direction represents TC hook direction.
type Direction int

const (
	Ingress Direction = iota
	Egress
)

// tcParent returns the TC parent handle for the given direction.
func tcParent(direction Direction) uint32 {
	if direction == Ingress {
		return netlink.HANDLE_MIN_INGRESS
	}
	return netlink.HANDLE_MIN_EGRESS
}

// newClsactQdisc creates a clsact qdisc for the given link index.
func newClsactQdisc(linkIndex int) *netlink.GenericQdisc {
	return &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: linkIndex,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_INGRESS,
		},
		QdiscType: "clsact",
	}
}

// newBpfFilter creates a BPF TC filter.
func newBpfFilter(ifIndex int, direction Direction, prog *ebpf.Program) *netlink.BpfFilter {
	return &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: ifIndex,
			Parent:    tcParent(direction),
			Priority:  TCFilterPriority,
			Protocol:  3, // ETH_P_ALL
		},
		Fd:           prog.FD(),
		Name:         prog.String(),
		DirectAction: true,
	}
}

// AttachTC attaches a BPF program to a TC hook on the given interface.
func AttachTC(ifName string, prog *ebpf.Program, direction Direction) error {
	link, err := netlinkLinkByName(ifName)
	if err != nil {
		return fmt.Errorf("failed to get link %s: %w", ifName, err)
	}

	return attachTCToLink(link, prog, direction)
}

func attachTCToLink(link netlink.Link, prog *ebpf.Program, direction Direction) error {
	ifIndex := link.Attrs().Index
	ifName := link.Attrs().Name

	// Ensure clsact qdisc exists
	if err := ensureClsactQdisc(link); err != nil {
		return fmt.Errorf("failed to ensure clsact qdisc on %s: %w", ifName, err)
	}

	if err := netlinkFilterAdd(newBpfFilter(ifIndex, direction, prog)); err != nil {
		return fmt.Errorf("failed to add TC filter to %s: %w", ifName, err)
	}

	return nil
}

// ensureClsactQdisc ensures that a clsact qdisc exists on the link.
func ensureClsactQdisc(link netlink.Link) error {
	qdiscs, err := netlinkQdiscList(link)
	if err != nil {
		return fmt.Errorf("failed to list qdiscs: %w", err)
	}

	// Check if clsact already exists
	for _, qdisc := range qdiscs {
		if qdisc.Type() == "clsact" {
			return nil // Already exists
		}
	}

	if err := netlinkQdiscAdd(newClsactQdisc(link.Attrs().Index)); err != nil {
		return fmt.Errorf("failed to add clsact qdisc: %w", err)
	}

	return nil
}

// DetachTC removes all TC BPF filters from a link.
func DetachTC(ifName string) error {
	link, err := netlinkLinkByName(ifName)
	if err != nil {
		return fmt.Errorf("failed to get link %s: %w", ifName, err)
	}

	return detachTCFromLink(link)
}

func detachTCFromLink(link netlink.Link) error {
	// Remove ingress filters
	filters, err := netlinkFilterList(link, netlink.HANDLE_MIN_INGRESS)
	if err == nil {
		for _, f := range filters {
			_ = netlinkFilterDel(f)
		}
	}

	// Remove egress filters
	filters, err = netlinkFilterList(link, netlink.HANDLE_MIN_EGRESS)
	if err == nil {
		for _, f := range filters {
			_ = netlinkFilterDel(f)
		}
	}

	return nil
}

// RemoveClsactQdisc removes the clsact qdisc from a link.
func RemoveClsactQdisc(ifName string) error {
	link, err := netlinkLinkByName(ifName)
	if err != nil {
		return fmt.Errorf("failed to get link %s: %w", ifName, err)
	}

	return netlinkQdiscDel(newClsactQdisc(link.Attrs().Index))
}

// HasTCFilter checks if a BPF TC filter exists on the given link.
func HasTCFilter(link Link, direction Direction) bool {
	filters, err := netlinkFilterList(link, tcParent(direction))
	if err != nil {
		return false
	}

	for _, f := range filters {
		if _, ok := f.(*netlink.BpfFilter); ok {
			return true
		}
	}
	return false
}

// TCM_IFINDEX_MAGIC_BLOCK is the magic ifindex value that tells the kernel
// to interpret tcm_parent as a block index instead of a qdisc handle.
// See: include/uapi/linux/rtnetlink.h
const TCM_IFINDEX_MAGIC_BLOCK = -1

// newClsactWithBlock creates a clsact qdisc with an ingress_block binding.
func newClsactWithBlock(ifIndex int, blockIndex uint32) *netlink.GenericQdisc {
	block := blockIndex
	return &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex:    ifIndex,
			Handle:       netlink.MakeHandle(0xffff, 0),
			Parent:       netlink.HANDLE_INGRESS,
			IngressBlock: &block,
		},
		QdiscType: "clsact",
	}
}

// Query just the target qdisc. QdiscList(link) dumps every link before
// filtering in userspace, which is costly for each individual Attach.
func clsactIngressBlock(index int) (uint32, error) {
	// For a targeted GET the kernel emits a notification. Request an
	// explicit echo for our socket and an ACK even if no data is emitted.
	req := nl.NewNetlinkRequest(unix.RTM_GETQDISC, unix.NLM_F_ECHO|unix.NLM_F_ACK)
	base := newClsactQdisc(index).Attrs()
	msg := &nl.TcMsg{Ifindex: int32(index), Parent: base.Parent, Handle: base.Handle}
	req.AddData(msg)
	replies, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWQDISC)
	if err != nil {
		return 0, err
	}
	if len(replies) != 1 || len(replies[0]) < msg.Len() {
		return 0, fmt.Errorf("unexpected qdisc response for ifindex %d", index)
	}
	reply := nl.DeserializeTcMsg(replies[0])
	if reply.Ifindex != msg.Ifindex || reply.Handle != msg.Handle {
		return 0, fmt.Errorf("unexpected qdisc identity for ifindex %d", index)
	}
	attrs, err := nl.ParseRouteAttr(replies[0][msg.Len():])
	if err != nil {
		return 0, err
	}
	var kind string
	var block uint32
	for _, a := range attrs {
		switch a.Attr.Type {
		case nl.TCA_KIND:
			kind = nl.BytesToString(a.Value)
		case nl.TCA_INGRESS_BLOCK:
			if len(a.Value) == 4 {
				block = binary.NativeEndian.Uint32(a.Value)
			}
		}
	}
	if kind != "clsact" {
		return 0, fmt.Errorf("expected clsact on ifindex %d, found %q", index, kind)
	}
	return block, nil
}

// CheckIngressBlock verifies the binding without modifying an existing qdisc.
func CheckIngressBlock(index int, want uint32) error {
	got, err := netlinkIngressBlock(index)
	if err != nil {
		return fmt.Errorf("check clsact on ifindex %d: %w", index, err)
	}
	if got != want {
		return fmt.Errorf("clsact on ifindex %d has ingress block %d, expected %d", index, got, want)
	}
	return nil
}

// IngressBlockLinks returns the links bound to a particular clsact ingress block.
func IngressBlockLinks(block uint32) (map[int]bool, error) {
	qs, err := netlinkQdiscList(nil)
	if err != nil {
		return nil, err
	}
	bound := make(map[int]bool)
	for _, q := range qs {
		a := q.Attrs()
		if q.Type() == "clsact" && a.IngressBlock != nil && *a.IngressBlock == block {
			bound[a.LinkIndex] = true
		}
	}
	return bound, nil
}

// AddClsactWithBlock reuses a clsact only if the ingress block matches.
func AddClsactWithBlock(ifIndex int, blockIndex uint32) error {
	if err := netlinkQdiscAdd(newClsactWithBlock(ifIndex, blockIndex)); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return CheckIngressBlock(ifIndex, blockIndex)
		}
		return fmt.Errorf("failed to add clsact with block: %w", err)
	}
	return nil
}

// AddBlockFilter adds a BPF filter to a shared TC block.
func AddBlockFilter(blockIndex uint32, prog *ebpf.Program) error {
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: TCM_IFINDEX_MAGIC_BLOCK,
			Parent:    blockIndex,
			Priority:  TCFilterPriority,
			Protocol:  3, // ETH_P_ALL
		},
		Fd:           prog.FD(),
		Name:         prog.String(),
		DirectAction: true,
	}
	return netlinkFilterAdd(filter)
}

func directIngress(p *netlink.BpfFilter) bool {
	return p.Priority == TCFilterPriority && p.Protocol == unix.ETH_P_ALL &&
		p.DirectAction && (p.Chain == nil || *p.Chain == 0)
}

// CheckIngressProgram verifies the expected direct-action classifier on a device.
// Older metadata lacks an ID. Only in that case check the program name
// recorded by newBpfFilter, without relying on its process-local fd.
func CheckIngressProgram(link netlink.Link, id int, legacyName string) error {
	filters, err := netlinkFilterList(link, tcParent(Ingress))
	if err != nil {
		return fmt.Errorf("list ingress on %s: %w", link.Attrs().Name, err)
	}
	if hasIngressProgram(filters, id, legacyName) {
		return nil
	}
	return fmt.Errorf("ingress program %d not attached to %s as expected", id, link.Attrs().Name)
}

func hasIngressProgram(filters []netlink.Filter, id int, legacyName string) bool {
	for _, f := range filters {
		p, ok := f.(*netlink.BpfFilter)
		if !ok || !directIngress(p) || p.Id <= 0 {
			continue
		}
		if p.Id == id || (id == 0 && legacyName != "" && strings.HasPrefix(p.Name, "SchedCLS("+legacyName+")#")) {
			return true
		}
	}
	return false
}

// CheckBlockProgram verifies the classifier installed by AddBlockFilter on
// this block. A different program or a different attachment cannot substitute.
func CheckBlockProgram(blockIndex uint32, id int) error {
	if id <= 0 {
		return fmt.Errorf("missing ingress program ID for block %d", blockIndex)
	}
	return checkBlockProgram(blockIndex, id, "")
}

// CheckNamedBlockProgram checks the classifier name saved by AddBlockFilter
// for switches whose metadata does not record a kernel program ID.
func CheckNamedBlockProgram(blockIndex uint32, name string) error {
	return checkBlockProgram(blockIndex, 0, name)
}

func checkBlockProgram(blockIndex uint32, id int, name string) error {
	block := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: TCM_IFINDEX_MAGIC_BLOCK}}
	filters, err := netlinkFilterList(block, blockIndex)
	if err != nil {
		return fmt.Errorf("list filters on block %d: %w", blockIndex, err)
	}
	if hasIngressProgram(filters, id, name) {
		return nil
	}
	if name != "" {
		return fmt.Errorf("ingress program %s not attached to block %d as expected", name, blockIndex)
	}
	return fmt.Errorf("ingress program %d not attached to block %d as expected", id, blockIndex)
}

// HasBlockFilter checks if a BPF filter exists on a shared TC block.
func HasBlockFilter(blockIndex uint32) bool {
	dummyLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: TCM_IFINDEX_MAGIC_BLOCK}}
	filters, err := netlinkFilterList(dummyLink, blockIndex)
	if err != nil {
		return false
	}
	for _, f := range filters {
		if _, ok := f.(*netlink.BpfFilter); ok {
			return true
		}
	}
	return false
}

// CreateDummyLink creates a dummy network device to serve as a block anchor.
// Falls back to a tap device if the kernel lacks the dummy module (EOPNOTSUPP, e.g. WSL2).
func CreateDummyLink(name string) error {
	err := netlinkLinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: name},
	})
	if err == nil || !errors.Is(err, syscall.EOPNOTSUPP) {
		return err
	}
	// Fallback: dummy module not available, use tap device instead.
	// tap is lighter than veth (single device, no peer) and CONFIG_TUN
	// is built-in on virtually all kernels.
	return netlinkLinkAdd(&netlink.Tuntap{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		Mode:      netlink.TUNTAP_MODE_TAP,
	})
}

// CreateOwnedAnchor sets the generation marker at creation. A fallback
// TAP stays nonpersistent until the marker is installed, so process exit
// cannot leave an unmarked persistent device behind.
func CreateOwnedAnchor(name string, mac net.HardwareAddr) error {
	err := netlinkLinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: mac}})
	if !errors.Is(err, syscall.EOPNOTSUPP) {
		return err
	}
	tap := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: name}, Mode: netlink.TUNTAP_MODE_TAP, Flags: netlink.TUNTAP_DEFAULTS, NonPersist: true, Queues: 1}
	if err := netlinkLinkAdd(tap); err != nil {
		return err
	}
	fd := tap.Fds[0]
	defer fd.Close()
	if err := netlink.LinkSetHardwareAddr(tap, mac); err != nil {
		return err
	}
	return unix.IoctlSetInt(int(fd.Fd()), unix.TUNSETPERSIST, 1)
}

// deleteLinkByName deletes a network device by name.
func deleteLinkByName(name string) error {
	link, err := netlinkLinkByName(name)
	if err != nil {
		return fmt.Errorf("failed to get link %s: %w", name, err)
	}
	return netlinkLinkDel(link)
}

// DeleteLinkByNameInNs deletes a network device by name in the given namespace.
func DeleteLinkByNameInNs(ns NetNS, name string) error {
	return ns.Do(func() error {
		return deleteLinkByName(name)
	})
}
