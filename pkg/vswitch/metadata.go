package vswitch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net"

	"github.com/cilium/ebpf"
	"github.com/kuasar-sandbox/connector/pkg/internal/uplink"

	"github.com/kuasar-sandbox/connector/pkg/internal/bpf"
)

// SwitchMetadata is the JSON metadata stored in the BPF metadata map.
// Using JSON (rather than a fixed C struct) allows flexible schema evolution.
type SwitchMetadata struct {
	// ManagedPorts distinguishes generation-tagged ports from legacy
	// switches where only the management devices were tagged.
	ManagedPorts      bool              `json:"p,omitempty"`
	ManagedStarting   bool              `json:"s,omitempty"`
	Version           int               `json:"version,omitempty"`
	SwitchNetNS       string            `json:"switch_netns"`
	PortNetNS         string            `json:"port_netns"`
	LinkOwner         net.HardwareAddr  `json:"link_owner,omitempty"`
	IngressNX         int               `json:"ingress_nx,omitempty"`
	IngressMX         int               `json:"ingress_mx,omitempty"`
	WorkerLinks       []workerLink      `json:"worker_links,omitempty"`
	PortNamespace     uint64            `json:"port_namespace,omitempty"`
	Shared            *uplink.Binding   `json:"-"`
	TransitDev        string            `json:"transit_dev,omitempty"`
	TransitDevAddr    string            `json:"transit_dev_addr,omitempty"`
	TransitDevNexthop string            `json:"transit_dev_nexthop,omitempty"`
	MgmtExtracts      []MgmtExtractMeta `json:"mgmt_extracts,omitempty"`
	MgmtServices      []string          `json:"mgmt_services,omitempty"`
}

// MgmtExtractMeta holds metadata about a management extraction.
type MgmtExtractMeta struct {
	NetNS         string   `json:"netns"`
	Dev           string   `json:"dev"`
	ServiceRoutes []string `json:"service_routes"` // Extraction match CIDRs, not interface addresses
}

// A recovery record can be pinned before the anchor or first management
// device exists. It is usable for stop/repair, never for successful reuse.
func (m *SwitchMetadata) checkManagedStart() error {
	if m.Shared != nil {
		return nil
	}
	incomplete := (m.ManagedPorts || m.LinkOwner != nil) && (len(m.LinkOwner) != 6 || len(m.WorkerLinks) != m.MgmtCount()+1)
	for _, link := range m.WorkerLinks {
		if link.RetiredNamespace != 0 {
			return fmt.Errorf("managed repair incomplete: %w", ErrConfigMismatch)
		}
	}
	if m.ManagedStarting || incomplete {
		return fmt.Errorf("managed switch activation incomplete, stop or repair before retrying: %w", ErrConfigMismatch)
	}
	return nil
}

// Accessor methods for backward compatibility.

// SwitchNetnsName returns the switch namespace name.
func (m *SwitchMetadata) SwitchNetnsName() string { return m.SwitchNetNS }

// PortNetnsName returns the port namespace name.
func (m *SwitchMetadata) PortNetnsName() string { return m.PortNetNS }

// TransitDevName returns the transit device name.
func (m *SwitchMetadata) TransitDevName() string {
	if m.Shared != nil {
		return m.Shared.Main.Name
	}
	return m.TransitDev
}

func (m *SwitchMetadata) transitMode() string {
	if m.Shared != nil {
		return "shared"
	}
	return ""
}

// The old reader expects a string in transit_dev. An object makes it reject
// shared switches before it can treat a borrowed interface as movable.
type sharedMetadata struct {
	*SwitchMetadata
	Binding *uplink.Binding `json:"transit_dev"`
}

// Report the actual single lease for both auto and explicit selection.
// Preserve TransitDevAddr as the configured CIDR used for matching.
func (m *SwitchMetadata) transitOutputIP() string {
	if m.Shared == nil {
		return m.TransitDevAddrStr()
	}
	if len(m.Shared.Addresses) == 1 {
		return m.Shared.Addresses[0].Addr().String()
	}
	return ""
}

// TransitDevAddrStr returns the transit device address (CIDR format, e.g. "192.168.1.2/24").
func (m *SwitchMetadata) TransitDevAddrStr() string { return m.TransitDevAddr }

// TransitDevNexthopStr returns the transit device nexthop IP.
func (m *SwitchMetadata) TransitDevNexthopStr() string { return m.TransitDevNexthop }

// MgmtCount returns the number of management extractions.
func (m *SwitchMetadata) MgmtCount() int { return len(m.MgmtExtracts) }

// MgmtPlaneInfos reconstructs the management plane list for output from the
// stored metadata. The return-route metric is derived the same way it is
// installed at start time (100 + index).
func (m *SwitchMetadata) MgmtPlaneInfos() []MgmtPlaneInfo {
	if m == nil || len(m.MgmtExtracts) == 0 {
		return nil
	}
	out := make([]MgmtPlaneInfo, 0, len(m.MgmtExtracts))
	for i, me := range m.MgmtExtracts {
		out = append(out, MgmtPlaneInfo{
			Index:             i,
			MgmtNetNS:         me.NetNS,
			MgmtDev:           me.Dev,
			ServiceRoutes:     me.ServiceRoutes,
			ReturnRouteMetric: 100 + i,
		})
	}
	return out
}

// MgmtServiceInfos returns the management service translations for output.
func (m *SwitchMetadata) MgmtServiceInfos() []MgmtServiceInfo {
	if m == nil {
		return nil
	}
	return MgmtServiceInfosFromStrings(m.MgmtServices)
}

// The anchor and management devices are recorded before provisioning.
// Reserve their largest possible indexes and the namespace inodes.
func (cfg *Config) validateMetadataSize() error {
	return cfg.validatePlannedMetadata(nil)
}

func (cfg *Config) validatePlannedMetadata(binding *uplink.Binding) error {
	meta := initialMetadata(cfg)
	meta.LinkOwner = make(net.HardwareAddr, 6)
	meta.WorkerLinks = []workerLink{{Index: math.MaxInt32}}
	for range cfg.MgmtExtracts {
		meta.WorkerLinks = append(meta.WorkerLinks, workerLink{Index: math.MaxInt32, Peer: math.MaxInt32, Namespace: math.MaxUint64})
	}
	if cfg.TransitDevMode == "shared" {
		meta.IngressNX = math.MaxUint32
		if meta.MgmtCount() > 0 {
			meta.IngressMX = math.MaxUint32
		}
		if cfg.PortNetNS != "" {
			meta.PortNamespace = math.MaxUint64
		}
		if binding != nil {
			// PlanWorkerPair supplied names, addresses and namespace IDs.
			// Check the largest intermediate record before loading or pinning.
			b := *binding
			b.Host.Index, b.Private.Index = math.MaxInt32, math.MaxInt32
			b.Tap = uplink.Device{Name: b.Host.Name, Index: math.MaxInt32, MAC: b.Host.MAC}
			b.Filter, b.FilterPriority = math.MaxUint32, math.MaxUint16
			b.TransitIngress, b.Outbound, b.Reinject, b.AfterPacket = math.MaxUint32, math.MaxUint32, math.MaxUint32, math.MaxUint32
			b.GuardianConfirmed = true
			meta.Shared = &b
		}
	} else {
		meta.ManagedPorts = true
		if cfg.TransitAddrAuto {
			meta.TransitDevAddr = "255.255.255.255/32"
			meta.TransitDevNexthop = "255.255.255.255"
		}
	}
	_, err := encodeMetadata(meta)
	return err
}

func encodeMetadata(meta *SwitchMetadata) ([]byte, error) {
	var value any = meta
	if meta.Shared != nil {
		value = sharedMetadata{meta, meta.Shared}
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal metadata: %w", err)
	}
	if len(data) > bpf.MetadataMaxSize {
		return nil, fmt.Errorf("metadata too large: %d bytes exceeds max %d", len(data), bpf.MetadataMaxSize)
	}
	return data, nil
}

// SaveMetadata serializes metadata as JSON and writes it to the BPF metadata map.
func SaveMetadata(metadataMap BPFMap, meta *SwitchMetadata) error {
	data, err := encodeMetadata(meta)
	if err != nil {
		return err
	}
	if meta.Version == 0 {
		meta.Version = 1
	}
	buf := make([]byte, bpf.MetadataMaxSize)
	copy(buf, data)
	key := uint32(0)
	if err := metadataMap.Update(key, buf, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("failed to update metadata map: %w", err)
	}
	return nil
}

// LoadMetadata reads JSON metadata from the BPF metadata map.
func LoadMetadata(metadataMap BPFMap) (*SwitchMetadata, error) {
	buf := make([]byte, bpf.MetadataMaxSize)
	key := uint32(0)
	if err := metadataMap.Lookup(key, &buf); err != nil {
		return nil, fmt.Errorf("failed to read metadata map: %w", err)
	}
	// Trim trailing null bytes
	trimmed := bytes.TrimRight(buf, "\x00")
	if len(trimmed) == 0 {
		return &SwitchMetadata{}, nil
	}
	var meta SwitchMetadata
	if err := json.Unmarshal(trimmed, &meta); err != nil {
		shared := sharedMetadata{SwitchMetadata: &SwitchMetadata{}}
		if json.Unmarshal(trimmed, &shared) != nil || shared.Binding == nil || shared.Binding.Main.Name == "" || shared.Binding.Host.Name == "" || (shared.Binding.Filter == 0 && !shared.Binding.Activating) {
			return nil, fmt.Errorf("failed to unmarshal metadata: %w", err)
		}
		meta = *shared.SwitchMetadata
		meta.Shared = shared.Binding
	}
	return &meta, nil
}

// UpdateSwitchMetadata writes metadata from Config to the BPF map (JSON format).
func UpdateSwitchMetadata(metadataMap BPFMap, cfg *Config) error {
	return SaveMetadata(metadataMap, initialMetadata(cfg))
}

func initialMetadata(cfg *Config) *SwitchMetadata {
	meta := &SwitchMetadata{
		SwitchNetNS: cfg.SwitchNetNS,
		PortNetNS:   cfg.PortNetNS,
		TransitDev:  cfg.TransitDev,
	}
	if cfg.TransitDevMode == "shared" {
		meta.TransitDev = ""
	}
	if cfg.TransitDevMode != "shared" {
		meta.ManagedStarting = true
	}
	// A Config may be reused after a previous lease. Never publish its old
	// address or next hop until the current acquisition actually succeeds.
	if !cfg.TransitAddrAuto || cfg.TransitDevMode == "shared" {
		if cfg.TransitAddr != nil {
			meta.TransitDevAddr = cfg.TransitAddr.String()
		}
		if cfg.TransitNexthop != nil {
			meta.TransitDevNexthop = cfg.TransitNexthop.String()
		}
	}
	for _, me := range cfg.MgmtExtracts {
		routes := make([]string, len(me.ServiceRoutes))
		for i, r := range me.ServiceRoutes {
			routes[i] = r.String()
		}
		meta.MgmtExtracts = append(meta.MgmtExtracts, MgmtExtractMeta{
			NetNS:         me.NetNS,
			Dev:           me.Dev,
			ServiceRoutes: routes,
		})
	}
	for _, svc := range cfg.MgmtServices {
		meta.MgmtServices = append(meta.MgmtServices, svc.String())
	}
	return meta
}

// updateSwitchMetadataFields reads current metadata, applies the update function, and writes back.
func updateSwitchMetadataFields(metadataMap BPFMap, update func(*SwitchMetadata)) error {
	meta, err := LoadMetadata(metadataMap)
	if err != nil {
		return err
	}
	update(meta)
	return SaveMetadata(metadataMap, meta)
}

// GetSwitchMetadata reads metadata from the BPF map (JSON format).
func GetSwitchMetadata(metadataMap BPFMap) (*SwitchMetadata, error) {
	return LoadMetadata(metadataMap)
}
