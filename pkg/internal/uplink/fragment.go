package uplink

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Only fragmented traffic visits the TAP. A table belongs to one generation
// of one uplink. Fixed buffers and per-eight-byte coverage bound both memory
// and insertion work even for a stream of tiny, out-of-order fragments.
const (
	maxDatagrams = 128
	fragmentTTL  = 2 * time.Second
)

type fragmentKey struct {
	addresses [8]byte
	protocol  byte
	id        uint16
}

type datagram struct {
	deadline         time.Time
	payload          [ReceiveMTU]byte
	covered          [128]uint64
	first            []byte
	bytes, end, last int
	ecnMask          byte
}

type fragmentTable struct {
	pending                           map[fragmentKey]*datagram
	Invalid, Full, Expired, Discarded uint64
	Assembled, Delivered, WriteFailed uint64
}

func (t *fragmentTable) expire(now time.Time) {
	for k, d := range t.pending {
		if !now.Before(d.deadline) {
			delete(t.pending, k)
			t.Expired++
		}
	}
}

func checksum(header []byte) uint16 {
	var sum uint32
	for len(header) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(header))
		header = header[2:]
	}
	for sum > 65535 {
		sum = (sum >> 16) + (sum & 65535)
	}
	return ^uint16(sum)
}

func (t *fragmentTable) accept(frame []byte, now time.Time) []byte {
	if len(frame) < 34 || frame[12] != 8 || frame[13] != 0 || frame[14]>>4 != 4 {
		t.Invalid++
		return nil
	}
	ip := frame[14:]
	h := int(ip[0]&15) * 4
	total := int(binary.BigEndian.Uint16(ip[2:]))
	offset := binary.BigEndian.Uint16(ip[6:])
	start := int(offset&0x1fff) * 8
	more := offset&0x2000 != 0
	count := total - h
	end := start + count
	key := fragmentKey{[8]byte(ip[12:20]), ip[9], binary.BigEndian.Uint16(ip[4:])}
	invalid := func() []byte { t.Invalid++; delete(t.pending, key); return nil }
	if h < 20 || total > len(ip) || count <= 0 || end > ReceiveMTU-20 || offset&0x8000 != 0 || (more && count%8 != 0) || (!more && start == 0) || checksum(ip[:h]) != 0 {
		return invalid()
	}
	if t.pending == nil {
		t.pending = make(map[fragmentKey]*datagram)
	}
	d := t.pending[key]
	if d != nil && !now.Before(d.deadline) {
		delete(t.pending, key)
		d = nil
		t.Expired++
	}
	if d == nil {
		if len(t.pending) >= maxDatagrams {
			t.expire(now)
		}
		if len(t.pending) >= maxDatagrams {
			t.Full++
			return nil
		}
		d = &datagram{deadline: now.Add(fragmentTTL)}
		t.pending[key] = d
	}
	if d.last != 0 && (!more || end >= d.last) || !more && end <= d.end {
		return invalid()
	}
	for i := start / 8; i < (end+7)/8; i++ {
		bit := uint64(1) << (i % 64)
		if d.covered[i/64]&bit != 0 {
			return invalid()
		}
		d.covered[i/64] |= bit
	}
	// Match IPv4 reassembly: never mix Not-ECT and ECN-capable
	// fragments. CE dominates either ECT codepoint, in either order.
	d.ecnMask |= 1 << (ip[1] & 3)
	if d.ecnMask&1 != 0 && d.ecnMask != 1 {
		return invalid()
	}
	if start == 0 {
		d.first = append([]byte(nil), frame[:14+h]...)
	}
	if !more {
		d.last = end
	}
	d.end = max(d.end, end)
	copy(d.payload[start:end], ip[h:total])
	d.bytes += count
	if d.last == 0 || d.bytes != d.last || d.first == nil {
		return nil
	}
	delete(t.pending, key)
	header := d.first[14:]
	if len(header)+d.last > ReceiveMTU {
		return invalid()
	}
	if d.ecnMask&(1<<3) != 0 {
		header[1] |= 3 // Preserve the first fragment's DSCP.
	}
	binary.BigEndian.PutUint16(header[2:], uint16(len(header)+d.last))
	header[6], header[7], header[10], header[11] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(header[10:], checksum(header))
	t.Assembled++
	return append(d.first, d.payload[:d.last]...)
}

// The control plane locks the gates across the native reload and the
// corresponding lease publication. An unsuccessful reload keeps its
// partially assembled datagrams. Frames waiting on either side of the TAP
// must independently match the committed generation.
type fragmentGate struct {
	sync.Mutex
	address [4]byte
	epoch   uint32
	table   fragmentTable
}

func (r *Relay) advanceFragments() error {
	g := &r.fragments
	if g.epoch == ^uint32(0) {
		return errors.New("fragment generation exhausted, restart required")
	}
	if err := r.objects.Maps["fragment_epoch"].Put(uint32(0), g.epoch+1); err != nil {
		return err
	}
	g.epoch++
	g.table.Discarded += uint64(len(g.table.pending))
	g.table.pending = nil
	return nil
}

// CommitFragments publishes a new reassembly generation only on commit.
// The caller serializes all control-plane mutations.
func CommitFragments(relays []*Relay, apply func() (bool, error)) error {
	for _, r := range relays {
		r.fragments.Lock()
		defer r.fragments.Unlock()
	}
	committed, err := apply()
	if err != nil || !committed {
		return err
	}
	for _, r := range relays {
		if err := r.advanceFragments(); err != nil {
			return err
		}
	}
	return nil
}

func (g *fragmentGate) accept(frame []byte, now time.Time) []byte {
	const dst = 14 + 16
	gateway := g.address != [4]byte{}
	if gateway {
		if len(frame) < dst+4 || binary.NativeEndian.Uint32(frame[dst:]) != g.epoch {
			return nil
		}
		copy(frame[dst:], g.address[:])
	}
	out := g.table.accept(frame, now)
	if out != nil && gateway {
		binary.NativeEndian.PutUint32(out[dst:], g.epoch)
	}
	return out
}

func (g *fragmentGate) inject(fd int, frame []byte) error {
	g.Lock()
	defer g.Unlock()
	if out := g.accept(frame, time.Now()); out != nil {
		n, err := unix.Write(fd, out)
		if err == nil && n == len(out) {
			g.table.Delivered++
			return nil
		}
		g.table.WriteFailed++
		if err == nil {
			return io.ErrShortWrite
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.ENOBUFS) {
			return err
		}
	}
	return nil
}

// A nonpersistent TAP feeds complete frames back through the original
// ingress device. This preserves SO_BINDTODEVICE and subsequent TC policy.
func (g *fragmentGate) run(tap *os.File, alive func() bool) error {
	var buf [ReceiveMTU + 14]byte
	fd := int(tap.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	next := time.Now()
	for {
		if now := time.Now(); !now.Before(next) {
			if !alive() {
				return nil
			}
			g.Lock()
			g.table.expire(now)
			g.Unlock()
			next = now.Add(250 * time.Millisecond)
		}
		n, err := unix.Poll(fds, 250)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		n, err = unix.Read(fd, buf[:])
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if err := g.inject(fd, buf[:n]); err != nil {
			return err
		}
	}
}
