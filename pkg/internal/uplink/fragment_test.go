package uplink

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"time"
)

func fragment(id, offset uint16, more bool, payload string) []byte {
	frame := make([]byte, 34+len(payload))
	frame[12] = 8
	ip := frame[14:]
	ip[0], ip[8], ip[9] = 0x45, 62, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:], id)
	if more {
		offset |= 0x2000
	}
	binary.BigEndian.PutUint16(ip[6:], offset)
	binary.BigEndian.PutUint16(ip[10:], checksum(ip[:20]))
	copy(ip[20:], payload)
	return frame
}

func TestReassemble(t *testing.T) {
	var table fragmentTable
	now := time.Unix(999, 0)
	first, last := fragment(7, 0, true, "01234567"), fragment(7, 1, false, "89a")
	if table.accept(last, now) != nil {
		t.Fatal("released the last fragment without the first")
	}
	got := table.accept(first, now)
	if !bytes.Equal(got, fragment(7, 0, false, "0123456789a")) {
		t.Fatalf("bad reassembly %x", got)
	}
	table.accept(first, now)
	table.accept(first, now)
	if table.Invalid != 1 || len(table.pending) != 0 {
		t.Fatal("overlap did not invalidate datagram")
	}
	table.accept(first, now)
	if table.accept(last, now.Add(fragmentTTL)) != nil || table.Expired != 1 {
		t.Fatal("expired fragments joined")
	}
	for i := range maxDatagrams {
		table.accept(fragment(uint16(100+i), 0, true, "abcdefgh"), now.Add(fragmentTTL))
	}
	if table.Full != 1 || len(table.pending) != maxDatagrams {
		t.Fatal("datagram limit not enforced")
	}
	table.expire(now.Add(2 * fragmentTTL))
	if len(table.pending) != 0 {
		t.Fatal("stale datagrams retained")
	}
}

func TestFragmentBounds(t *testing.T) {
	var table fragmentTable
	frame := fragment(1, 0, true, "12345678")
	badChecksum := append([]byte(nil), frame...)
	badChecksum[24] ^= 1
	for _, bad := range [][]byte{nil, frame[:33], frame[:34], badChecksum, fragment(1, 0, true, "123"), fragment(1, 8191, false, "12345678")} {
		before := table.Invalid
		if table.accept(bad, time.Now()) != nil || table.Invalid != before+1 || len(table.pending) != 0 {
			t.Fatalf("accepted malformed fragment %x", bad)
		}
	}
}

func TestFragmentGateQueuedFrames(t *testing.T) {
	now := time.Now()
	g := fragmentGate{address: [4]byte{192, 0, 2, 1}, epoch: 5}
	makeFrame := func(epoch uint32, first bool) []byte {
		f := fragment(10, 1, false, "tail")
		if first {
			f = fragment(10, 0, true, "01234567")
		}
		copy(f[30:], g.address[:])
		f[24], f[25] = 0, 0
		binary.BigEndian.PutUint16(f[24:], checksum(f[14:34]))
		binary.NativeEndian.PutUint32(f[30:], epoch)
		return f
	}
	// Old frames can reach userspace after an entire cutover.
	for _, f := range [][]byte{makeFrame(4, true), makeFrame(5, false), makeFrame(4, false)} {
		if got := g.accept(f, now); got != nil {
			t.Fatal("mixed generations", got)
		}
	}
	got := g.accept(makeFrame(5, true), now)
	if len(got) != 46 || string(got[34:]) != "01234567tail" || binary.NativeEndian.Uint32(got[30:]) != 5 {
		t.Fatalf("bad reinjection frame %x", got)
	}
	copy(got[30:], g.address[:])
	if checksum(got[14:34]) != 0 {
		t.Fatal("invalid restored checksum")
	}
}

func TestFragmentECN(t *testing.T) {
	tos := func(f []byte, value byte) []byte {
		ip := f[14:34]
		ip[1], ip[10], ip[11] = value, 0, 0
		binary.BigEndian.PutUint16(ip[10:], checksum(ip))
		return f
	}
	for first := byte(0); first < 4; first++ {
		for last := byte(0); last < 4; last++ {
			for _, reverse := range []bool{false, true} {
				var table fragmentTable
				a := tos(fragment(7, 0, true, "12345678"), 0xa0|first)
				b := tos(fragment(7, 1, false, "end"), 0x40|last)
				if reverse {
					a, b = b, a
				}
				now := time.Now()
				table.accept(a, now)
				got := table.accept(b, now)
				if (first == 0) != (last == 0) {
					if got != nil || table.Invalid != 1 || len(table.pending) != 0 {
						t.Fatalf("mixed Not-ECT %d/%d: %x", first, last, got)
					}
					continue
				}
				want := byte(0xa0) | first
				if last == 3 {
					want |= 3
				}
				if got == nil || got[15] != want || checksum(got[14:34]) != 0 {
					t.Fatalf("ECN %d/%d reverse=%v: want TOS %x, got %x", first, last, reverse, want, got)
				}
			}
		}
	}
}

func TestFragmentWriteCounters(t *testing.T) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var g fragmentGate
	for _, fd := range []int{int(f.Fd()), -1} {
		if err := g.inject(fd, fragment(7, 0, true, "01234567")); err != nil {
			t.Fatal(err)
		}
		if err := g.inject(fd, fragment(7, 1, false, "89")); (err != nil) != (fd == -1) {
			t.Fatalf("fd %d: %v", fd, err)
		}
	}
	if g.table.Assembled != 2 || g.table.Delivered != 1 || g.table.WriteFailed != 1 {
		t.Fatalf("reassembly confused with delivery: %+v", g.table)
	}
}
