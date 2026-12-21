package uplink

import (
	"bytes"
	"encoding/binary"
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
