package tapfd

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFramingRequestAndResponse(t *testing.T) {
	for _, f := range []string{FramingEthernet, FramingVirtio} {
		line, err := BuildOpenRequest("VSWITCH=gn PORT=1 framing="+f, true)
		if err != nil {
			t.Fatal(err)
		}
		request, err := ParseRequestLine(string(line))
		if err != nil || request.Fields["framing"] != f {
			t.Fatalf("request: %+v %v", request, err)
		}
		m := PortMetadata{Port: 1, MAC: "02:00:00:00:00:01", InnerIP: "10.0.0.2", FDCount: 1, NetnsFDCount: 1, Framing: f}
		wire, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParsePayload(wire)
		if err != nil || *got != m {
			t.Fatalf("metadata: %+v %v", got, err)
		}
	}
	for _, line := range []string{"PREPARE framing=ethernet", "OPEN framing=", "OPEN framing=ethernet framing=virtio", "OPEN FRAMING=ethernet", "OPEN framing=unknown"} {
		if _, err := ParseRequestLine("TAPFD/1 " + line); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
	for _, line := range []string{"fd=1 framing=invalid", "fd=1 framing=virtio framing=ethernet", "fd=2 framing=ethernet", "framing=ethernet", "fd=1 framing="} {
		if _, err := ParsePayload([]byte(line)); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
}

func TestTruncatedHandoffClosesDeliveredDescriptors(t *testing.T) {
	for _, tc := range []struct {
		label, line string
		count       int
	}{
		{"ancillary", "fd=8\x00", 9},
		{"missing NUL", "fd=1 framing=ethernet", 1},
		{"overlong", "fd=1 framing=ethernet " + strings.Repeat(" ", MaxPayloadSize) + "\x00", 1},
	} {
		t.Run(tc.label, func(t *testing.T) {
			a, b := socketpairUnixConns(t)
			defer a.Close()
			defer b.Close()
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			fds := make([]uintptr, tc.count)
			for i := range fds {
				fds[i] = w.Fd()
			}
			if err := SendFd(a, []byte(tc.line), fds...); err != nil {
				t.Fatal(err)
			}
			w.Close()
			if _, _, _, err := RecvFdsWithNetns(b); err == nil {
				t.Fatal("truncated handoff accepted")
			}
			if err := r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("received writer was not released: %v", err)
			}
		})
	}
}
