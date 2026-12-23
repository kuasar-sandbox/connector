#!/bin/bash
# e2e-requires: ["bpf-map","bpf-tc","netns","tun"]
# Tap-mode end-to-end test
#
# Topology:
#   sw_ns           # switch netns (holds all <sw>-tX taps + mgmt veth + eBPF TC)
#   mgmt_ns         # mgmt netns (metadata service at 169.254.169.254)
#
#   No port-netns: tap devices never leave switch-netns. VMM (simulated by
#   a Python script reading from the SCM_RIGHTS-received fd) is run from the
#   host but writes/reads packets via the tap fd received from
#   'connector-ctl vswitch open-port'.
#
# Tests:
#   T1. start --mode=tap succeeds without --port-netns
#   T2. provision wrote slot.mode=tap and created <sw>-tX in switch-netns
#   T3. attach succeeds; mode=tap surfaces in output JSON
#   T4. open-port sends the tap fd via SCM_RIGHTS; fd carries IFF_VNET_HDR
#   T5. Tap re-provision is idempotent; veth provision requires port-netns
#   T7. attach --open-port combined op delivers fd in one call
#   T11. tap-mode connectivity: ARP round-trip through the handed-off vnet_hdr fd
#
# The Free/tap/ifindex=0 admission guard has no CLI setup path. Its error and
# rollback are checked by TestAttachTapUnprovisioned in pkg/vswitch/attach_tap_test.go.
#
# Run from the platform release after preparation:
#   sudo test/e2e/e2e run --workdir /path/to/prepared --include network.tap.sh

set -euo pipefail

source "${E2E_LIB:?E2E_LIB is required}/common.sh"
source "${E2E_LIB}/connector/notify_helpers.sh"
require_root
require_command ip
require_command python3
require_binary connector-ctl
SWITCH_BIN="$BIN/connector-ctl vswitch"


PASS=0
FAIL=0
ERRORS=""

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); ERRORS="${ERRORS}\n  - $1"; }

SW_NAME="swtap"
FLOATING_IP_BASE="100.100.96.0"
TAP_TMP_DIR=""
TAP_RECEIVER_PID=""

stop_tap_receiver() {
    local pid="${TAP_RECEIVER_PID:-}" status=0
    [ -n "$pid" ] || return 0
    stop_owned_process "$pid" || status=$?
    TAP_RECEIVER_PID=""
    return "$status"
}

wait_tap_receiver_ready() {
    if ! wait_notify_receiver_ready "$1" "$TAP_RECEIVER_PID" 5; then
        stop_tap_receiver || true
        return 1
    fi
}

# Observe the child exit, not merely a partially written result file. The Python
# accept/recv bounds are five seconds each; the ARP probe retains its two-second
# data-plane deadline. This wait starts after the CLI has sent the descriptor.
join_tap_receiver() {
    local pid="${TAP_RECEIVER_PID:-}" status=0
    local deadline=$((SECONDS + 9))
    [ -n "$pid" ] || return 1
    while kill -0 "$pid" 2>/dev/null; do
        if ((SECONDS >= deadline)); then
            stop_tap_receiver || true
            return 1
        fi
        sleep 0.02
    done
    wait "$pid" 2>/dev/null || status=$?
    TAP_RECEIVER_PID=""
    [ "$status" -eq 0 ]
}

setup() {
    TAP_TMP_DIR=$(mktemp -d /tmp/connector-tap.XXXXXXXX)
    echo "==> Creating network namespaces..."
    for ns in sw_ns mgmt_ns; do
        ip netns add "$ns" 2>/dev/null || true
    done
}

teardown() {
    local exit_status=$?
    echo "==> Teardown..."
    if ! stop_tap_receiver; then
        echo "ERROR: tap receiver did not exit within its shutdown bound" >&2
        [ "$exit_status" -ne 0 ] || exit_status=1
    fi
    ${SWITCH_BIN} stop ${SW_NAME} --force --force-clean 2>/dev/null || true
    ${SWITCH_BIN} stop swmix --force --force-clean 2>/dev/null || true
    for ns in sw_ns mgmt_ns port_ns; do
        ip netns del "$ns" 2>/dev/null || true
    done
    if [ -n "${TAP_TMP_DIR:-}" ]; then
        rm -rf "$TAP_TMP_DIR"
        TAP_TMP_DIR=""
    fi
    echo "==> Teardown complete."
    exit "$exit_status"
}

# ----- python fd-receiver: listens on a unix socket, recv's a fd + metadata
# payload via SCM_RIGHTS. Verifies (a) the metadata payload parses correctly,
# (b) running TUNGETIFF on the fd confirms it is a real tap with the right
# name. Writes "meta=... tap_name=... is_tap=True" to $out_file on success.
spawn_fd_receiver() {
    local sock_path="$1"
    local out_file="$2"
    local ready_file="$out_file.ready"
    [ -z "$TAP_RECEIVER_PID" ] && [ ! -e "$sock_path" ] &&
        [ ! -e "$out_file" ] && [ ! -e "$ready_file" ] || return 1
    python3 - "$sock_path" "$out_file" "$ready_file" <<'PYEOF' &
import fcntl, os, socket, struct, sys
sock_path, out_file, ready_file = sys.argv[1:]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(1)
s.settimeout(5)
with open(ready_file, 'x'):
    pass
conn, _ = s.accept()
conn.settimeout(5)
# Generous buffer so the entire NUL-terminated metadata + SCM_RIGHTS arrive
# in one recvmsg call.
msg, anc, flags, _ = conn.recvmsg(512, socket.CMSG_LEN(struct.calcsize('i') * 4))
fd = -1
for level, ctype, data in anc:
    if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
        nfds = len(data) // struct.calcsize('i')
        fds = struct.unpack(str(nfds)+'i', data[:nfds*struct.calcsize('i')])
        if len(fds) >= 1:
            fd = fds[0]
        break
try:
    if fd < 0:
        with open(out_file, 'w') as f:
            f.write("ERR no_fd_received")
        sys.exit(1)
    # Parse the metadata line (everything before the first NUL byte).
    nul = msg.find(b'\x00')
    if nul < 0:
        nul = len(msg)
    meta_line = msg[:nul].decode()
    meta = {}
    for tok in meta_line.split():
        if '=' in tok:
            k, v = tok.split('=', 1)
            meta[k] = v
    # TUNGETIFF (= 0x800454D2) confirms the fd is bound to a tap and returns
    # the device name. ifreq is 40 bytes on amd64/arm64.
    TUNGETIFF = 0x800454D2
    ifreq = bytearray(40)
    fcntl.ioctl(fd, TUNGETIFF, ifreq, True)
    name = bytes(ifreq[:16]).rstrip(b'\x00').decode()
    flags_val = struct.unpack_from('H', ifreq, 16)[0]
    is_tap = bool(flags_val & 0x0002)  # IFF_TAP
    # IFF_VNET_HDR (0x4000): the delivered fd must carry the virtio-net header
    # framing that cloud-hypervisor / Firecracker / QEMU expect on a tap fd.
    has_vnet_hdr = bool(flags_val & 0x4000)  # IFF_VNET_HDR
    with open(out_file, 'w') as f:
        f.write(f"meta_port={meta.get('port','?')} meta_mac={meta.get('mac','?')} "
                f"meta_ip={meta.get('ip','?')} meta_fd={meta.get('fd','?')} "
                f"tap_name={name} is_tap={is_tap} "
                f"has_vnet_hdr={has_vnet_hdr}")
    os.close(fd)
except Exception as e:
    with open(out_file, 'w') as f:
        f.write(f"ERR {e!r}")
    sys.exit(1)
conn.close()
s.close()
PYEOF
    TAP_RECEIVER_PID=$!
    wait_tap_receiver_ready "$ready_file"
}

# ----- python connectivity probe: receives the tap fd, then drives REAL
# data-plane traffic through it. It mirrors what a VMM does (pin the virtio-net
# header size, then use the fd), confirms IFF_VNET_HDR is set, and performs an
# ARP round-trip: write a vnet_hdr-framed ARP request for the mgmt IP and read
# back the switch's proxied ARP reply (the eBPF data plane redirects it out the
# same tap). A correct round-trip proves the handed-off fd actually carries
# traffic with the right framing end-to-end; a vnet_hdr mismatch would corrupt
# the frame and yield no valid reply. Writes "connectivity=OK ..." else "ERR ..".
spawn_connectivity_probe() {
    local sock_path="$1"
    local out_file="$2"
    local ready_file="$out_file.ready"
    [ -z "$TAP_RECEIVER_PID" ] && [ ! -e "$sock_path" ] &&
        [ ! -e "$out_file" ] && [ ! -e "$ready_file" ] || return 1
    python3 - "$sock_path" "$out_file" "$ready_file" <<'PYEOF' &
import fcntl, os, select, socket, struct, sys, time
sock_path, out_file, ready_file = sys.argv[1:]

def done(msg):
    with open(out_file, 'w') as f:
        f.write(msg)
    sys.exit(0 if msg.startswith("connectivity=OK ") else 1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path); s.listen(1)
s.settimeout(5)
with open(ready_file, 'x'):
    pass
conn, _ = s.accept()
conn.settimeout(5)
msg, anc, _, _ = conn.recvmsg(512, socket.CMSG_LEN(struct.calcsize('i') * 4))
fd = -1
for level, ctype, data in anc:
    if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
        nfds = len(data) // struct.calcsize('i')
        fds = struct.unpack(str(nfds) + 'i', data[:nfds * struct.calcsize('i')])
        if fds:
            fd = fds[0]
        break
if fd < 0:
    done("ERR no_fd_received")
try:
    nul = msg.find(b'\x00'); nul = len(msg) if nul < 0 else nul
    meta = dict(tok.split('=', 1) for tok in msg[:nul].decode().split() if '=' in tok)

    # Mirror a VMM bring-up: pin the virtio-net header size (12 = virtio_net_hdr_v1)
    # and confirm IFF_VNET_HDR is really set on the fd we were handed.
    TUNSETVNETHDRSZ = 0x400454d8
    TUNGETIFF = 0x800454D2
    fcntl.ioctl(fd, TUNSETVNETHDRSZ, struct.pack('i', 12))
    ifreq = bytearray(40); fcntl.ioctl(fd, TUNGETIFF, ifreq, True)
    if not (struct.unpack_from('H', ifreq, 16)[0] & 0x4000):  # IFF_VNET_HDR
        done("ERR fd_has_no_vnet_hdr")

    port_mac = bytes.fromhex(meta['mac'].replace(':', ''))
    inner_ip = socket.inet_aton(meta['ip'])
    target_ip = socket.inet_aton('169.254.169.254')  # mgmt metadata service

    # Ethernet(broadcast dst, port_mac src, ARP) + ARP request "who has target".
    eth = b'\xff' * 6 + port_mac + b'\x08\x06'
    arp = struct.pack('>HHBBH', 1, 0x0800, 6, 4, 1)     # eth/ip, hln6 pln4, request
    arp += port_mac + inner_ip + b'\x00' * 6 + target_ip  # sha sip tha tip
    os.write(fd, b'\x00' * 12 + eth + arp)               # prepend zero vnet_hdr

    deadline = time.monotonic() + 2.0
    frames = 0
    last = "none"
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            done("ERR no_arp_reply frames=%d last=%s" % (frames, last))
        r, _, _ = select.select([fd], [], [], remaining)
        if not r:
            done("ERR no_arp_reply frames=%d last=%s" % (frames, last))
        pkt = os.read(fd, 2048)[12:]                      # strip vnet_hdr
        frames += 1
        if len(pkt) < 14 + 28:
            last = "short(len=%d)" % len(pkt)
            continue
        if pkt[12:14] != b'\x08\x06':
            last = "non-arp(ethertype=%s)" % pkt[12:14].hex()
            continue
        op = struct.unpack('>H', pkt[14 + 6:14 + 8])[0]
        sip = pkt[14 + 14:14 + 18]
        sha = pkt[14 + 8:14 + 14]
        last = "arp_op=%d sip=%s" % (op, socket.inet_ntoa(sip))
        if op == 2 and sip == target_ip:
            done("connectivity=OK frames=%d arp_op=%d reply_mac=%s reply_sip=%s" % (
                frames, op, ':'.join('%02x' % b for b in sha), socket.inet_ntoa(sip)))
except Exception as e:
    done("ERR %r" % (e,))
PYEOF
    TAP_RECEIVER_PID=$!
    wait_tap_receiver_ready "$ready_file"
}

# ----- T1 -----
test_t1_start_tap_no_port_netns() {
    echo "[T1] start --mode=tap succeeds without --port-netns"
    if ${SWITCH_BIN} start ${SW_NAME} \
        --netns=sw_ns \
        --ports=4 \
        --mac-addr=02:00:00:00:00:01 \
        --floating-ip-base=${FLOATING_IP_BASE} \
        --mode=tap \
        --mgmt-extract=mgmt_ns:eth0:169.254.169.254 > /dev/null; then
        pass "T1: start --mode=tap succeeded"
    else
        fail "T1: start --mode=tap failed"
        return
    fi
}

# ----- T2 -----
test_t2_slot_mode_tap_and_device_exists() {
    echo "[T2] slot.mode=tap and <sw>-tX device exists in switch netns"
    local mode
    mode=$(${SWITCH_BIN} show slots ${SW_NAME} 0 | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['mode'])")
    if [ "$mode" = "tap" ]; then
        pass "T2: slot 0 mode=tap"
    else
        fail "T2: slot 0 mode is $mode (want tap)"
    fi
    if ip netns exec sw_ns ip link show ${SW_NAME}-t1 &>/dev/null; then
        pass "T2: ${SW_NAME}-t1 exists in sw_ns"
    else
        fail "T2: ${SW_NAME}-t1 not found in sw_ns"
    fi
}

# ----- T3 -----
test_t3_attach_tap_mode_in_output() {
    echo "[T3] attach (tap slot) returns mode=tap"
    local out mode
    out=$(${SWITCH_BIN} attach ${SW_NAME} --port=1 --inner-ip=169.254.1.1)
    mode=$(echo "$out" | python3 -c "import json,sys; print(json.load(sys.stdin)['mode'])")
    if [ "$mode" = "tap" ]; then
        pass "T3: attach output mode=tap"
    else
        fail "T3: attach output mode is $mode"
    fi
    # Slot should be Allocated now.
    local state
    state=$(${SWITCH_BIN} show slots ${SW_NAME} 0 | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['state'])")
    if [ "$state" = "allocated" ]; then
        pass "T3: slot 0 state=allocated after attach"
    else
        fail "T3: slot 0 state=$state after attach"
    fi
}

# ----- T4 -----
test_t4_open_port_scm_rights() {
    echo "[T4] open-port transfers tap fd via SCM_RIGHTS"
    local sock_path="$TAP_TMP_DIR/recv-t4.sock"
    local out_file="$TAP_TMP_DIR/fd-t4.txt"
    spawn_fd_receiver "$sock_path" "$out_file" || { fail "T4: failed to spawn receiver"; return; }

    if TAPFD_SOCKET="$sock_path" ${SWITCH_BIN} open-port ${SW_NAME} --port=1 > /dev/null; then
        pass "T4: open-port returned success"
    else
        fail "T4: open-port failed"
        stop_tap_receiver || true
        return
    fi

    local got
    if ! join_tap_receiver; then
        got=$(cat "$out_file" 2>/dev/null || echo "NONE")
        fail "T4: fd receiver failed or did not finish within its bound ($got)"
        return
    fi
    got=$(cat "$out_file" 2>/dev/null || echo "NONE")
    # Expect: fd is the right tap AND metadata fields are populated correctly.
    if [[ "$got" == *"tap_name=${SW_NAME}-t1 is_tap=True"* ]] && \
       [[ "$got" == *"has_vnet_hdr=True"* ]] && \
       [[ "$got" == *"meta_port=1"* ]] && \
       [[ "$got" == *"meta_mac=02:00:00:00:80:01"* ]] && \
       [[ "$got" == *"meta_ip=169.254.1.1"* ]] && \
       [[ "$got" == *"meta_fd=1"* ]]; then
        pass "T4: fd (vnet_hdr) + metadata delivered together via SCM_RIGHTS ($got)"
    else
        fail "T4: unexpected fd/metadata state: $got"
    fi
}

# ----- T5 -----
test_t5_mode_switch_provision() {
    echo "[T5] tap re-provision is idempotent; veth provision requires port-netns"

    # Need to also set up port-netns for veth provisioning later.
    ip netns add port_ns 2>/dev/null || true

    # First detach + force-reserve slot 1 (still tap from setup).
    ${SWITCH_BIN} detach ${SW_NAME} --port=1 --skip-device > /dev/null || true
    ${SWITCH_BIN} reserve ${SW_NAME} --port=1 --force > /dev/null

    # Switch the switch's port-netns metadata mismatch? We started without --port-netns
    # so veth provision will refuse. Instead just verify the API contract: provision tap→tap
    # is idempotent, and that the slot mode stays tap. Mode swap to veth would need a
    # switch that had port-netns configured — out of scope for this minimal test.
    if ${SWITCH_BIN} provision ${SW_NAME} --port=1 --mode=tap > /dev/null; then
        pass "T5: provision --mode=tap on already-tap slot is idempotent"
    else
        fail "T5: idempotent tap provision failed"
    fi

    # If we try veth provision on this switch (no port-netns), it must fail clearly.
    if ${SWITCH_BIN} reserve ${SW_NAME} --port=2 --force > /dev/null 2>&1; then
        if ! ${SWITCH_BIN} provision ${SW_NAME} --port=2 --mode=veth 2>/dev/null; then
            pass "T5: provision --mode=veth correctly refused (no port-netns configured)"
        else
            fail "T5: provision --mode=veth should have failed (no port-netns)"
        fi
    else
        fail "T5: could not reserve slot 2 for the veth provision rejection check"
        return 1
    fi
}

# ----- T7 -----
test_t7_attach_open_port_combined() {
    echo "[T7] attach --open-port combines slot + fd transfer"
    local sock_path="$TAP_TMP_DIR/recv-t7.sock"
    local out_file="$TAP_TMP_DIR/fd-t7.txt"
    spawn_fd_receiver "$sock_path" "$out_file" || { fail "T7: failed to spawn receiver"; return; }

    # Slot 0 is currently allocated (T3); use slot 4 which is still Free post-setup.
    if TAPFD_SOCKET="$sock_path" ${SWITCH_BIN} attach ${SW_NAME} --port=4 --inner-ip=169.254.4.1 \
        --open-port > /dev/null; then
        pass "T7: attach --open-port succeeded"
    else
        fail "T7: attach --open-port failed"
        stop_tap_receiver || true
        return
    fi

    local got
    if ! join_tap_receiver; then
        got=$(cat "$out_file" 2>/dev/null || echo "NONE")
        fail "T7: fd receiver failed or did not finish within its bound ($got)"
        return
    fi
    got=$(cat "$out_file" 2>/dev/null || echo "NONE")
    # Default --port-mac-addr=fixed makes all ports share the same MAC ending
    # in :01 (PortMACFixed = PortMAC(switch_mac, 1)); per-port unique MACs
    # require --port-mac-addr=per-port at start time.
    if [[ "$got" == *"tap_name=${SW_NAME}-t4 is_tap=True"* ]] && \
       [[ "$got" == *"has_vnet_hdr=True"* ]] && \
       [[ "$got" == *"meta_port=4"* ]] && \
       [[ "$got" == *"meta_mac=02:00:00:00:80:01"* ]] && \
       [[ "$got" == *"meta_ip=169.254.4.1"* ]]; then
        pass "T7: fd (vnet_hdr) + metadata delivered via combined attach ($got)"
    else
        fail "T7: unexpected fd/metadata state: $got"
    fi
}

# ----- T11: tap-mode network connectivity through the handed-off fd -----
test_t11_tap_connectivity() {
    echo "[T11] tap-mode connectivity: ARP round-trip through the vnet_hdr fd"
    local sock_path="$TAP_TMP_DIR/recv-t11.sock"
    local out_file="$TAP_TMP_DIR/fd-t11.txt"
    spawn_connectivity_probe "$sock_path" "$out_file" || { fail "T11: failed to spawn probe"; return; }

    # Port 4 is attached (T7); hand its tap fd to the probe, which then drives an
    # ARP exchange over it. This is the end-to-end check that a VMM consuming the
    # fd would actually have working L2/L3 connectivity with vnet_hdr framing.
    if ! TAPFD_SOCKET="$sock_path" ${SWITCH_BIN} open-port ${SW_NAME} --port=4 > /dev/null; then
        fail "T11: open-port failed"
        stop_tap_receiver || true
        return
    fi

    local got
    if ! join_tap_receiver; then
        got=$(cat "$out_file" 2>/dev/null || echo "NONE")
        fail "T11: connectivity probe failed or did not finish within its bound ($got)"
        return
    fi
    got=$(cat "$out_file" 2>/dev/null || echo "NONE")
    if [[ "$got" == *"connectivity=OK"* ]]; then
        pass "T11: ARP round-trip succeeded through tap fd with vnet_hdr framing ($got)"
    else
        fail "T11: tap connectivity failed ($got)"
    fi
}

# ----- T9: mode-switch cleanup on a switch with port-netns (exercises
# provisionVethSlot, provisionTapSlot, cleanupSlotDevice end-to-end) -----
test_t9_mode_switch_cleanup() {
    echo "[T9] mode-switch cleanup: veth → tap → veth on a Reserved slot"

    # Fresh switch with port-netns and --reserved so we control provision mode.
    ip netns add port_ns 2>/dev/null || true
    ${SWITCH_BIN} start swmix \
        --netns=sw_ns \
        --port-netns=port_ns \
        --ports=2 \
        --mac-addr=02:00:00:00:00:02 \
        --floating-ip-base=100.100.97.0 \
        --reserved > /dev/null

    # Step 1: provision slot 1 as veth → <sw>-p1 + <sw>-n1 exist
    ${SWITCH_BIN} provision swmix --port=1 --mode=veth > /dev/null
    if ip netns exec sw_ns ip link show swmix-n1 &>/dev/null && \
       ip netns exec port_ns ip link show swmix-p1 &>/dev/null; then
        pass "T9: veth provision created swmix-n1 + swmix-p1"
    else
        fail "T9: veth provision didn't create expected devices"
        return
    fi
    if ip netns exec sw_ns ip link show swmix-t1 &>/dev/null; then
        fail "T9: unexpected swmix-t1 exists after veth provision"
        return
    fi

    # Step 2: reserve --force → slot Reserved, devices stay
    ${SWITCH_BIN} reserve swmix --port=1 --force > /dev/null

    # Step 3: provision --mode=tap → veth pair must be deleted, tap created
    ${SWITCH_BIN} provision swmix --port=1 --mode=tap > /dev/null
    if ip netns exec sw_ns ip link show swmix-t1 &>/dev/null; then
        pass "T9: mode switch created swmix-t1"
    else
        fail "T9: swmix-t1 missing after veth→tap switch"
    fi
    if ! ip netns exec sw_ns ip link show swmix-n1 &>/dev/null && \
       ! ip netns exec port_ns ip link show swmix-p1 &>/dev/null; then
        pass "T9: mode switch deleted old swmix-n1 + swmix-p1 (veth pair)"
    else
        fail "T9: stale veth pair survived mode switch"
    fi
    local mode
    mode=$(${SWITCH_BIN} show slots swmix 0 | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['mode'])")
    if [ "$mode" = "tap" ]; then
        pass "T9: slot.mode updated to tap after mode switch"
    else
        fail "T9: slot.mode is $mode after mode switch (want tap)"
    fi

    # Step 4: reserve --force again → switch back to veth
    ${SWITCH_BIN} reserve swmix --port=1 --force > /dev/null
    ${SWITCH_BIN} provision swmix --port=1 --mode=veth > /dev/null
    if ! ip netns exec sw_ns ip link show swmix-t1 &>/dev/null && \
       ip netns exec sw_ns ip link show swmix-n1 &>/dev/null && \
       ip netns exec port_ns ip link show swmix-p1 &>/dev/null; then
        pass "T9: tap→veth switch deleted tap and recreated veth pair"
    else
        fail "T9: tap→veth switch left wrong device state"
    fi

    # Cleanup the swmix switch.
    ${SWITCH_BIN} stop swmix > /dev/null 2>&1 || true
    ip netns del port_ns 2>/dev/null || true
}

# ----- T10: open-port gating: refuse if not tap-mode, refuse if not attached -----
test_t10_open_port_gating() {
    echo "[T10] open-port refuses when slot is not attached"

    # Slot 3 is tap-mode (provisioned by T1's start --mode=tap) and not attached
    # (Free state). open-port must refuse without touching socket or tap.
    local err state
    state=$(${SWITCH_BIN} show slots ${SW_NAME} 2 | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['state'])")
    if [ "$state" != "free" ]; then
        fail "T10: slot 3 state=$state before Free-slot rejection check"
        return 1
    fi
    if err=$(TAPFD_SOCKET="$TAP_TMP_DIR/never-listened.sock" ${SWITCH_BIN} open-port ${SW_NAME} --port=3 2>&1); then
        fail "T10: open-port on unattached (Free) slot 3 unexpectedly succeeded"
    else
        if [[ "$err" == *"port not attached"* ]]; then
            pass "T10: open-port refused Free slot with 'port not attached'"
        else
            fail "T10: refused slot 3 but with unexpected message: $err"
        fi
    fi
    # The gate must short-circuit BEFORE socket dial. If we leaked through to
    # the dial step, we'd see a "connect: no such file or directory" error.
    if [[ "$err" == *"connect:"* || "$err" == *"dial "* || "$err" == *"no such file or directory"* ]]; then
        fail "T10: open-port leaked past gate to socket dial (got: $err)"
    else
        pass "T10: open-port short-circuited before socket/tap operations"
    fi

    # Reserved slot (slot 2 from T5) must also be rejected, same way.
    state=$(${SWITCH_BIN} show slots ${SW_NAME} 1 | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['state'])")
    if [ "$state" != "reserved" ]; then
        fail "T10: slot 2 state=$state before Reserved-slot rejection check"
        return 1
    fi
    if err=$(TAPFD_SOCKET="$TAP_TMP_DIR/never-listened.sock" ${SWITCH_BIN} open-port ${SW_NAME} --port=2 2>&1); then
        fail "T10: open-port on Reserved slot 2 unexpectedly succeeded"
    else
        if [[ "$err" == *"port not attached"* ]]; then
            pass "T10: open-port refused Reserved slot with 'port not attached'"
        else
            fail "T10: refused Reserved slot 2 with unexpected message: $err"
        fi
    fi
}

# ----- T8: stop deletes tap devices -----
test_t8_stop_deletes_taps() {
    echo "[T8] stop deletes all <sw>-tX tap devices"

    # Detach all attached slots first (T3 attached slot 0, T7 attached slot 3).
    for p in 1 4; do
        ${SWITCH_BIN} detach ${SW_NAME} --port=${p} 2>/dev/null || true
    done

    # Confirm taps exist before stop.
    local before
    before=$(ip netns exec sw_ns ip link show 2>/dev/null | grep -c "${SW_NAME}-t" || true)
    if [ "${before:-0}" -lt 2 ]; then
        fail "T8: expected at least 2 tap devices before stop, found $before"
        return
    fi

    if ${SWITCH_BIN} stop ${SW_NAME} > /dev/null 2>&1; then
        pass "T8: stop succeeded"
    else
        fail "T8: stop failed"
        return
    fi

    # Confirm taps are gone (netns still exists).
    local after
    after=$(ip netns exec sw_ns ip link show 2>/dev/null | grep -c "${SW_NAME}-t" || true)
    if [ "${after:-0}" = "0" ]; then
        pass "T8: all tap devices removed by stop"
    else
        fail "T8: $after tap device(s) remain after stop"
    fi
}

test_t12_missing_tap() {
    echo "[T12] missing persistent TAP cannot produce a queue"
    if python3 - "$BIN/connector-ctl" "$TAP_TMP_DIR" "$SW_NAME" <<'PY'
import array
import json
import os
import socket
import subprocess
import sys
import time

ctl, tmp, name = sys.argv[1:]
sock = os.path.join(tmp, "tapfd.sock")
switch = [ctl, "vswitch"]
plane = ["ip", "netns", "exec", "sw_ns", "ip"]

def receive(client, expected):
    client.settimeout(5)
    data, ancillary, _, _ = client.recvmsg(4096, socket.CMSG_SPACE(4))
    fds = array.array("i")
    for level, kind, payload in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            fds.frombytes(payload)
    for fd in fds:
        os.close(fd)
    if len(fds) != expected:
        raise RuntimeError((data, len(fds), expected))
    return data

def check_open(expected):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(sock)
        client.sendall(f"TAPFD/1 OPEN VSWITCH={name} PORT={port}\n".encode())
        data = receive(client, expected)
        if not data.startswith(b"TAPFD/1 OK" if expected else b"TAPFD/1 ERR"):
            raise RuntimeError(data)
    check_cli(["open-port", *target], expected)

def check_cli(args, expected):
    client, server = socket.socketpair()
    with client, server:
        fd = server.fileno()
        result = subprocess.run([*switch, *args], timeout=10, pass_fds=(fd,),
                                env=dict(os.environ, TAPFD_SOCKET=f"fd={fd}"),
                                capture_output=True)
        server.close()
        receive(client, expected)
        if (result.returncode == 0) != bool(expected):
            raise RuntimeError(result.stderr)

process = subprocess.Popen([*switch, "serve", name, "--netns=sw_ns", "--ports=2",
                            "--mac-addr=02:00:00:00:00:01", "--floating-ip-base=100.100.96.0",
                            "--mode=tap", "--tapfd-listen=" + sock], stdout=subprocess.DEVNULL)
try:
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("TAP service exited")
        if os.path.exists(sock):
            status = subprocess.run([*switch, "status", name], capture_output=True, timeout=5)
            if status.returncode == 0 and json.loads(status.stdout)["ports_available"] == 2:
                break
        time.sleep(0.1)
    else:
        raise RuntimeError("TAP service did not become ready")
    for port in (1, 2):
        target = [name, f"--port={port}"]
        attach = ["attach", *target, f"--inner-ip=10.1.0.{port}", "--open-port"]
        check_cli(attach, 1)
        check_open(1)
        dev = f"{name}-t{port}"
        remove = [*plane, "tuntap", "del", "dev", dev, "mode", "tap"]
        subprocess.run(remove, check=True)
        if port == 2:
            subprocess.run([*plane, "tuntap", "add", "dev", dev, "mode", "tap", "vnet_hdr"], check=True)
            subprocess.run([*plane, "link", "set", dev, "up"], check=True)
        check_open(0)
        subprocess.run([*switch, "detach", *target], check=True, stdout=subprocess.DEVNULL)
        check_cli(attach, 0)
        if port == 2:
            subprocess.run(remove, check=True)
finally:
    process.terminate()
    process.wait(timeout=10)
PY
    then
        pass "T12: missing or replaced TAP rejected by TAPFD OPEN, open-port and attach"
    else
        fail "T12: deleted TAP handoff"
    fi
    ${SWITCH_BIN} stop "$SW_NAME" --force --force-clean > /dev/null
}

run_tests() {
    echo ""
    echo "========================================="
    echo "  Running tap-mode E2E tests"
    echo "========================================="
    echo ""

    test_t1_start_tap_no_port_netns
    test_t2_slot_mode_tap_and_device_exists
    test_t3_attach_tap_mode_in_output
    test_t4_open_port_scm_rights
    test_t5_mode_switch_provision
    test_t7_attach_open_port_combined
    test_t11_tap_connectivity
    test_t10_open_port_gating
    test_t8_stop_deletes_taps
    test_t9_mode_switch_cleanup
    test_t12_missing_tap

    echo ""
    echo "========================================="
    echo "  Results: $PASS passed, $FAIL failed"
    if [ "$FAIL" -gt 0 ]; then
        echo -e "  Errors:$ERRORS"
    fi
    echo "========================================="
    [ "$FAIL" -eq 0 ]
}

trap teardown EXIT
setup
run_tests
