#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Called in a fresh network, mount and PID namespace by run.sh.
set -euo pipefail
ctl=("$1" vswitch)
mount --make-rprivate /
mount -t tmpfs tmpfs /run
mkdir -p /run/netns
mount -t bpf bpf /sys/fs/bpf
mount --bind /proc/sys /proc/sys
mount -o remount,bind,ro /proc/sys
ip link set lo up
ip netns add plane
ip netns add ports
ip link add pub0 type veth peer name ext0
ip link set pub0 mtu 1700 up
ip link set ext0 mtu 1700 up
ip address add 198.18.0.1/24 dev pub0
tc qdisc add dev pub0 clsact
tc filter add dev pub0 ingress pref 99 protocol ip matchall action pass
base=(sw --netns=plane --ports=4 --mac-addr=02:00:00:00:00:01 --floating-ip-base=100.100.96.0
      --transit-dev=pub0 --transit-dev-mode=shared --generation-bits=1)
baseline() {
    [[ ! -e /sys/fs/bpf/sw ]]
    tc filter show dev pub0 ingress >/run/filters
    grep -q 'pref 99' /run/filters
    if grep -q 'bpf' /run/filters; then return 1; fi
    python3 -c 'import socket; socket.socket(type=socket.SOCK_DGRAM).bind(("198.18.0.1", 50000))'
}
# Rebinding a namespace name cannot authorize operations on the new handle.
"${ctl[@]}" start "${base[@]}" --mode=tap >/dev/null
"${ctl[@]}" show slots sw >/run/original
ip netns add other
idx=$(ip -n plane -o link show sw-t1 | cut -d: -f1)
ip -n other link add name other0 index "$idx" type dummy
mount --bind /run/netns/other /run/netns/plane
if "${ctl[@]}" stop sw >/run/err 2>&1; then exit 1; fi
grep 'switch namespace changed' /run/err
ip -n other link show other0 >/dev/null
umount /run/netns/plane
if nsenter --net=/run/netns/other "${ctl[@]}" stop sw --force >/run/err 2>&1; then exit 1; fi
grep 'owner namespace changed' /run/err
[[ -e /sys/fs/bpf/sw/metadata ]]
[[ $("${ctl[@]}" show slots sw) == "$(cat /run/original)" ]]
ip -n plane link show sw-t1 >/dev/null
"${ctl[@]}" stop sw
ip netns del other
baseline

# A borrowed namespace may contain unrelated devices with our old name,
# ifindex or type. An unsuccessful operation must not change the device or Slot.
reject_worker_change() {
    local slots
    slots=$("${ctl[@]}" show slots sw)
    if "${ctl[@]}" "$@" >/run/err 2>&1; then return 1; fi
    grep -E 'shared (port|peer|link|management)|Link not found|ingress program' /run/err >/dev/null
    [[ -e /sys/fs/bpf/sw/metadata ]]
    [[ $("${ctl[@]}" show slots sw) == "$slots" ]]
}
protect_device() {
    ip -n plane link set "$1" mtu 1255 up
    tc -n plane qdisc add dev "$1" clsact
    tc -n plane filter add dev "$1" ingress pref 91 protocol ip matchall action pass
    tc -n plane filter show dev "$1" ingress > /run/before-tc
}
check_device() {
    ip -n plane -o link show "$1" | grep -q 'mtu 1255 '
    tc -n plane filter show dev "$1" ingress > /run/after-tc
    cmp /run/before-tc /run/after-tc
}

"${ctl[@]}" start "${base[@]}" --mode=tap --reserved --port-netns=ports >/dev/null
for kind in dummy tap; do
    if [[ $kind == tap ]]; then
        ip netns exec plane ip tuntap add dev sw-t1 mode tap
        ip -n plane link set sw-t1 group 100 address 02:00:00:00:80:01
    else
        ip -n plane link add sw-t1 type dummy
    fi
    protect_device sw-t1
    reject_worker_change provision sw --mode=tap --port=1
    check_device sw-t1
    ip -n plane link del sw-t1
done
ip -n plane link add sw-n1 group 100 type veth peer name sw-p1 netns ports
protect_device sw-n1
reject_worker_change provision sw --mode=veth --port=1
check_device sw-n1
ip -n plane link del sw-n1
"${ctl[@]}" provision sw --mode=veth --port=1 >/dev/null
"${ctl[@]}" reserve sw --port=1 >/dev/null
ip netns add alternate
mount --bind /run/netns/alternate /run/netns/ports
reject_worker_change provision sw --mode=veth --port=1
reject_worker_change stop sw --force
umount /run/netns/ports
ip netns del alternate
ip -n ports link set sw-p1 name hidden
reject_worker_change provision sw --mode=veth --port=1
reject_worker_change stop sw
ip -n ports link set hidden name sw-p1
"${ctl[@]}" provision sw --mode=veth --port=1 >/dev/null
ip netns add guest
# Only a free veth must be in ports. A live guest owns its peer after attach.
ip -n ports link set sw-p1 name hidden
if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
ip -n ports link add sw-p1 type dummy
if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
ip -n ports link del sw-p1
ip -n ports link set hidden name sw-p1
ip netns add alternate
mount --bind /run/netns/alternate /run/netns/ports
if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
umount /run/netns/ports
ip netns del alternate
"${ctl[@]}" status sw --ready >/dev/null
# One free veth and three reserved slots exercise both selection paths.
for port in 1 0; do
    if TAPFD_SOCKET=/run/unused "${ctl[@]}" attach sw --port="$port" --generation=1 \
        --inner-ip=10.1.0.1 --to-netns=guest --open-port >/run/reject 2>&1; then exit 1; fi
    grep -q 'tap-mode slot required' /run/reject
    ip -n ports link show sw-p1 >/dev/null
    if ip -n guest link show sw-p1 2>/dev/null; then exit 1; fi
    "${ctl[@]}" status sw --ready >/dev/null
    "${ctl[@]}" status sw | python3 -c 'import json,sys; s=json.load(sys.stdin); assert (s["ports_available"],s["ports_reserved"]) == (1,3),s'
done
echo 'open-port rejects veth before movement and releases both claims'
"${ctl[@]}" attach sw --port=1 --generation=1 --inner-ip=10.1.0.1 --to-netns=guest >/dev/null
ip -n guest link show sw-p1 >/dev/null
"${ctl[@]}" status sw --ready >/dev/null
echo 'free veth readiness requires the original peer and allows guest handoff'
rc=0
"${ctl[@]}" stop sw >/run/busy 2>&1 || rc=$?
[[ $rc == 4 ]]
grep -q 'Stop new admission' /run/busy
ip -n guest link show sw-p1 >/dev/null
echo 'busy Worker returns exit 4 without closing admission'
ip -n ports link add sw-p1 type dummy
reject_worker_change detach sw --port=1 --from-netns=guest
ip -n ports link del sw-p1
"${ctl[@]}" detach sw --port=1 --from-netns=guest
ip -n ports link show sw-p1 >/dev/null
ip netns del guest
"${ctl[@]}" reserve sw --port=1 >/dev/null
"${ctl[@]}" provision sw --mode=tap --port=1 >/dev/null
if ip -n ports link show sw-p1 2>/dev/null; then exit 1; fi
marker=$(ip -n plane -j link show sw-t1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifalias"])')
ip -n plane link set sw-t1 alias foreign
if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
reject_worker_change stop sw
ip -n plane link set sw-t1 alias "$marker"
ip -n plane link set sw-t1 down
ip -n plane link set sw-t1 name moved
reject_worker_change stop sw
ip -n plane link set moved name sw-t1
ip -n plane link set sw-t1 up
idx=$(ip -n plane -o link show sw-t1 | cut -d: -f1)
ip -n plane link del sw-t1
ip -n plane link add name other0 index "$idx" type dummy
protect_device other0
reject_worker_change stop sw
reject_worker_change stop sw --force
check_device other0
ip -n plane link del other0
"${ctl[@]}" stop sw
baseline
echo 'shared TAP and veth reject foreign devices, stale indices and peer changes'

# TAPFD PREPARE cannot select an explicit port. Keep a free veth before
# the available TAP and verify that successive requests skip the veth.
"${ctl[@]}" start "${base[@]}" --mode=tap --port-netns=ports --reserved >/dev/null
slots=$("${ctl[@]}" show slots sw)
for selector in --count=-1 --port=-1 --port=0 --port=5 --port=4294967297; do
    if "${ctl[@]}" provision sw "$selector" >/run/err 2>&1; then exit 1; fi
    [[ $("${ctl[@]}" show slots sw) == "$slots" ]]
done
if "${ctl[@]}" provision sw --port=1 --count=0 >/run/err 2>&1; then exit 1; fi
[[ $("${ctl[@]}" show slots sw) == "$slots" ]]
"${ctl[@]}" provision sw --port=1 --mode=veth >/dev/null
"${ctl[@]}" provision sw --port=2 --mode=tap >/dev/null
"${ctl[@]}" serve "${base[@]}" --mode=tap --port-netns=ports --tapfd-listen=/run/ctl.sock >/run/serve 2>&1 &
server=$!
for _ in {1..150}; do
    [[ ! -S /run/ctl.sock ]] || break
    kill -0 "$server" || { cat /run/serve; exit 1; }
    sleep .05
done
for _ in 1 2 3; do
    python3 - <<'PYTHON'
import socket
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(5)
    s.connect('/run/ctl.sock')
    s.sendall(b'TAPFD/1 PREPARE VSWITCH=sw INNER_IP=10.1.0.1 GENERATION=1\n')
    response = s.makefile('rb').readline()
    assert response.startswith(b'TAPFD/1 OK ') and b'port=2' in response.split(), response
PYTHON
    "${ctl[@]}" detach sw --port=2
done
ip -n ports link show sw-p1 >/dev/null
kill -TERM "$server"
wait "$server"
"${ctl[@]}" stop sw
baseline
echo 'automatic TAPFD requests skip the first free veth'

# The ingress program on the anchor does not prove that this port
# actually uses its block. Neither an existing clsact nor a different
# block authorizes publication or replacement of unrelated filters.
"${ctl[@]}" start "${base[@]}" --mode=tap --reserved >/dev/null
for port in 1 2; do "${ctl[@]}" provision sw --mode=tap --port="$port" >/dev/null; done
# The TAPs still reference the block after removal of the anchor binding.
tc -n plane qdisc del dev sw-dummy clsact
if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
if "${ctl[@]}" provision sw --mode=tap --port=3 >/run/err 2>&1; then exit 1; fi
grep -q 'shared anchor' /run/err
tc -n plane qdisc add dev sw-dummy ingress_block 100 clsact
"${ctl[@]}" status sw --ready >/dev/null
echo 'shared anchor binding is required while TAPs keep the filter alive'
for block in none 101; do
    tc -n plane qdisc del dev sw-t1 clsact
    if [[ $block == none ]]; then
        tc -n plane qdisc add dev sw-t1 clsact
    else
        tc -n plane qdisc add dev sw-t1 ingress_block "$block" clsact
    fi
    tc -n plane filter add dev sw-t1 egress pref 91 protocol ip matchall action pass
    if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
    if "${ctl[@]}" attach sw --port=1 --generation=1 --inner-ip=10.1.0.1 >/run/err 2>&1; then exit 1; fi
    grep -q 'ingress block' /run/err
    "${ctl[@]}" attach sw --port=2 --generation=1 --inner-ip=10.1.0.2 >/dev/null
    "${ctl[@]}" detach sw --port=2
    "${ctl[@]}" reserve sw --port=1 >/dev/null
    if "${ctl[@]}" provision sw --mode=tap --port=1 >/run/err 2>&1; then exit 1; fi
    grep -q 'ingress block' /run/err
    tc -n plane filter show dev sw-t1 egress >/run/filters
    grep -q 'pref 91' /run/filters
    tc -n plane qdisc del dev sw-t1 clsact
    "${ctl[@]}" provision sw --mode=tap --port=1 >/dev/null
    "${ctl[@]}" status sw --ready >/dev/null
    "${ctl[@]}" attach sw --port=1 --generation=1 --inner-ip=10.1.0.1 >/dev/null
    "${ctl[@]}" detach sw --port=1
done
"${ctl[@]}" stop sw
baseline
echo 'shared TAP publication and readiness require the actual ingress block'

for device in sw-m0 sw-dummy; do
    "${ctl[@]}" start "${base[@]}" --reserved --mode=tap --mgmt-extract=:mgmt0:169.254.169.254/32 >/dev/null
    mac=$(ip -n plane -j link show "$device" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')
    ip -n plane link set "$device" address 02:00:11:22:33:44
    reject_worker_change stop sw
    ip -n plane link show sw-m0 >/dev/null
    ip -n plane link show sw-dummy >/dev/null
    ip -n plane link set "$device" address "$mac"
    "${ctl[@]}" stop sw
    baseline
done
echo 'shared Worker retains recovery state on management and anchor drift'

# Same-namespace pairs do not have a cross-namespace link ID. A second
# name for the same namespace must work just like the original name.
for target in plane ports; do
    if [[ $target == ports ]]; then mount --bind /run/netns/plane /run/netns/ports; fi
    "${ctl[@]}" start "${base[@]}" --mode=veth --port-netns="$target" \
        --mgmt-extract="$target:mgmt0:169.254.169.254/32" >/dev/null
    ip -n plane link show sw-p1 >/dev/null
    ip -n plane link show mgmt0 >/dev/null
    "${ctl[@]}" reserve sw --port=1 >/dev/null
    "${ctl[@]}" provision sw --mode=veth --port=1 >/dev/null
    "${ctl[@]}" stop sw
    if ip -n plane link show sw-p1 2>/dev/null || ip -n plane link show mgmt0 2>/dev/null; then exit 1; fi
    if [[ $target == ports ]]; then umount /run/netns/ports; fi
    baseline
done
echo 'shared port and management peers accept identical namespace handles and aliases'

check_management() {
    "${ctl[@]}" status sw | python3 -c '
import json,sys
c={i["type"]:i["status"] for i in json.load(sys.stdin)["conditions"]}
assert c["Ready"] == c["MgmtDevicesReady"] == sys.argv[1], c' "$1"
}
# A valid classifier alone cannot establish ownership of its block anchor.
for management in no yes; do
    opts=()
    if [[ $management == yes ]]; then opts+=(--mgmt-extract=:mgmt0:169.254.169.254/32); fi
    "${ctl[@]}" start "${base[@]}" --reserved --mode=tap "${opts[@]}" >/dev/null
    mac=$(ip -n plane -j link show sw-dummy | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])')
    ip -n plane link set sw-dummy address 02:00:11:22:33:44
    "${ctl[@]}" status sw | python3 -c '
import json,sys
c={i["type"]:i["status"] for i in json.load(sys.stdin)["conditions"]}
assert c["Ready"] == c["PortDevicesReady"] == "False" and c.get("MgmtDevicesReady","True")=="True",c'
    reject_worker_change provision sw --mode=tap --port=1
    ip -n plane link set sw-dummy address "$mac"
    "${ctl[@]}" status sw --ready >/dev/null
    "${ctl[@]}" stop sw
    baseline
done
echo 'anchor drift belongs to port readiness with or without management'

# Management exists before Provision has filled any Slot.
for round in first restart; do
    "${ctl[@]}" start "${base[@]}" --reserved --mode=tap --port-netns=ports --mgmt-extract=:mgmt0:169.254.169.254/32 >/dev/null
    ip -n plane link show sw-m0 >/dev/null
    ip route show dev mgmt0 | grep 100.100.96
    check_management True
    for ns_dev in "-n plane link set sw-m0" "link set mgmt0"; do
        read -ra change <<< "$ns_dev"
        ip "${change[@]}" down
        check_management False
        reject_worker_change provision sw --mode=tap --port=1
        ip "${change[@]}" up
        if [[ $ns_dev == "link set mgmt0" ]]; then
            # A DOWN can already have removed the route. Force absence
            # on kernels which retained it, then verify both decisions.
            ip route del 100.100.96.0/19 dev mgmt0 metric 100 2>/dev/null || true
            check_management False
            reject_worker_change provision sw --mode=tap --port=1
            ip route replace 100.100.96.0/19 dev mgmt0 metric 100
        fi
        check_management True
    done
    if [[ $round == first ]]; then
        "${ctl[@]}" provision sw --mode=veth --port=1 >/dev/null
        ip netns add guest
        "${ctl[@]}" attach sw --port=1 --generation=1 --inner-ip=169.254.1.1 --to-netns=guest >/dev/null
        ip addr add 169.254.169.254/32 dev mgmt0
        ip -n guest link set sw-p1 up
        ip -n guest address add 169.254.1.1/32 dev sw-p1
        ip -n guest route add default dev sw-p1
        ip netns exec guest ping -c 2 -W 2 169.254.169.254
        "${ctl[@]}" detach sw --port=1 --from-netns=guest
        ip netns del guest
        "${ctl[@]}" reserve sw --port=1 >/dev/null
        echo 'management replies return through the restored floating route'
        ip -n plane link del sw-m0
    else
        "${ctl[@]}" provision sw --mode=tap --port=1 >/dev/null
        check_management True
        tc -n plane filter del dev sw-m0 ingress
        check_management False
        tc -n plane filter add dev sw-m0 ingress pref 1 protocol all matchall action pass
    fi
    check_management False
    reject_worker_change provision sw --mode=tap --port=2
    "${ctl[@]}" stop sw
    if ip -n plane link show sw-m0 2>/dev/null || ip link show mgmt0 2>/dev/null; then exit 1; fi
    if ip route show | grep -q 'dev mgmt0'; then exit 1; fi
    baseline
done
echo 'reserved management pair and return route released twice'
for mode in start serve; do
    if timeout 10 "${ctl[@]}" "$mode" "${base[@]}" --mode=veth > /run/err 2>&1; then exit 1; fi
    grep -q 'port netns is required' /run/err
    baseline
done
"${ctl[@]}" start "${base[@]}" --mode=veth --port-netns=ports >/dev/null
"${ctl[@]}" stop sw --force
baseline
"${ctl[@]}" start "${base[@]}" --reserved --mode=veth > /run/reserved
python3 -c 'import json; r=json.load(open("/run/reserved")); assert r["ports_reserved"]==4 and r["ports_available"]==0, r'
"${ctl[@]}" stop sw --force
for addr in "" "198.18.0.1/24:198.18.0.2"; do
    flags=(--mode=tap)
    if [[ -n $addr ]]; then flags+=("--transit-dev-addr=$addr"); fi
    for phase in first restart; do
        "${ctl[@]}" start "${base[@]}" "${flags[@]}" > "/run/$phase"
    done
    "${ctl[@]}" status sw > /run/status
    python3 - <<'PY'
import json
for phase in ('first', 'restart', 'status'):
    d = json.load(open('/run/'+phase))
    assert (d['ports_available'], d['ports_reserved'], d['ports_used']) == (4, 0, 0), d
    assert d['transit_dev_ip']=='198.18.0.1' and d['generation_bits']==1, d
PY
    if [[ -z $addr ]]; then
        # Both Slots share a route. Only the larger one must fail readiness.
        host=$(ip -o link | awk -F': ' '$2 ~ /^ch/ {split($2,n,"@");print n[1]}')
        peer="cp${host#ch}"
        check_carrier() {
            local slots before state
            "${ctl[@]}" status sw --ready >/dev/null
            slots=$("${ctl[@]}" show slots sw)
            before=$(tc filter show dev pub0 ingress)
            for state in down up; do
                ip link set ext0 "$state"
                if [[ $state == down ]]; then
                    if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
                    "${ctl[@]}" status sw | grep 'pub0.*carrier'
                else
                    "${ctl[@]}" status sw --ready >/dev/null
                fi
                [[ $("${ctl[@]}" show slots sw) == "$slots" ]]
                [[ $(tc filter show dev pub0 ingress) == "$before" ]]
                python3 - <<'PORTS'
import errno, socket
for port in (50000, 50001):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(('198.18.0.1', port))
        except OSError as exc:
            assert exc.errno == errno.EADDRINUSE, exc
        else:
            raise AssertionError(('lost UDP lease', port))
PORTS
            done
        }
        check_carrier
        ip -n plane link set sw-t1 mtu 1230
        ip -n plane link set sw-t2 mtu 1350
        for n in 1 2; do
            "${ctl[@]}" attach sw --port=$n --generation=1 --inner-ip=10.0.0.$n \
               --transit-gateway-ip=198.18.0.2 --transit-geneve-vni=100 >/dev/null
        done
        check_carrier
        ip route add table 241 198.18.0.2/32 dev pub0 mtu 1300
        ip rule add iif "$host" from 198.18.0.1/32 lookup 241
        check_low() {
            if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
            "${ctl[@]}" status sw >/run/low
            grep 'port 2:.*MTU.*1400' /run/low
            if grep -q 'port 1:' /run/low; then exit 1; fi
        }
        # Unlocked metrics on a forwarding-only route follow the kernel.
        if [[ $(cat /proc/sys/net/ipv4/ip_forward_use_pmtu) == 0 ]]; then
            "${ctl[@]}" status sw --ready >/dev/null
        else
            check_low
        fi
        ip route replace table 241 198.18.0.2/32 dev pub0 mtu lock 1300
        check_low
        ip rule del iif "$host" from 198.18.0.1/32 lookup 241
        ip route del table 241 198.18.0.2/32
        "${ctl[@]}" status sw --ready >/dev/null
        ip route add 198.18.0.2/32 dev pub0 mtu 1300
        check_low
        ip route del 198.18.0.2/32
        "${ctl[@]}" status sw --ready >/dev/null
        echo 'active Slots re-evaluate the forwarding MTU independently'
    fi
    if "${ctl[@]}" start "${base[@]}" "${flags[@]}" --geneve-encap-eth >/run/err 2>&1; then exit 1; fi
    grep -q 'geneve_encap_eth' /run/err
    if [[ -z $addr ]]; then
        "${ctl[@]}" attach sw --port=3 --generation=1 --inner-ip=10.0.0.3 --admin-down >/dev/null
        tc -n plane filter add dev "$peer" ingress pref 77 protocol all bpf bytecode '1,6 0 0 0,'
        tc -n plane filter del dev "$peer" ingress pref 1
        if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
        "${ctl[@]}" status sw >/run/lost
        grep 'shared Transit ingress program .* missing' /run/lost
        tc -n plane filter show dev "$peer" ingress | grep 'pref 77'
        pending=$("${ctl[@]}" show slots sw 2)
        for action in set-port-up attach; do
            n=3
            flags=()
            if [[ $action == attach ]]; then n=4; flags=(--generation=1); fi
            if "${ctl[@]}" "$action" sw --port="$n" --inner-ip="10.0.0.$n" "${flags[@]}" \
                --transit-gateway-ip=198.18.0.2 --transit-geneve-vni=100 >/run/err 2>&1; then exit 1; fi
            grep 'shared Transit ingress program .* missing' /run/err
        done
        [[ $("${ctl[@]}" show slots sw 2) == "$pending" ]]
        "${ctl[@]}" show slots sw 3 | grep '"state": "free"'
        "${ctl[@]}" attach sw --port=4 --generation=1 --inner-ip=10.0.0.4 >/dev/null
    fi
    "${ctl[@]}" stop sw --force
    baseline
done
echo 'verified shared startup validation, capacity and restart identity'

for change in rename mac replacement; do
    "${ctl[@]}" start "${base[@]}" --mode=tap >/dev/null
    host=$(ip -o link | awk -F': ' '$2 ~ /^ch/ {split($2,n,"@");print n[1]}')
    peer="cp${host#ch}"
    case "$change" in
        mac) ip link set "$host" address 02:01:02:03:04:05 ;;
        rename|replacement)
            ip link set "$host" down
            ip link set "$host" name moved
            if [[ $change == replacement ]]; then ip link add "$host" type dummy; fi
            ;;
    esac
    "${ctl[@]}" stop sw --force
    if ip link show moved 2>/dev/null || ip -n plane link show "$peer" 2>/dev/null; then exit 1; fi
    if [[ $change == replacement ]]; then
        ip -d link show "$host" | grep dummy
        ip link del "$host" type dummy
    elif ip link show "$host" 2>/dev/null; then exit 1
    fi
    baseline
done
echo 'verified private pair removal after rename, MAC change and original name reuse'
