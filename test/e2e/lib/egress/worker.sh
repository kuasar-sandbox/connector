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
        tc -n plane filter add dev "$peer" ingress pref 77 protocol all bpf bytecode '1,6 0 0 0,'
        tc -n plane filter del dev "$peer" ingress pref 1
        if "${ctl[@]}" status sw --ready >/dev/null; then exit 1; fi
        "${ctl[@]}" status sw >/run/lost
        grep 'shared Transit ingress program .* missing' /run/lost
        tc -n plane filter show dev "$peer" ingress | grep 'pref 77'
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
