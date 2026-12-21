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
    if "${ctl[@]}" start "${base[@]}" "${flags[@]}" --geneve-encap-eth >/run/err 2>&1; then exit 1; fi
    grep -q 'geneve_encap_eth' /run/err
    "${ctl[@]}" stop sw --force
    baseline
done
echo 'verified shared startup validation, capacity and restart identity'
