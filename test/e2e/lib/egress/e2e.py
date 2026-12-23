#!/usr/bin/env python3
"""Owned real TC/eBPF -> local veth -> VPP/NAT -> Linux socket acceptance.

Run as root in an isolated test executor with the pinned Egress build. Every
namespace and interface name is unique to this run. Physical NICs are not used.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import traceback

SERVER = r'''
import json,socket,threading
def echo_gre(ip):
 s=socket.socket(socket.AF_INET,socket.SOCK_RAW,47);s.bind((ip,0))
 while True:
  data,peer=s.recvfrom(65535)
  s.sendto(data[20:],peer)
def udp(ip):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((ip,18080))
 while True:
  data,peer=s.recvfrom(65535)
  s.setsockopt(socket.IPPROTO_IP,10,0)
  s.sendto(json.dumps({'data':data.decode(),'backend':ip,'peer':peer}).encode(),peer)
def tcp(ip):
 s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((ip,18080));s.listen(128)
 while True:
  c,p=s.accept()
  with c:
   chunks=[]
   while True:
    chunk=c.recv(65535)
    if not chunk:break
    chunks.append(chunk)
   d=b''.join(chunks);reply={'data':d.decode(),'backend':ip,'peer':p}
   if d.startswith(b'EGRESS-BULK:'):reply['bulk']='x'*int(d.split(b':',2)[1])
   c.sendall(json.dumps(reply).encode())
for ip in ('203.0.113.11','203.0.113.12'):
 for f in (udp,tcp):threading.Thread(target=f,args=(ip,),daemon=True).start()
if __import__('sys').argv[1:]:
 for ip in ('203.0.113.11','203.0.113.13'):
  threading.Thread(target=echo_gre,args=(ip,),daemon=True).start()
threading.Event().wait()
'''
OBSERVE = r'''
import socket,sys,time,json
mode=sys.argv[1]
if mode=='fragments':
 s=socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(0x0800))
 s.bind((sys.argv[2],0))
else:
 s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP)
print('ready',flush=True)
out=[];end=time.monotonic()+1.5
while time.monotonic()<end:
 s.settimeout(max(.01,end-time.monotonic()))
 try:b=s.recv(65535)
 except TimeoutError:break
 if mode=='fragments':
  if b[9]!=17 or b[12:20]!=socket.inet_aton('198.18.0.1')+socket.inet_aton('203.0.113.11'):continue
  out.append(int.from_bytes(b[2:4],'big'))
  if not (b[6]&32):break
 else:
  if b[20:22]!=bytes([3,4]):continue
  out=[int.from_bytes(b[26:28],'big'),socket.inet_ntoa(b[40:44]),socket.inet_ntoa(b[44:48]),
       int.from_bytes(b[48:50],'big'),int.from_bytes(b[50:52],'big')]
  break
print(json.dumps(out))
'''
# Run in the backend namespace. A raw UDP sender uses the existing
# server tuple without relying on its socket's PMTU cache.
REPLY = r'''
import json,socket,struct,sys
port,size,df=map(int,sys.argv[1:])
src,dst='203.0.113.11','198.18.0.1'
icmp=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP)
icmp.bind((src,0));icmp.settimeout(1)
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_UDP)
s.bind((src,0));s.setsockopt(socket.IPPROTO_IP,10,3 if df else 0)
s.sendto(struct.pack('!HHHH',18080,port,size-20,0)+b'r'*(size-28),(dst,0))
if df:
 try:b=icmp.recv(2048)
 except TimeoutError:print('[]')
 else:
  assert b[20:22]==bytes([3,4]) and b[12:20]==socket.inet_aton(dst)+socket.inet_aton(src)
  assert b[37]==17 and int.from_bytes(b[30:32],'big')==size
  if size==550:assert len(b)<=560
  for data in (b[:20],b[20:]):
   padded=data+bytes(len(data)%2)
   assert sum(x[0] for x in struct.iter_unpack('!H',padded))%65535==0
  print(json.dumps([int.from_bytes(b[26:28],'big'),socket.inet_ntoa(b[40:44]),
                    socket.inet_ntoa(b[44:48]),*struct.unpack('!HH',b[48:52])]))
'''
RETURN_WIRE = r'''
import json,socket,sys,time
s=socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(0x0800))
s.bind((sys.argv[1],0))
print('ready',flush=True)
out=[];end=time.monotonic()+2
while time.monotonic()<end:
 s.settimeout(max(.01,end-time.monotonic()))
 try:b=s.recv(65535)
 except TimeoutError:break
 if b[9]!=17 or b[12:20]!=socket.inet_aton('198.18.0.1')+socket.inet_aton('198.18.1.2'):continue
 ip=b[50:]
 if len(ip)<20 or ip[9]!=17 or ip[12:16]!=socket.inet_aton('203.0.113.11'):continue
 out.append([int.from_bytes(ip[2:4],'big'),int.from_bytes(b[2:4],'big'),int.from_bytes(ip[6:8],'big')])
 if not ip[6]&32:break
print(json.dumps(out))
'''
CLIENT = r'''
import json,socket,sys,time,uuid
sessions={}
for line in sys.stdin:
 q=json.loads(line);out={}
 try:
  key=q['key'];protocol=q.get('protocol','udp')
  if key not in sessions:
   s=socket.socket(type=socket.SOCK_STREAM if protocol=='tcp' else socket.SOCK_DGRAM)
   s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('10.7.0.2',q['source']));s.settimeout(2 if protocol=='tcp' else .4)
   if protocol=='tcp':s.connect((q['target'],q.get('port',18080)))
   sessions[key]=s
  s=sessions[key];data=(uuid.uuid4().hex+':'+q.get('data','probe')).encode()
  if protocol=='tcp':
   if q.get('response_bytes'):data=b'EGRESS-BULK:'+str(q['response_bytes']).encode()+b':'+data
   peer=s.getpeername();s.settimeout(10);s.sendall(data);s.shutdown(socket.SHUT_WR);chunks=[]
   while True:
    chunk=s.recv(65535)
    if not chunk:break
    chunks.append(chunk)
   payload=b''.join(chunks);s.close();del sessions[key]
  else:
   s.setsockopt(socket.IPPROTO_IP,10,3 if q.get('df') else 0) # IP_PMTUDISC_PROBE keeps DF despite earlier ICMP
   s.sendto(data,(q['target'],q.get('port',18080)))
   deadline=time.monotonic()+.4
   # A reply queued during the earlier link failure must not satisfy a later
   # policy assertion. Only this request's echo counts, within one deadline.
   while True:
    remaining=deadline-time.monotonic()
    if remaining<=0:raise TimeoutError('no matching UDP reply')
    s.settimeout(remaining);payload,peer=s.recvfrom(65535)
    if payload.startswith(b'rrrr'):continue
    if json.loads(payload).get('data')==data.decode():break
  reply=json.loads(payload)
  if q.get('response_bytes'):
   bulk=reply.pop('bulk');assert bulk=='x'*q['response_bytes'];reply['bulk_bytes']=len(bulk)
  out={'ok':True,'peer':peer,'reply':reply}
 except Exception as e:out={'ok':False,'error':str(e)}
 print(json.dumps(out),flush=True)
'''

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--ctl',required=True)
    ap.add_argument('--runtime',required=True,help='Connector bin directory containing connector-vpp and vpp-runtime.json')
    ap.add_argument('--output',required=True)
    ap.add_argument('--locator',choices=['port','vni','tlv'],default='port')
    ap.add_argument('--encap',choices=['ether','ip'],default='ether')
    ap.add_argument('--workers',type=int,default=min(2,len(os.sched_getaffinity(0))-1))
    ap.add_argument('--legacy',action='store_true')
    ap.add_argument('--remote',action='store_true',help='Use externally owned routed transit instead of local managed pair')
    ap.add_argument('--shared', action='store_true', help='Borrow Linux uplinks on both sides')
    ap.add_argument('--shared-pool', action='store_true')
    ap.add_argument('--transit-offloads', action='store_true', help='Keep the default veth offloads on the routed tunnel path')
    args=ap.parse_args()
    if args.transit_offloads and not (args.shared or args.shared_pool):ap.error('--transit-offloads requires shared transit')
    if args.shared_pool:args.shared=True
    if args.shared: args.remote=True
    dedicated_gre=args.remote and not args.shared and args.locator=='port' and args.encap=='ether'
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=True)
    tag='e'+str(os.getpid())
    names={n:tag+n for n in ['ow','eg','sw','pn','ga','gb','out','rt']}
    switch=tag+'s';transit=tag+'t';gateway=tag+'g'
    children=[];files=[];commands=[];checks=[];clients={}
    runtime_dir=output/'runtime';runtime_dir.mkdir(mode=0o700,exist_ok=True)
    link={'name':tag,'owner_netns':names['ow'],'gateway_netns':names['eg'],
          'switch_netns':names['sw'],'switch':switch,'transit':transit,'gateway':gateway,
          'mtu':9000,'state_dir':str(output/'link-state'),'gateway_runtime_dir':str(runtime_dir)}
    link_file=output/'link.json';link_file.write_text(json.dumps(link))
    def run(*cmd,check=True,timeout=30):
        p=subprocess.run(list(map(str,cmd)),capture_output=True,text=True,timeout=timeout)
        commands.append({'argv':list(map(str,cmd)),'rc':p.returncode,'stdout':p.stdout,'stderr':p.stderr})
        if check and p.returncode:raise RuntimeError(commands[-1])
        return p
    def ctl(*cmd,**kw):
        if args.shared and cmd[0]=='vswitch':
            return run('nsenter','--net=/run/netns/'+names['ow'],args.ctl,*cmd,**kw)
        return run(args.ctl,*cmd,**kw)
    def start_switch():
        if args.remote:return run('nsenter','--net=/run/netns/'+names['ow'],args.ctl,'vswitch','start','--config',swfile,'--mode=veth')
        return ctl('egress','link','start','--config',link_file,'--switch-config',swfile,'--mode=veth')
    def stop_switch(check=True):
        if args.remote:return run('nsenter','--net=/run/netns/'+names['ow'],args.ctl,'vswitch','stop',switch,check=check)
        return ctl('egress','link','stop','--config',link_file,check=check)
    def switch_state():
        if not args.remote:return json.loads(ctl('egress','link','check','--config',link_file).stdout)
        for ns in [names['sw'],names['ow']]:
            if run('ip','-n',ns,'link','show',transit,check=False).returncode==0:return {'pair_valid':True,'switch_endpoint':ns}
        return {'pair_valid':False,'switch_endpoint':None}
    def check(name,condition,actual=None):
        checks.append({'name':name,'pass':bool(condition),'actual':actual})
        (output/'checks.json').write_text(json.dumps(checks,indent=2))
        print(name, bool(condition),flush=True)
        if not condition:raise AssertionError((name,actual))
    def status():
        return json.loads((runtime_dir/'status.json').read_text())
    def check_static_native(phase):
        pid = status()['native_pid']
        executable = Path('/proc', str(pid), 'exe').resolve()
        check('selected static dataplane executable ('+phase+')',
              executable == runtime/'connector-vpp', str(executable))
        mappings = Path('/proc', str(pid), 'maps').read_text()
        (output/('native-maps-'+phase+'.txt')).write_text(mappings)
        foreign = []
        for line in mappings.splitlines():
            fields = line.split(None, 5)
            if len(fields) != 6 or not fields[5].startswith('/'):
                continue
            path = fields[5].removesuffix(' (deleted)')
            if path != str(executable) and ('x' in fields[1] or '.so' in Path(path).name):
                foreign.append(line)
        check('no shared libraries mapped ('+phase+')', not foreign, foreign)
    def wait_status(predicate, timeout=15):
        until=time.monotonic()+timeout; current={}
        while time.monotonic()<until:
            if service.poll() is not None:raise RuntimeError('gateway stopped; inspect gateway log')
            try:
                current=status()
                if current.get('pid')==service.pid and predicate(current):return current
            except (FileNotFoundError,json.JSONDecodeError):pass
            time.sleep(.05)
        raise AssertionError(('diagnostic state timeout',current))
    def write_json(path,value):
        tmp=path.with_suffix('.next');tmp.write_text(json.dumps(value));tmp.replace(path)
    def reload_area(value, ok=True):
        before=status()['configuration_generation'];write_json(areafile,value)
        service.send_signal(signal.SIGHUP)
        return wait_status(lambda st: st['configuration_generation']>before if ok else bool(st['reload_error']))
    def reload_config(value):
        before=status()['configuration_generation'];write_json(cfgfile,value)
        service.send_signal(signal.SIGHUP)
        return wait_status(lambda st: st['configuration_generation']>before)
    def spawn(command,log):
        f=(output/log).open('w');files.append(f)
        p=subprocess.Popen(command,stdout=f,stderr=f,text=True);children.append(p);return p
    def call(who,key,source,target,**kw):
        p=clients[who];p.stdin.write(json.dumps(dict(key=key,source=source,target=target,**kw))+'\n');p.stdin.flush()
        line=p.stdout.readline()
        if not line:raise RuntimeError('client stopped: '+who)
        return json.loads(line)
    def gre(who,target='203.0.113.11'):
        program='''import socket,sys,os
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,47)
s.settimeout(.6)
d=bytes.fromhex("00006558")+os.urandom(64)
s.sendto(d,(sys.argv[1],0))
try:
 reply,peer=s.recvfrom(2048)
 print('ok' if peer[0]==sys.argv[1] and reply[20:]==d else 'bad')
except TimeoutError:print('timeout')'''
        return run('ip','netns','exec',names[who],'python3','-c',program,target).stdout.strip()
    probe=Path(__file__).with_name('shared_wire.py')
    def wire(ns,*argv):
        return run('ip','netns','exec',names[ns],sys.executable,probe,*argv).stdout.strip()
    def observe(ns,*argv):
        proc=subprocess.Popen(['ip','netns','exec',names[ns],sys.executable,'-u',str(probe),*map(str,argv)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        children.append(proc)
        assert proc.stdout.readline().strip()=='ready'
        return proc
    def observe_private():
        return observe('rt','observe-ids',tag+'rg',52100,52110)
    def private_packet(port,ident,mode):
        bindings=json.loads((runtime_dir/'shared.json').read_text())
        pool=next(b for b in bindings if b['Pool'])
        wire('eg','inject',pool['Private']['Name'],pool['Host']['MAC'],port,ident,mode)
    def packets(proc):
        return json.loads(proc.communicate('end\n',timeout=2)[0])
    def migrate_standalone_exit():
        # Dedicated Geneve ingress, one independent shared exit and one
        # dedicated exit. Never change the declared interfaces on reload.
        nonlocal service
        service.terminate();service.wait(timeout=5)
        out=tag+'x0'
        ip=['ip','-n',names['eg']]
        run(*ip,'addr','add','192.0.2.1/24','dev',out)
        run(*ip,'route','add','203.0.113.0/24','via','192.0.2.2','dev',out)
        candidate=copy.deepcopy(cfg)
        candidate['interfaces'][1]={'name':out,'snat_ports':['42000-42003']}
        initial=copy.deepcopy(area)
        initial['pools'][0]={'name':'primary','interface':out,'max_connections':8}
        write_json(cfgfile,candidate)
        write_json(areafile,initial)
        cmd=['ip','netns','exec',names['eg'],args.ctl,'egress','serve','--config',str(cfgfile)]
        key=out+'/pool'
        service=spawn(cmd,'gateway-separate.log')
        ready=wait_status(lambda st:st['configuration_generation']==1)['shared_uplinks'][key]
        check('standalone exit active',ready['up'] and ready['carrier'] and ready['udp']==4,ready)
        def through(n,want):
            result=call('ga','separate'+str(n),32600+n,'203.0.113.11')
            check('standalone exit '+str(n),result.get('ok') and result['reply']['peer'][0]==want,result)
        through(0,'192.0.2.1')
        # An idle interface is still part of the set owned at startup.
        extra=tag+'x2'
        for present in (False,True):
            if present:
                run(*ip,'link','add',extra,'type','dummy')
                run(*ip,'addr','add','198.18.5.1/24','dev',extra)
                run(*ip,'link','set',extra,'up')
            changed=copy.deepcopy(candidate)
            changed['interfaces'].append({'name':extra})
            generation=status()['configuration_generation']
            write_json(cfgfile,changed)
            service.send_signal(signal.SIGHUP)
            state=wait_status(lambda st:bool(st['reload_error']) or st['configuration_generation']!=generation)
            check('adding idle shared interface requires restart, present='+str(present),
                  state['configuration_generation']==generation and 'requires restart' in state['reload_error']
                  and set(state['shared_uplinks'])=={key},state)
            through(0,'192.0.2.1')
            check('unchanged interface set reloads',not reload_config(candidate)['reload_error'])
        for direction,carrier in [('down',False),('up',True)]:
            run('ip','-n',names['out'],'link','set',tag+'b0',direction)
            state=wait_status(lambda st:st['shared_uplinks'][key]['carrier']==carrier)['shared_uplinks'][key]
            check('real uplink carrier '+direction,state['up'] and state['udp']==4 and
                  (state['ifindex'],state['pool_interface'])==(ready['ifindex'],ready['pool_interface']),state)
        through(1,'192.0.2.1')
        moved=copy.deepcopy(initial)
        moved['pools'][0].update(moved['pools'][1],name='primary',max_connections=8)
        state=reload_area(moved)['shared_uplinks'][key]
        check('standalone exit drains',state['draining']>0 and state['udp']==0,state)
        through(2,'198.19.0.1')
        revoked=copy.deepcopy(moved)
        revoked['acl']=[{'action':'deny'}]
        reload_area(revoked)
        wait_status(lambda st:st['shared_uplinks'][key]['draining']==0)
        reload_area(moved)
        through(3,'198.19.0.1')
        service.terminate();service.wait(timeout=5)
        ctl('egress','validate','--config',cfgfile)
        service=spawn(cmd,'gateway-idle.log')
        idle=wait_status(lambda st:st['configuration_generation']==1)['shared_uplinks'][key]
        check('unchanged config restarts with idle exit',idle['udp']==idle['tcp']==idle['draining']==0,idle)
        run('ip','netns','exec',names['eg'],'python3','-c',
            "import socket; sockets=[socket.socket(2,t) for t in (1,2) for p in range(4)]; "+
            "[s.bind(('192.0.2.1',42000+i%4)) for i,s in enumerate(sockets)]")
        through(4,'198.19.0.1')
        reload_area(initial)
        through(5,'192.0.2.1')
        # Pause the independent Pool while retaining Linux ownership.
        run(*ip,'route','del','203.0.113.0/24','dev',out)
        run(*ip,'route','del','192.0.2.0/24','dev',out)
        paused=wait_status(lambda st:st['shared_uplinks'][key]['mtu_error'])
        def assert_paused(st):
            private=st['shared_uplinks'][key]['pool_interface']
            flags=json.loads(run(*ip,'-j','link','show',private).stdout)[0]['flags']
            check('standalone exit stays paused without isolation',
                  st['shared_uplinks'][key]['mtu_error'] and not st['disabled_interfaces'] and 'UP' not in flags,
                  [flags,st['shared_uplinks'][key]])
        assert_paused(paused)
        migrated=reload_area(moved)
        assert_paused(migrated)
        state=migrated['shared_uplinks'][key]
        check('paused exit stops allocating',state['udp']==0 and state['tcp']==0,state)
        through(6,'198.19.0.1')
        revoked=copy.deepcopy(moved)
        revoked['acl']=[{'action':'deny'}]
        assert_paused(reload_area(revoked))
        wait_status(lambda st:st['shared_uplinks'][key]['draining']==0)
        assert_paused(reload_area(moved))
        through(7,'198.19.0.1')
        denied=reload_area(initial,ok=False)
        check('paused exit rejects new allocations',denied['shared_uplinks'][key]['udp']==0,denied)
        write_json(areafile,moved)
        run(*ip,'route','add','192.0.2.0/24','dev',out,'src','192.0.2.1')
        run(*ip,'route','add','203.0.113.0/24','via','192.0.2.2','dev',out)
        wait_status(lambda st:not st['shared_uplinks'][key]['mtu_error'])
        active=reload_area(initial)
        through(8,'192.0.2.1')
        # Permanently isolate just the shared exit. The interface remains
        # admitted, but the next generation has no Pool referencing it.
        private=active['shared_uplinks'][key]['pool_interface']
        run(*ip,'link','set',private,'mtu','1400')
        wait_status(lambda st:st['disabled_interfaces'].get(private))
        isolated=reload_area(moved)
        check('last Pool can leave an isolated exit',
              isolated['disabled_interfaces'].get(private) and not isolated['reload_error']
              and isolated['shared_uplinks'][key]['udp']==0,isolated)
        through(9,'198.19.0.1')
        reload_area(revoked)
        wait_status(lambda st:st['shared_uplinks'][key]['draining']==0)
        idle=reload_area(moved)
        check('isolated idle exit allows unrelated policy updates',
              idle['disabled_interfaces'].get(private) and idle['native_pid']==active['native_pid'])
        through(10,'198.19.0.1')
        before=idle['configuration_generation']
        write_json(areafile,initial)
        service.send_signal(signal.SIGHUP)
        denied=wait_status(lambda st:st['reload_error'] or st['configuration_generation']!=before)
        check('isolated exit cannot be reactivated',
              denied['configuration_generation']==before and 'isolated' in denied['reload_error']
              and denied['disabled_interfaces'].get(private),denied['reload_error'])
        write_json(areafile,moved)
    def fragment_handoff():
        for n,(order,values,want) in enumerate([((0,1),(0xa2,3),'163'),((1,0),(0xa2,3),'163'),
                                                ((0,1),(0xa0,2),'no'),((1,0),(0xa0,2),'no')]):
            app=observe('eg','receive-fragment',gateway,46000,1,'tos')
            for part in order:
                wire('rt','send-fragment',46000,52010+n,part,values[part])
            result=app.communicate(timeout=3)[0].strip()
            check('ordinary UDP fragment IP_RECVTOS '+str(n),result==want,result)
        port=42003
        changed=copy.deepcopy(cfg)
        changed['interfaces'][0]['snat_ports']=['40000-40003','42000-42002']
        recorder=observe_private()
        private_packet(port,52100,'both')
        private_packet(port,52101,'first')
        wire('rt','send-fragment',port,52000,0)
        start=time.monotonic()
        reload_config(changed)
        app=observe('eg','receive-fragment',gateway,port,.4)
        wire('rt','send-fragment',port,52000,1)
        private_packet(port,52101,'tail')
        # End the receive wait before re-acquiring the exact same port.
        delivered=app.communicate(timeout=2)[0].strip()
        check('cross-generation fragments not delivered to application',delivered=='no',delivered)
        reload_config(cfg)
        private_packet(port,52101,'tail')
        elapsed=time.monotonic()-start
        private_packet(port,52102,'both')
        for i,mode in enumerate(('ok','address','remote','protocol','port')):
            private_packet(port if mode!='port' else 46000,52103+i,mode)
        sent=packets(recorder)
        check('new lease within TTL rejects old tails and unrelated feedback',
              elapsed<2 and sorted(sent)==[[52100,3],[52100,8192],[52101,8192],[52102,3],[52102,8192],[52103,0]], [sent,elapsed])
        # Hold the application socket for both positive and negative controls.
        app=observe('eg','receive-fragment',gateway,46000)
        wire('rt','send-fragment',46000,52001,0)
        reload_config(cfg)
        wire('rt','send-fragment',46000,52001,1)
        check('successful SIGHUP invalidates pending ingress fragments',app.communicate(timeout=3)[0].strip()=='no')
        app=observe('eg','receive-fragment',gateway,46000)
        wire('rt','send-fragment',46000,52002,0)
        invalid=copy.deepcopy(cfg)
        invalid['interfaces'][0]['snat_ports']=[46000]
        write_json(cfgfile,invalid)
        service.send_signal(signal.SIGHUP)
        wait_status(lambda st:bool(st['reload_error']))
        wire('rt','send-fragment',46000,52002,1)
        check('rejected SIGHUP retains original reassembly and main interface',app.communicate(timeout=3)[0].strip()=='yes')
        reload_config(cfg)
        # Exercise a failure inside CommitFragments after successful reservation.
        app=observe('eg','receive-fragment',gateway,46000)
        wire('rt','send-fragment',46000,52003,0)
        before=status()['configuration_generation']
        write_json(cfgfile,dict(cfg,workers=[]))
        service.send_signal(signal.SIGHUP)
        rejected=wait_status(lambda st:'runtime resource change requires restart' in st['reload_error'])
        wire('rt','send-fragment',46000,52003,1)
        check('failed Engine reload retains original generation and reassembly',
              rejected['configuration_generation']==before and app.communicate(timeout=3)[0].strip()=='yes')
        reload_config(cfg)
        # A second unrelated runtime cannot safely accumulate even disjoint
        # ports' first fragments ahead of this gateway's classifier.
        second=output/'second.yaml'
        write_json(second,{'name':'second','runtime_dir':str(output/'other'),
                           'interfaces':[{'name':gateway}],
                           'attachments':[{'name':'independent','interface':gateway,
                                           'peer':['198.18.1.0/24'],'locator':'port','geneve_ports':[52000]}]})
        ctl('egress','validate','--config',second)
        blocked=run('ip','netns','exec',names['eg'],args.ctl,'egress','serve','--config',second,check=False,timeout=5)
        check('disjoint independent reassembly owner fails before attachment',
              blocked.returncode!=0 and 'claim fragment reassembly' in blocked.stderr,blocked.stderr)
    def worker_host():
        links=json.loads(run('ip','-n',names['ow'],'-j','link').stdout)
        host,=[l['ifname'] for l in links if l['ifname'].startswith('ch') and len(l['ifname'])==14]
        return host
    def reject_small_route(command,phase):
        ip=['ip','-n',names['ow']]
        route=['table','241','198.18.0.1/32','via','198.18.1.1','dev',transit,'onlink']
        rule=['iif',worker_host(),'from','198.18.1.2/32','lookup','241']
        run(*ip,'route','add',*route,'mtu','lock','1300')
        run(*ip,'rule','add',*rule)
        rejected=ctl(*command,check=False)
        check(phase+' detects insufficient forwarding MTU on private iif',
              rejected.returncode!=0 and 'insufficient MTU' in rejected.stderr,rejected.stderr)
        run(*ip,'rule','del',*rule)
        run(*ip,'route','del',*route)
    def check_policy_mac(pool):
        if pool:
            owner,device,peer='eg',gateway,tag+'rg'
            bindings=json.loads((runtime_dir/'shared.json').read_text())
            host=next(b for b in bindings if b['Pool'])['Host']['Name']
            src,dst,nh1,nh2='198.18.0.1','203.0.113.11','198.18.0.9','198.18.0.8'
        else:
            owner,device,peer='ow',transit,tag+'rs'
            host=worker_host()
            src,dst,nh1,nh2='198.18.1.2','198.18.0.1','198.18.1.9','198.18.1.8'
        # Only the iif-specific neighbour is the real router. If redirect
        # repeats the lookup in local-output context it selects the other MAC.
        actual=json.loads(run('ip','-n',names['rt'],'-j','link','show',peer).stdout)[0]['address']
        wrong='02:11:22:33:44:55'
        assert wrong!=actual
        ip=['ip','-n',names[owner]]
        def neigh(addr,mac):
            run(*ip,'neigh','replace',addr,'lladdr',mac,'nud','permanent','dev',device)
        route=['table','241',dst+'/32','via',nh2,'dev',device,'onlink']
        rule=['iif',host,'from',src+'/32','lookup','241']
        # Keep the other direction's Geneve route on its working default.
        main=[dst+'/32','via',nh1,'dev',device,'onlink']
        neigh(nh2,actual)
        neigh(nh1,wrong)
        run(*ip,'route','add',*main)
        run(*ip,'route','add',*route)
        run(*ip,'rule','add',*rule)
        observed=observe('rt','capture-mac',peer,src,dst)
        result=call('ga','a1',31000,'203.0.113.11',data='policy-neighbour')
        mac=observed.communicate(timeout=3)[0].strip()
        run(*ip,'rule','del',*rule)
        run(*ip,'route','del',*route)
        run(*ip,'route','del',*main)
        for address in (nh1,nh2):
            run(*ip,'neigh','del',address,'dev',device)
        check(('Pool' if pool else 'auto')+' uses the forwarding neighbour MAC',
              result['ok'] and mac==actual,[result,mac,actual])
    def reject_stopped_receiver(request,stage):
        links=json.loads(run('ip','-n',names['sw'],'-j','link','show').stdout)
        receiver,=[link['ifname'] for link in links if link['ifname'].startswith('cp')]
        cmd=['ip','-n',names['sw'],'link','set',receiver]
        run(*cmd,'down')
        try:
            failed=ctl(*request,check=False)
            check(stage+' rejects stopped Transit receiver',
                  failed.returncode!=0 and 'administratively down' in failed.stderr,failed.stderr)
        finally:
            run(*cmd,'up')
    def attach(who,port,generation):
        deferred=args.shared and port==2
        temporary=deferred and fixed and not args.shared_pool
        target='198.18.0.7' if temporary else '198.18.0.1'
        request=['vswitch','attach',switch,'--port='+str(port),'--to-netns='+names[who],
                 '--inner-ip=10.7.0.2','--generation='+str(generation),'--transit-gateway-ip='+target,
                 '--transit-geneve-vni=7']
        if args.shared and not args.shared_pool and port==1:
            reject_small_route(request,'Attach')
            if args.locator=='port':
                reject_stopped_receiver(request,'Attach')
        ctl(*request,*(['--admin-down'] if deferred else []))
        if deferred:
            if temporary:
                ip=['ip','-n',names['ow'],'route']
                run(*ip,'add',target+'/32','via','198.18.1.8','dev',transit,'onlink')
                check('unpublished Slot cannot make the switch unready',
                      ctl('vswitch','status',switch,'--ready',check=False).returncode==0)
                run(*ip,'del',target+'/32')
            up=['vswitch','set-port-up',switch,'--port=2','--inner-ip=10.7.0.2','--transit-geneve-vni=7']
            check('deferred attachment rejects local gateway',ctl(*up,'--transit-gateway-ip=198.18.1.2',check=False).returncode!=0)
            if not args.shared_pool:
                reject_small_route(up+['--transit-gateway-ip=198.18.0.1'],'SetPortUp')
                if args.locator=='port':
                    reject_stopped_receiver(up+['--transit-gateway-ip=198.18.0.1'],'SetPortUp')
            ctl(*up,'--transit-gateway-ip=198.18.0.1')
        dev=switch+'-p'+str(port)
        run('ip','-n',names[who],'addr','add','10.7.0.2/24','dev',dev)
        run('ip','-n',names[who],'link','set',dev,'up')
        run('ip','-n',names[who],'route','add','default','via','10.7.0.1')
        p=subprocess.Popen(['ip','netns','exec',names[who],'python3','-u','-c',CLIENT],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        children.append(p);clients[who]=p
    try:
        run(sys.executable, Path(__file__).with_name('runtime.py'), 'validate',
            '--arch', os.uname().machine, '--runtime', args.runtime)
        check('root executor',os.geteuid()==0)
        if not Path('/sys/fs/bpf').is_mount():run('mount','-t','bpf','bpf','/sys/fs/bpf')
        if args.remote:
            for key in ['ow','eg','rt']:
                run('ip','netns','add',names[key]);run('ip','-n',names[key],'link','set','lo','up')
            for ns,dev,peer,address in [(names['ow'],transit,tag+'rs','198.18.1.1/24'),(names['eg'],gateway,tag+'rg','198.18.0.2/24')]:
                run('ip','link','add',dev,'type','veth','peer','name',peer)
                run('ip','link','set',dev,'netns',ns);run('ip','link','set',peer,'netns',names['rt'])
                run('ip','-n',ns,'link','set',dev,'mtu','9000')
                if ns==names['eg']:run('ip','-n',ns,'link','set',dev,'up')
                run('ip','-n',names['rt'],'link','set',peer,'mtu','9000','up')
                run('ip','-n',names['rt'],'addr','add',address,'dev',peer)
                if not args.transit_offloads:
                    for owner,device in [(ns,dev),(names['rt'],peer)]:run('ip','netns','exec',owner,'ethtool','-K',device,'tx','off','rx','off','gso','off','gro','off','tso','off')
            if args.shared:
                for ns,dev,addr,via in [('ow',transit,'198.18.1.2/32','198.18.1.1'),('eg',gateway,'198.18.0.1/32','198.18.0.2')]:
                    run('ip','-n',names[ns],'link','set',dev,'up')
                    run('ip','-n',names[ns],'addr','add',addr,'dev',dev)
                    run('ip','-n',names[ns],'route','add','default','via',via,'dev',dev,'onlink')
            run('ip','netns','exec',names['rt'],'sysctl','-qw','net.ipv4.ip_forward=1')
        else:
            first=json.loads(ctl('egress','link','prepare','--config',link_file).stdout)
            second=json.loads(ctl('egress','link','prepare','--config',link_file).stdout)
            check('repeat prepare preserves owned pair',first['pair_valid'] and second['pair_valid'],second)
        for key in ['sw','pn','ga','gb','out']:
            run('ip','netns','add',names[key]);run('ip','-n',names[key],'link','set','lo','up')
        # The loopback backend addresses are routed through either NIC. ARP
        # requests must use the on-link address after an interface flap.
        run('ip','netns','exec',names['out'],'sysctl','-qw','net.ipv4.conf.all.arp_announce=2')
        for n,network in enumerate(['192.0.2','198.19.0']):
            a=tag+'x'+str(n);b=tag+'b'+str(n)
            run('ip','link','add',a,'type','veth','peer','name',b)
            run('ip','link','set',a,'netns',names['eg']);run('ip','link','set',b,'netns',names['out'])
            for ns,dev in [(names['eg'],a),(names['out'],b)]:
                run('ip','-n',ns,'link','set',dev,'up')
            run('ip','-n',names['out'],'addr','add',network+'.2/24','dev',b)
        run('ip','-n',names['out'],'addr','add','203.0.113.11/32','dev','lo')
        run('ip','-n',names['out'],'addr','add','203.0.113.12/32','dev','lo')
        if args.shared_pool or dedicated_gre:
            run('ip','-n',names['out'],'addr','add','203.0.113.13/32','dev','lo')
        spawn(['ip','netns','exec',names['out'],'python3','-u','-c',SERVER,*(['gre'] if args.shared_pool or dedicated_gre else [])],'backend.log')
        runtime=Path(args.runtime).resolve()
        area={'vni':7,'pools':[{'name':'primary','interface':tag+'x0','next_hop':'192.0.2.2','addresses':['192.0.2.1'],'max_connections':2},
                               {'name':'secondary','interface':tag+'x1','next_hop':'198.19.0.2','addresses':['198.19.0.1'],'max_connections':1}],
              'acl':[{'destination':'203.0.113.0/24','protocol':'any','action':'allow'},
                     {'destination':'198.18.1.1/32','protocol':'udp','action':'allow'}, {'action':'deny'}],
              'routes':[{'destination':'0.0.0.0/0','pool':'primary'},{'destination':'203.0.113.12/32','pool':'secondary'}],
              'dnat':[{'destination':'198.18.1.1/32','protocol':'udp','pool':'secondary','target':'203.0.113.11','target_port':18080}]}
        bits=4 if args.encap=='ether' and not args.legacy else 0
        cfg={'name':tag,'runtime_dir':str(runtime_dir),
             'interfaces':[{'name':gateway,'address':'198.18.0.1/24','mtu':9000},
                           {'name':tag+'x0','address':'192.0.2.1/24','mtu':1500},
                           {'name':tag+'x1','address':'198.19.0.1/24','mtu':1500}],
             'attachments':[{'name':'local','interface':gateway,'peer':['198.18.0.2'],'locator':args.locator}],
             'area_files':['area.yaml']}
        if args.locator=='tlv':cfg['attachments'][0].update(tlv_class=258,tlv_type=129)
        if args.remote:
            if args.locator=='vni':del cfg['attachments'][0]['peer']
            else:cfg['attachments'][0]['peer']=['198.18.1.0/24']
            cfg['attachments'][0]['next_hop']='198.18.0.2'
        if args.shared:
            cfg['interfaces'][0]={'name':gateway}
            del cfg['attachments'][0]['next_hop']
            if args.locator=='port':cfg['attachments'][0]['geneve_ports']='51000-51001'
        if args.shared_pool:
            cfg['interfaces'].pop(1)
            cfg['interfaces'][0]['exclusive_protocols']=[47]
            run('ip','netns','exec',names['eg'],'sysctl','-qw','net.ipv4.ping_group_range=0 2147483647')
            run('ip','-n',names['eg'],'route','add','203.0.113.0/24','via','198.18.0.2','dev',gateway,'onlink','mtu','1500')
            cfg['interfaces'][0]['snat_ports']=['40000-40003','42000-42003']
            area['pools'][0]={'name':'primary','interface':gateway,'max_connections':2}
            run('ip','-n',names['eg'],'link','set',tag+'x0','netns',names['rt'])
            run('ip','-n',names['rt'],'link','set',tag+'x0','up')
            run('ip','-n',names['rt'],'addr','add','192.0.2.1/24','dev',tag+'x0')
            run('ip','-n',names['rt'],'route','add','203.0.113.0/24','via','192.0.2.2')
            run('ip','-n',names['out'],'route','add','198.18.0.1/32','via','192.0.2.1')
        cpus=sorted(os.sched_getaffinity(0))
        if len(cpus)<args.workers+1:raise RuntimeError('not enough CPUs for requested workers')
        cfg['main_core']=cpus[0];cfg['workers']=cpus[1:args.workers+1]
        areafile=output/'area.yaml';areafile.write_text('# Area policy\n'+''.join(key+': '+json.dumps(value)+'\n' for key,value in area.items()))
        cfgfile=output/'gateway.yaml';cfgfile.write_text('# Gateway configuration\n'+''.join(key+': '+json.dumps(value)+'\n' for key,value in cfg.items()))
        ctl('egress','validate','--config',cfgfile)
        service=spawn(['ip','netns','exec',names['eg'],args.ctl,'egress','serve','--config',str(cfgfile)],'gateway.log')
        ready=wait_status(lambda st: st['configuration_generation']==1)
        check('file-configured gateway started',ready['contexts']==0,ready)
        check_static_native('startup')
        check('no management socket is created',not any(p.is_socket() for p in runtime_dir.iterdir()))
        listeners=run('ip','netns','exec',names['eg'],'ss','-H','-lntup').stdout+run('ip','netns','exec',names['eg'],'ss','-H','-lx').stdout
        if args.shared:
            expected={51000,51001} if args.locator=='port' else {6081}
            if args.shared_pool:expected.update(range(40000,40004));expected.update(range(42000,42004))
            index=ready['shared_uplinks'][gateway]['ifindex']
            locks=[('u_str','UNCONN',f'@connector.fragments.v1.{index}.198.18.0.1')]
            if args.shared_pool:locks.append(('u_dgr','UNCONN','@connector.egress.198.18.0.1.47'))
            rows=[row.split() for row in listeners.splitlines()]
            actual=[(r[0],r[1],r[4]) for r in rows if r[0].startswith('u_')]
            check('only unconnected ownership sockets and leased Geneve and Pool ports',
                  sorted(actual)==sorted(locks) and
                  {int(r[4].split(':')[-1]) for r in rows if not r[0].startswith('u_')}==expected,listeners)
            listeners=''
        check('no TCP UDP or Unix management listener',not listeners.strip(),listeners)
        shm=list(Path('/dev/shm').glob('connector-egress-'+str(service.pid)+'*'))
        check('no named shared-memory API transport',not shm,[str(p) for p in shm])
        if args.shared_pool and args.workers==1 and not args.transit_offloads:
            fragment_handoff()
        swcfg={'switch_name':switch,'switch_netns':names['sw'],'port_netns':names['pn'],'num_ports':2,
               'mac_addr':'02:00:00:00:00:01','floating_ip_base':'100.100.96.0','generation_bits':bits,'transit_dev_mtu':'auto',
               'transit_dev':transit,'transit_dev_addr':'198.18.0.2/24:198.18.0.1','geneve_locator':args.locator,
               'geneve_encap_eth':args.encap=='ether'}
        if args.locator=='port':swcfg['geneve_port_base']=51000
        if args.locator=='tlv':swcfg['geneve_tlv_locator']='0102:81'
        if args.remote:swcfg['transit_dev_addr']='198.18.1.2/24:198.18.1.1'
        fixed=args.shared and args.encap=='ip'
        if args.shared:
            swcfg.update(transit_dev_mode='shared',transit_dev_addr='198.18.1.2/32:198.18.1.1' if fixed else 'auto')
            if not fixed:
                run('ip','-n',names['ow'],'addr','add','198.18.1.3/32','dev',transit)
                run('ip','-n',names['ow'],'route','replace','default','via','198.18.1.1','dev',transit,'onlink','src','198.18.1.2')
        swfile=output/'switch.json';swfile.write_text(json.dumps(swcfg))
        start_switch()
        state=switch_state()
        check('transit remains in expected namespace',state['switch_endpoint']==names['ow' if args.shared else 'sw'] and state['pair_valid'],state)
        attach('ga',1,1 if bits else 0);attach('gb',2,2 if bits else 0)
        for attempt in range(5):
            a1=call('ga','a1',31000,'203.0.113.11')
            if a1.get('ok'):break
            time.sleep(.2)
        check('traffic automatically creates context and NAT UDP roundtrip',a1.get('ok') and a1['reply']['peer'][0]==('198.18.0.1' if args.shared_pool else '192.0.2.1'),a1)
        if args.shared and not fixed and args.locator=='port' and not args.transit_offloads:
            check_policy_mac(args.shared_pool)
        if args.shared and not args.shared_pool:
            if args.locator=='port' and not fixed and not args.transit_offloads:
                route=['ip','-n',names['eg'],'route']
                run(*route,'del','default','dev',gateway)
                paused=wait_status(lambda st:st['shared_uplinks'][gateway]['mtu_error'])
                time.sleep(2.1)
                paused=status()
                run(*route,'add','default','via','198.18.0.2','dev',gateway,'onlink')
                check('route loss pauses shared Geneve without isolation',
                      paused['shared_uplinks'][gateway]['mtu_error'] and not paused['disabled_interfaces'],
                      [paused['disabled_interfaces'],paused['shared_uplinks']])
                restored=wait_status(lambda st:not st['shared_uplinks'][gateway]['mtu_error'])
                resumed=call('ga','a1',31000,'203.0.113.11')
                check('same Geneve instance resumes existing session after route recovery',
                      not restored['disabled_interfaces'] and restored['native_pid']==paused['native_pid']
                      and restored['pid']==paused['pid'] and resumed['ok'] and resumed['reply']['peer']==a1['reply']['peer'],resumed)
                peer=['ip','-n',names['rt'],'link','set',tag+'rs']
                run(*peer,'down')
                check('lost transit carrier rejects readiness',
                      ctl('vswitch','status',switch,'--ready',check=False).returncode!=0)
                run(*peer,'up')
                ctl('vswitch','status',switch,'--ready')
                check('existing guest resumes when carrier returns',call('ga','a1',31000,'203.0.113.11')['ok'])
            if not fixed:
                observed=observe('rt','capture',tag+'rg')
                assert call('ga','a1',31000,'203.0.113.11',data='address-probe')['ok']
                packet=observed.communicate(timeout=3)[0].strip()
                for target,want in [('198.18.1.2','yes'),('198.18.1.3','no')]:
                    guest=observe('ga','delivered')
                    wire('rt','replay',packet,target)
                    result=guest.communicate(timeout=2)[0].strip()
                    check('shared '+args.locator+' verifies Slot address '+target,result==want,result)
            run('ip','-n',names['rt'],'addr','add','198.18.1.8/32','dev',tag+'rs')
            run('ip','-n',names['ow'],'route','add','198.18.0.1/32','via','198.18.1.8','dev',transit,'onlink','src','198.18.1.2')
            drift=call('ga','a1',31000,'203.0.113.11')
            diag=ctl('vswitch','status',switch).stdout
            check('fixed next hop isolates and reports affected ports, auto follows the route',
                  drift['ok']!=fixed and (('port 1:' in diag and 'port 2:' in diag and '198.18.1.8' in diag) if fixed else 'uses next hop' not in diag),[drift,diag])
            run('ip','-n',names['ow'],'route','del','198.18.0.1/32')
            check('next hop restoration recovers existing Slot',call('ga','a1',31000,'203.0.113.11')['ok'])
            if fixed:
                host=worker_host()
                run('ip','-n',names['ow'],'route','add','table','241','198.18.0.1/32','via','198.18.1.8','dev',transit,'onlink')
                rule=['iif',host,'from','198.18.1.2/32','lookup','241']
                run('ip','-n',names['ow'],'rule','add',*rule)
                diag=ctl('vswitch','status',switch).stdout
                check('forwarding iif rule changes only the actual fixed next hop',
                      'port 1:' in diag and 'port 2:' in diag and '198.18.1.8' in diag and
                      not call('ga','a1',31000,'203.0.113.11')['ok'],diag)
                run('ip','-n',names['ow'],'rule','del',*rule)
                check('removing iif rule restores the fixed route',
                      'uses next hop' not in ctl('vswitch','status',switch).stdout and
                      call('ga','a1',31000,'203.0.113.11')['ok'])
        a2=call('ga','a2',31001,'203.0.113.11')
        check('second mapping consumes final Pool quota',a2.get('ok'),a2)
        full=call('ga','a3',31002,'203.0.113.11')
        check('per-sandbox Pool quota rejects excess',not full['ok'],full)
        other=call('gb','b1',31000,'203.0.113.11')
        check('other sandbox has independent quota',other.get('ok'),other)
        another=call('ga','y1',31100,'203.0.113.12')
        check('LPM selects independent second Pool',another.get('ok') and another['reply']['peer'][0]=='198.19.0.1',another)
        if args.shared_pool:
            check('shared UDP allocation stays within configured ranges',all(v['reply']['peer'][1] in expected-{51000,51001,6081} for v in [a1,a2,other]))
            tcp=call('gb','tcp',31400,'203.0.113.11',protocol='tcp',response_bytes=16384)
            check('shared TCP returns to original guest',tcp.get('ok'),tcp)
            poolkey=gateway+'/pool'
            details=ready['shared_uplinks'][poolkey]
            check('separate receive and route MTU',details['receive_mtu']>9000 and details['uplink_mtu']==1500,details)
            check('held ping identifiers',details['echo']==256 and not details['echo_error'],details)
            area['pools'][0]['max_connections']=32
            area['dnat'][0]['pool']='primary'
            reload_area(area)
            dnat=call('gb','dnat',31300,'198.18.1.1',port=53)
            check('DNAT restores original tuple',dnat.get('ok') and dnat['peer']==['198.18.1.1',53] and dnat['reply']['peer'][0]=='198.18.0.1',dnat)
            if args.workers==1 and not args.transit_offloads:
                for identifier in (42,4242):
                    backend=observe('out','quote-echo')
                    result=wire('ga','request-echo',identifier)
                    external=int(backend.communicate(timeout=3)[0])
                    check('ICMP 3/4 and 11 quote valid original Echo including chained data '+str(identifier),
                          result=='ok' and 1<=external<=256 and (external==identifier)==(identifier==42),
                          [identifier,external])
            ping=run('ip','netns','exec',names['ga'],'ping','-c','1','-W','1','203.0.113.11',check=False)
            check('Echo uses a separate identifier lease',ping.returncode==0,ping.stdout)
            check('portless mapping accepted',gre('ga')=='ok')
            check('conflicting Slot cannot steal portless reply',gre('gb')=='timeout' and gre('ga')=='ok')
            check('other remote has separate portless key',gre('gb','203.0.113.13')=='ok')
            refused=run('ip','netns','exec',names['ga'],'python3','-c','''import socket
s=socket.socket(type=socket.SOCK_DGRAM)
s.settimeout(1)
s.connect(("203.0.113.11",18081));s.send(b"not listening")
try:s.recv(10)
except ConnectionRefusedError:print("unreachable")''')
            check('ICMP error translates embedded original tuple',refused.stdout.strip()=='unreachable')
            if args.locator=='port' and args.encap=='ether':
                def return_mtu(size,mtu,fragments,session='a1',source=31000):
                    peer=call('ga',session,source,'203.0.113.11')['reply']['peer']
                    if session=='a1':
                        check('established return mapping retained',peer==a1['reply']['peer'],peer)
                    if mtu is not None:
                        raw=run('ip','netns','exec',names['out'],'python3','-c',REPLY,peer[1],size,1)
                        feedback=json.loads(raw.stdout)
                        check('backend receives original UDP quote and return MTU',
                              feedback==[mtu,'203.0.113.11',peer[0],18080,peer[1]],feedback)
                    observer=subprocess.Popen(['ip','netns','exec',names['rt'],'python3','-u','-c',RETURN_WIRE,tag+'rg'],stdout=subprocess.PIPE,text=True)
                    children.append(observer)
                    assert observer.stdout.readline().strip()=='ready'
                    run('ip','netns','exec',names['out'],'python3','-c',REPLY,peer[1],size,0)
                    wire=json.loads(observer.communicate(timeout=3)[0])
                    check('Geneve carries inner fragments within route budget',wire==fragments,wire)
                    # Drain the raw test datagram before the next JSON echo.
                    check('same connection recovers after PMTU feedback',call('ga',session,source,'203.0.113.11')['reply']['peer']==peer)
                return_mtu(1480,1450,[[1444,1494,8192],[56,106,178]])
                worker_route=['198.18.1.2/32','via','198.18.0.2','dev',gateway,'onlink','mtu','lock','1300']
                run('ip','-n',names['eg'],'route','add',*worker_route)
                wait_status(lambda st:st['shared_uplinks'][gateway]['uplink_mtu']==1300)
                reload_config(cfg)
                return_mtu(1400,1250,[[1244,1294,8192],[176,226,153]])
                run('ip','-n',names['eg'],'route','del',worker_route[0])
                wait_status(lambda st:st['shared_uplinks'][gateway]['uplink_mtu']==1500)
                return_mtu(1400,None,[[1400,1450,0]])
                if args.workers==1 and not args.transit_offloads:
                    def link_mtu(value):
                        run('ip','-n',names['eg'],'link','set',gateway,'mtu',value)
                        wait_status(lambda st:st['shared_uplinks'][gateway]['uplink_mtu']==value)
                    link_mtu(1300)
                    reload_config(cfg)
                    # Enter through the same physical uplink before encapsulation.
                    return_mtu(1280,1250,[[1244,1294,8192],[56,106,153]])
                    link_mtu(1500)
                    return_mtu(1400,None,[[1400,1450,0]])
                    return_mtu(1400,None,[[1400,1450,0]],'borrow0',32000)
                    capped=copy.deepcopy(cfg)
                    capped['attachments'][0]['mtu']=1300
                    reload_config(capped)
                    return_mtu(1400,1250,[[1244,1294,8192],[176,226,153]])
                    reload_config(cfg)
                    run('ip','-n',names['eg'],'route','add',*worker_route[:-1],560)
                    wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==560)
                    return_mtu(550,510,[[508,558,8192],[62,112,61]])
                    run('ip','-n',names['eg'],'route','del',worker_route[0])
                    wait_status(lambda st:st['shared_uplinks'][gateway]['uplink_mtu']==1500)
            for kind in (3,11):
                sink=observe('ga','receive-gre',kind)
                wire('out','quote-gre',kind)
                result=sink.communicate(timeout=3)[0].strip()
                check('GRE quoted in ICMP '+str(kind)+' translated with valid checksums',result=='ok',result)
            def probe_mtu(lengths,df=False):
                ns,kind=('gb','icmp') if df else ('rt','fragments')
                observer=subprocess.Popen(['ip','netns','exec',names[ns],'python3','-u','-c',OBSERVE,kind,tag+'rg'],stdout=subprocess.PIPE,text=True)
                children.append(observer)
                assert observer.stdout.readline().strip()=='ready'
                res=call('gb','dnat',31300,'198.18.1.1',port=53,data='M'*1339,df=df)
                observed=json.loads(observer.communicate(timeout=3)[0])
                check('existing DNAT flow uses current path MTU',observed==lengths and res['ok']!=df, [observed,res['ok']])
            probe_mtu([1400])
            route=['203.0.113.11/32','via','198.18.0.2','dev',gateway,'onlink','mtu','1300']
            run('ip','-n',names['eg'],'route','add',*route)
            wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1300)
            probe_mtu([1300,120])
            probe_mtu([1300,'10.7.0.2','198.18.1.1',31300,53],True)
            run('ip','-n',names['eg'],'route','del',route[0])
            wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1500)
            probe_mtu([1400])
            if args.locator=='port' and args.workers==1 and not args.transit_offloads:
                # Learn a destination exception from a real forwarding hop.
                run('ip','netns','exec',names['eg'],'sysctl','-qw','net.ipv4.route.mtu_expires=12')
                run('ip','-n',names['rt'],'link','set',tag+'x0','mtu','1300')
                learned=run('ip','netns','exec',names['eg'],'ping','-c','1','-W','1','-M','do','-s','1372','203.0.113.11',check=False)
                run('ip','-n',names['rt'],'link','set',tag+'x0','mtu','1500')
                cached=run('ip','-n',names['eg'],'route','get','203.0.113.11').stdout
                check('kernel learned a smaller destination MTU','mtu 1300' in cached,[learned.stdout,cached])
                baseline=status()['shared_uplinks'][poolkey]['mtu_egress_drops']
                sample=call('gb','dnat',31300,'198.18.1.1',port=53,data='M'*1339)
                state=wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1300)['shared_uplinks'][poolkey]
                check('destination MTU rejection is counted independently',not sample['ok'] and state['mtu_egress_drops']>baseline and state['reload_egress_drops']==0,state)
                # A miss is not confirmation that this path can carry a
                # full datagram. Preserve the cached exception while the
                # destination is unreachable and recover before new traffic.
                policy=['ip','-n',names['eg'],'rule']
                target=['priority','42','to','203.0.113.11/32','unreachable']
                run(*policy,'add',*target)
                wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1500)
                run(*policy,'del',*target)
                cached=run('ip','-n',names['eg'],'route','get','203.0.113.11').stdout
                check('kernel exception survives temporary policy miss','mtu 1300' in cached,cached)
                resumed=wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1300,timeout=4)['shared_uplinks'][poolkey]
                check('destination exception restored before new traffic',resumed['mtu_egress_drops']==state['mtu_egress_drops'],resumed)
                # A temporary ceiling from another policy table must not
                # evict the destination exception before it expires.
                other_path=['table','241','203.0.113.99/32','via','198.18.0.2','dev',gateway,'onlink','mtu',1200]
                run('ip','-n',names['eg'],'route','add',*other_path)
                wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1200)
                run('ip','-n',names['eg'],'route','del',*other_path[:3])
                restored=wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']!=1200)['shared_uplinks'][poolkey]
                cached=run('ip','-n',names['eg'],'route','get','203.0.113.11').stdout
                check('removing unrelated lower MTU retains destination exception',
                      'mtu 1300' in cached and restored['uplink_mtu']==1300,[cached,restored])
                probe_mtu([1300,120])
                probe_mtu([1300,'10.7.0.2','198.18.1.1',31300,53],True)
                expired=wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1500)['shared_uplinks'][poolkey]
                check('no second drop before PMTU expiry',expired['mtu_egress_drops']==state['mtu_egress_drops'],expired)
                probe_mtu([1400])
                run('ip','netns','exec',names['eg'],'sysctl','-qw','net.ipv4.nexthop_compat_mode=0')
                ip=['ip','-n',names['eg']]
                run(*ip,'nexthop','add','id','21','via','198.18.0.2','dev',gateway,'onlink')
                run(*ip,'nexthop','add','id','22','group','21')
                for ident in (21,22):
                    run(*ip,'route','add',route[0],'nhid',ident,'mtu',1300)
                    state=wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1300)
                    check('nexthop object bounds path before traffic '+str(ident),state['shared_uplinks'][gateway]['uplink_mtu']==1300)
                    probe_mtu([1300,120])
                    probe_mtu([1300,'10.7.0.2','198.18.1.1',31300,53],True)
                    run(*ip,'route','del',route[0])
                    wait_status(lambda st:st['shared_uplinks'][poolkey]['uplink_mtu']==1500)
                    probe_mtu([1400])
                for ident in (22,21):run(*ip,'nexthop','del','id',ident)
            held={v['reply']['peer'][1] for v in (a1,a2,other,dnat)}
            for number in range(8-len(held)):
                ok=call('ga','borrow'+str(number),32000+number,'203.0.113.11')
                check('borrow unused shard',ok['ok'] and ok['reply']['peer'][1] not in held,ok)
                held.add(ok['reply']['peer'][1])
            check('exhaustion preserves all owners',not call('ga','excess',32030,'203.0.113.11')['ok'] and call('gb','b1',31000,'203.0.113.11')['reply']['peer']==other['reply']['peer'])
            old=a1['reply']['peer'][1]
            narrowed=copy.deepcopy(cfg)
            narrowed['interfaces'][0]['snat_ports']=[min(held-{old})]
            recorder=observe_private()
            private_packet(old,52108,'first')
            state=reload_config(narrowed)
            private_packet(old,52108,'tail')
            seen=packets(recorder)
            check('same draining lease permits remaining fragments',sorted(seen)==[[52108,3],[52108,8192]],seen)
            check('removed ports kept until last reference',state['shared_uplinks'][poolkey]['draining']>=7 and call('ga','a1',31000,'203.0.113.11')['reply']['peer']==a1['reply']['peer'],state['shared_uplinks'][poolkey])
            if args.locator=='port':
                transfer=copy.deepcopy(narrowed)
                transfer['attachments'][0]['geneve_ports']=['51000-51001',old]
                write_json(cfgfile,transfer)
                service.send_signal(signal.SIGHUP)
                failure=wait_status(lambda st:bool(st['reload_error']))
                check('Geneve cannot take draining port',str(old) in failure['reload_error'] and call('ga','a1',31000,'203.0.113.11')['ok'],failure['reload_error'])
                reload_config(narrowed)
            # The last Pool can move to an already admitted interface.
            # Existing flows retain the original exit until policy revokes them.
            moved=copy.deepcopy(area)
            moved['pools'][0].update(moved['pools'][1],name='primary',max_connections=32)
            state=reload_area(moved)['shared_uplinks'][poolkey]
            check('no new allocations on draining uplink',state['udp']==state['tcp']==0 and state['draining']>0,state)
            keep=call('ga','a1',31000,'203.0.113.11')
            check('last Pool move preserves original UDP exit',keep.get('ok') and keep['reply']['peer']==a1['reply']['peer'],keep)
            check('last Pool move preserves original GRE exit',gre('ga')=='ok')
            fresh=call('gb','moved',32300,'203.0.113.11')
            check('new flows use replacement exit',fresh.get('ok') and fresh['reply']['peer'][0]=='198.19.0.1',fresh)
            revoke=copy.deepcopy(moved)
            revoke['acl']=[{'action':'deny'}]
            reload_area(revoke)
            wait_status(lambda st:st['shared_uplinks'][poolkey]['draining']==0)
            check('revocation drains old sessions',not call('ga','a1',31000,'203.0.113.11')['ok'])
            if args.locator=='port':
                reload_config(transfer)
                check('drained port now available to Geneve',status()['shared_uplinks'][gateway]['geneve_port_count']==3)
            # A dual-role interface retains the idle Pool role across a cold
            # start while its SNAT declaration is still present.
            if args.locator=='port' and not args.transit_offloads:
                service.terminate();service.wait(timeout=5)
                service=spawn(['ip','netns','exec',names['eg'],args.ctl,'egress','serve','--config',str(cfgfile)],'gateway-dual-role.log')
                idle=wait_status(lambda st:st['configuration_generation']==1)['shared_uplinks']
                check('dual-role restart retains an idle Pool',poolkey in idle and idle[poolkey]['udp']==idle[poolkey]['tcp']==idle[poolkey]['draining']==0,idle)
            reload_area(area)
            check('portless retry succeeds after release',gre('gb')=='ok')
            # A portless mapping still needs a live UDP anchor for ownership.
            state=reload_area(moved)['shared_uplinks'][poolkey]
            check('GRE-only drain keeps exactly one UDP anchor',state['draining']==2 and gre('gb')=='ok',state)
            reload_area(area)
            check('reactivating the shared exit preserves GRE',gre('gb')=='ok')
            # Preserve the unrelated second Pool when removing the first.
            extra=copy.deepcopy(area)
            extra['pools']=extra['pools'][1:]
            extra['dnat']=[]
            extra['routes']=extra['routes'][1:]
            reload_area(extra)
            check('deleting Pool removes its return path only',gre('gb')=='timeout' and call('ga','y1',31100,'203.0.113.12')['ok'])
            reload_area(area)
            check('restored Pool creates a fresh mapping',call('ga','a1',31000,'203.0.113.11')['ok'])
            # Keep the netns and TC hooks alive across a forced controller exit.
            service.kill();service.wait(timeout=5)
            owned=min(held-{old})
            program='''import socket,sys
port=int(sys.argv[1])
tcp=socket.socket();tcp.bind(("198.18.0.1",port));tcp.listen(1);tcp.settimeout(3)
udp=socket.socket(type=socket.SOCK_DGRAM)
udp.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,sys.argv[2].encode())
udp.bind(("198.18.0.1",port))
udp.setsockopt(socket.IPPROTO_IP,10,0) # router fragments the reply downstream
udp.settimeout(2)
print("ready",flush=True)
data,peer=udp.recvfrom(10000)
udp.sendto(data,peer)
with tcp.accept()[0] as c:
 c.settimeout(2)
 assert c.recv(4,socket.MSG_WAITALL)==b"ping"
 c.sendall(b"pong")
 assert c.recv(1)==b""
print(len(data))'''
            app=subprocess.Popen(['ip','netns','exec',names['eg'],'python3','-u','-c',program,str(owned),gateway],stdout=subprocess.PIPE,text=True)
            children.append(app)
            assert app.stdout.readline().strip()=='ready'
            run('ip','netns','exec',names['out'],'python3','-c','''import socket,sys
s=socket.socket(type=socket.SOCK_DGRAM);s.settimeout(2)
s.setsockopt(socket.IPPROTO_IP,10,0)
s.sendto(b'x'*4000,('198.18.0.1',int(sys.argv[1])))
assert s.recv(10000)==b'x'*4000
with socket.create_connection(('198.18.0.1',int(sys.argv[1])),2) as c:
 c.sendall(b'ping')
 assert c.recv(4,socket.MSG_WAITALL)==b"pong"''',owned)
            check('application can reuse TCP and fragmented UDP bidirectionally after kill',app.communicate(timeout=3)[0].strip()=='4000')
            write_json(cfgfile,cfg)
            service=spawn(['ip','netns','exec',names['eg'],args.ctl,'egress','serve','--config',str(cfgfile)],'gateway-restart.log')
            wait_status(lambda st:st['configuration_generation']==1)
            check('fresh Pool recovers after kill',call('ga','a1',31000,'203.0.113.11')['ok'])
            if args.workers==1 and not args.transit_offloads:
                for role,field in [('Reinject','Tap'),('AfterPacket','Private'),('TapDown','Tap'),
                                   ('PrivateDown','Private'),('HostDown','Host'),('HostMTU','Host')]:
                    healthy=call('ga','y1',31100,'203.0.113.12')
                    assert healthy['ok']
                    bindings=json.loads((runtime_dir/'shared.json').read_text())
                    pool=next(b for b in bindings if b['Pool'])
                    dev=pool[field]['Name']
                    ingress=['tc','filter','show','dev',dev,'ingress']
                    rules=run('ip','netns','exec',names['eg'],*ingress).stdout
                    program=pool[{'Tap':'Reinject','Private':'AfterPacket','Host':'Outbound'}[field]]
                    assert 'id '+str(program)+' ' in rules, rules
                    if role in ('TapDown','PrivateDown','HostDown','HostMTU'):
                        change=['mtu','1300'] if role=='HostMTU' else ['down']
                        run('ip','-n',names['eg'],'link','set',dev,*change)
                        assert 'id '+str(program)+' ' in run('ip','netns','exec',names['eg'],*ingress).stdout
                    else:
                        run('ip','netns','exec',names['eg'],'tc','filter','del','dev',dev,'ingress','pref','1','protocol','ip','handle',str(program),'bpf')
                    bad=wait_status(lambda st:pool['Private']['Name'] in st['disabled_interfaces'])
                    continuing=call('ga','y1',31100,'203.0.113.12')
                    check('loss of '+role+' isolates only the Pool',
                          len(bad['disabled_interfaces'])==1 and not call('ga','a1',31000,'203.0.113.11')['ok']
                          and service.poll() is None and continuing['ok']
                          and continuing['reply']['peer']==healthy['reply']['peer'],[bad,continuing])
                    receiver=observe('eg','receive-fragment',gateway,46000)
                    for part in (0,1):
                        wire('rt','send-fragment',46000,52005,part)
                    check('main interface delivery survives missing '+role,receiver.communicate(timeout=3)[0].strip()=='yes')
                    service.terminate()
                    service.wait(timeout=5)
                    service=spawn(['ip','netns','exec',names['eg'],args.ctl,'egress','serve','--config',str(cfgfile)],'gateway-'+role+'.log')
                    wait_status(lambda st:st['configuration_generation']==1)
                    check('fresh admission restores '+role,call('ga','a1',31000,'203.0.113.11')['ok'])
            run('ip','-n',names['eg'],'addr','add','198.18.0.4/32','dev',gateway)
            wait_status(lambda st:len(st['disabled_interfaces'])==2)
            run('ip','-n',names['eg'],'addr','del','198.18.0.4/32','dev',gateway)
            check('address drift isolates both borrowed roles pending restart',not call('ga','a1',31000,'203.0.113.11')['ok'] and service.poll() is None)
            service.terminate();service.wait(timeout=5)
            (output/'result.json').write_text(json.dumps({'pass':True,'checks':len(checks),'shared_pool':True}))
            return
        if args.shared and args.locator=='port':
            scoped=copy.deepcopy(cfg)
            first=scoped['attachments'][0]
            first['geneve_ports']=51000
            scoped['attachments'].append(dict(first,name='second',peer='198.18.1.3',geneve_ports=51001))
            reload_config(scoped)
            check('different source cannot grant port to worker',not call('gb','b1',31000,'203.0.113.11')['ok'])
            check('unaffected mapping survives port narrowing',call('ga','a1',31000,'203.0.113.11')['reply']['peer']==a1['reply']['peer'])
            narrow=copy.deepcopy(scoped)
            narrow['attachments'].pop()
            reload_config(narrow)
            run('ip','netns','exec',names['eg'],'python3','-c',"import socket;s=socket.socket(2,2);s.bind(('198.18.0.1',51001))")
            check('retired Geneve port returned to Linux',True)
            scoped['attachments'][1]['peer']='198.18.1.2'
            reload_config(scoped)
            check('overlapping prefixes grant their union',call('gb','b1',31000,'203.0.113.11')['ok'] and call('ga','a1',31000,'203.0.113.11')['ok'])
            reload_config(cfg)
        run('ip','-n',names['out'],'link','set',tag+'b0','down')
        check('failed Pool does not fall back',not call('ga','a1',31000,'203.0.113.11')['ok'])
        check('independent Pool survives other exit failure',call('ga','y1',31100,'203.0.113.12')['ok'])
        state=wait_status(lambda st: any(i['interface']==tag+'x0' and not i['carrier'] for i in st['interfaces']))
        check('diagnostics distinguish exit carrier failure',True,state)
        run('ip','-n',names['out'],'link','set',tag+'b0','up')
        denied=call('gb','deny',31200,'203.0.112.11')
        check('explicit final deny ACL',not denied['ok'],denied)
        dnat=call('gb','dnat',31300,'198.18.1.1',port=53)
        check('DNAT fixes Pool and restores original tuple',dnat.get('ok') and dnat['peer']==['198.18.1.1',53] and dnat['reply']['peer'][0]=='198.19.0.1',dnat)
        tcp=call('gb','tcp',31400,'203.0.113.11',protocol='tcp',response_bytes=1<<20)
        check('native TCP large return with default backend offloads',tcp.get('ok') and tcp['reply'].get('bulk_bytes')==1<<20,tcp)
        wait_status(lambda st: 'GSO packets segmented' in st['native_errors'])
        check('large return exercises native GSO segmentation',True)
        before=status();(output/'status-before.json').write_text(json.dumps(before,indent=2))
        lower=copy.deepcopy(area);lower['pools'][0]['max_connections']=1
        reload_area(lower)
        kept=call('ga','a1',31000,'203.0.113.11',data='still-authorized')
        check('lowering quota preserves established mapping',kept.get('ok') and kept['reply']['peer']==a1['reply']['peer'],kept)
        invalid=copy.deepcopy(lower);invalid['routes'][0]['pool']='missing'
        failure=reload_area(invalid,ok=False)
        check('invalid file reload is rejected',bool(failure['reload_error']),failure['reload_error'])
        after_failure=call('ga','a1',31000,'203.0.113.11')
        check('failed update retains prior policy',after_failure.get('ok'),after_failure)
        revoke=copy.deepcopy(lower);revoke['acl'].insert(0,{'destination':'203.0.113.11/32','protocol':'any','action':'deny'})
        reload_area(revoke)
        revoked=call('ga','a1',31000,'203.0.113.11')
        check('ACL revocation terminates existing mapping',not revoked['ok'],revoked)
        unaffected=call('ga','y1',31100,'203.0.113.12')
        check('unaffected Pool connection survives update',unaffected.get('ok'),unaffected)
        if args.shared: service.kill()
        else: service.terminate()
        service.wait(timeout=5)
        check('stopped Egress has no uncontrolled fallback',not call('ga','y1',31100,'203.0.113.12')['ok'])
        gateway_exec=['ip','netns','exec',names['eg']] if args.remote else ['nsenter','--net=/run/netns/'+names['eg']]
        if not args.remote and args.locator=='port' and args.encap=='ether':
            # Both files agree, but the actual sender still has its first address.
            edited=copy.deepcopy(cfg)
            edited['attachments'][0]['peer']=['198.18.0.3']
            write_json(output/'edited.json',edited)
            write_json(output/'new-switch.json',dict(swcfg,transit_dev_addr='198.18.0.3/24:198.18.0.1'))
            changed=run(*gateway_exec,args.ctl,'egress','serve','--config',output/'edited.json',
                        '--local-link',link_file,'--switch-config',output/'new-switch.json',check=False,timeout=5)
            check('matching files cannot replace the retained sender',changed.returncode!=0 and
                  'retained transit address' in changed.stderr,changed.stderr)
        receiver=[] if args.remote else ['--local-link',str(link_file),'--switch-config',str(swfile)]
        service=spawn([*gateway_exec,args.ctl,'egress','serve','--config',str(cfgfile),*receiver],'gateway-restart.log')
        wait_status(lambda st: st['configuration_generation']==1)
        check('file ACL revocation survives restart',not call('ga','a1',31000,'203.0.113.11')['ok'])
        check('first packet after restart automatically restores forwarding',call('ga','y1',31100,'203.0.113.12')['ok'])
        if not args.remote:
            # A managed pair has exactly one direct return neighbor. A bad
            # reload must preserve the old mapping and admit a fresh flow.
            original=call('ga','y1',31100,'203.0.113.12')
            wrong=copy.deepcopy(cfg)
            wrong['attachments'][0]['next_hop']='198.18.0.3'
            generation=status()['configuration_generation']
            write_json(cfgfile,wrong)
            service.send_signal(signal.SIGHUP)
            bad_hop=wait_status(lambda st:bool(st['reload_error']) or st['configuration_generation']!=generation)
            kept=call('ga','y1',31100,'203.0.113.12')
            fresh=call('gb','after-bad-hop',31491,'203.0.113.12')
            check('invalid local return hop preserves existing and new traffic',
                  bad_hop['configuration_generation']==generation and 'attachment' in bad_hop['reload_error']
                  and kept.get('ok') and kept['reply']['peer']==original['reply']['peer'] and fresh.get('ok'),bad_hop.get('reload_error'))
            reload_config(cfg)
            empty_receiver=dict(cfg,attachments=[])
            generation=status()['configuration_generation']
            write_json(cfgfile,empty_receiver)
            service.send_signal(signal.SIGHUP)
            rejected=wait_status(lambda st:bool(st['reload_error']) or st['configuration_generation']!=generation)
            check('local receiver rejects last attachment removal and preserves traffic',
                  rejected['configuration_generation']==generation and 'attachment' in rejected['reload_error']
                  and call('ga','y1',31100,'203.0.113.12')['ok'],rejected.get('reload_error'))
            extra=dict(cfg['attachments'][0],name='extra',peer=['198.18.0.3'])
            reload_config(dict(cfg,attachments=cfg['attachments']+[extra]))
            check('local receiver accepts partial removal',not reload_config(cfg)['reload_error']
                  and call('ga','y1',31100,'203.0.113.12')['ok'])
        elif dedicated_gre:
            check('independent gateway can remove last attachment',not reload_config(dict(cfg,attachments=[]))['reload_error'])
            reload_config(cfg)
        cfg['timeouts']={'udp':2,'icmp':2,'tcp_transitory':2,'tcp_established':2}
        cfg['context_idle_seconds']=1
        reload_config(cfg)
        empty=wait_status(lambda st: st['contexts']==0 and st['connections']==0,timeout=20)
        check('protocol timeout automatically reclaims NAT and contexts',empty['reclaimed']>0,empty)
        check('traffic recreates an idle context without registration',call('ga','y1',31100,'203.0.113.12')['ok'])
        if dedicated_gre:
            reload_area(area)
            check('dedicated portless collision preserves first owner',gre('ga')=='ok' and gre('gb')=='timeout' and gre('ga')=='ok')
            area['pools'][0]['addresses'].append('192.0.2.3')
            reload_area(area)
            check('dedicated collision can use another address of this Pool',gre('gb')=='ok' and gre('ga')=='ok')
        if dedicated_gre:
            migrate_standalone_exit()
        if not args.remote and not args.legacy and args.locator=='port' and args.encap=='ether':
            # Keep a less specific DNAT behind the healthy first match.
            # Reordering these entries introduces no new rule.
            shadow=copy.deepcopy(area)
            shadow['dnat'].append(dict(area['dnat'][0],destination='198.18.1.0/24',pool='primary'))
            live=reload_area(shadow)
            lease=live.get('local_receiver_lease',{})
            check('static sender confirmed by running Gateway',
                  lease.get('address')=='198.18.0.2/24' and lease.get('next_hop')=='198.18.0.1'
                  and not lease.get('error'),lease)
            # Restoring the Linux MTU does not undo a permanent VPP disable.
            failed=tag+'x0'
            run('ip','-n',names['eg'],'link','set',failed,'mtu','1400')
            paused=wait_status(lambda st: st['disabled_interfaces'].get(failed))
            run('ip','-n',names['eg'],'link','set',failed,'mtu','1500','up')
            for action in ('withdraw route','reorder DNAT'):
                blocked=copy.deepcopy(shadow)
                if action=='withdraw route':blocked['routes']=blocked['routes'][:1]
                else:blocked['dnat'].reverse()
                generation=paused['configuration_generation']
                write_json(areafile,blocked)
                service.send_signal(signal.SIGHUP)
                rejected=wait_status(lambda st:st['reload_error'] or st['configuration_generation']!=generation)
                check('disabled exit rejects '+action,
                      rejected['configuration_generation']==generation and failed in rejected['reload_error']
                      and 'primary' in rejected['reload_error'] and call('ga','y1',31100,'203.0.113.12')['ok'],
                      rejected['reload_error'])
                paused=reload_area(shadow)
            # Each route boundary also matches the entire port set.
            # Rejection must leave both the old generation and traffic intact.
            blocked=copy.deepcopy(shadow)
            blocked['acl'].insert(0,dict(action='deny',protocol='tcp',ports=list(range(1,193,2))))
            blocked['routes'].extend(dict(destination=f'203.0.114.{n}/32',pool='secondary')
                                     for n in range(0,192,2))
            generation=paused['configuration_generation']
            write_json(areafile,blocked)
            service.send_signal(signal.SIGHUP)
            rejected=wait_status(lambda st: st['reload_error'] or st['configuration_generation']!=generation)
            check('disabled exit limits comparison before commit',
                  rejected['configuration_generation']==generation and 'comparison limit' in rejected['reload_error']
                  and call('ga','y1',31100,'203.0.113.12')['ok'],rejected['reload_error'])
            paused=reload_area(shadow)
            blocked=copy.deepcopy(area)
            blocked['pools'][1].update(blocked['pools'][0],name='secondary')
            write_json(areafile,blocked)
            service.send_signal(signal.SIGHUP)
            generation=paused['configuration_generation']
            rejected=wait_status(lambda st: st['reload_error'] or st['configuration_generation']!=generation)
            check('disabled exit refuses new Pool even after Linux MTU recovery',
                  rejected['configuration_generation']==generation and 'secondary' in rejected['reload_error']
                  and failed in rejected['reload_error'] and call('ga','y1',31100,'203.0.113.12')['ok'],
                  rejected['reload_error'])
            unrelated=copy.deepcopy(area)
            unrelated['pools'][1]['max_connections']=8
            kept=reload_area(unrelated)
            check('unrelated healthy Pool can still reload',kept['disabled_interfaces'].get(failed)
                  and not kept['reload_error'] and kept['native_pid']==paused['native_pid'])
            moved=copy.deepcopy(unrelated)
            moved['pools'][0].update(moved['pools'][1],name='primary')
            evacuated=reload_area(moved)
            fresh=call('ga','moved',31991,'203.0.113.11')
            check('new traffic leaves through healthy Pool after evacuation',
                  evacuated['disabled_interfaces'].get(failed) and not evacuated['reload_error']
                  and fresh.get('ok') and fresh['reply']['peer'][0]=='198.19.0.1',fresh)
            write_json(areafile,area)
        busy=stop_switch(check=False)
        check('normal stop refuses active sandboxes',busy.returncode!=0)
        for who,port in [('ga',1),('gb',2)]:ctl('vswitch','detach',switch,'--port='+str(port),'--from-netns='+names[who])
        if not args.remote and args.locator=='port' and args.encap=='ether':
            service.terminate()
            service.wait(timeout=5)
            if not args.legacy:
                # Restore the dedicated link before the controlled restart.
                run('ip','-n',names['eg'],'link','set',tag+'x0','up')
            def retained_pair():
                pins=Path('/sys/fs/bpf')/switch
                return (sorted((p.name,p.stat().st_ino) for p in pins.iterdir()),
                        ctl('vswitch','show','slots',switch).stdout,
                        [json.loads(run('ip','-n',ns,'-j','link','show',dev).stdout)[0]['ifindex']
                         for ns,dev in [(names['sw'],transit),(names['eg'],gateway)]])
            before=retained_pair()
            for candidate,reason in [(dict(swcfg,num_ports=128,geneve_port_base=65409),'65535'),
                                     (dict(swcfg,port_netns=''),'port netns'),
                                     (dict(swcfg,port_netns=tag+'absent'),'required external network namespace'),
                                     (dict(swcfg,mgmt_extracts=[tag+'absent:mg0:192.0.2.10/32']),'required external network namespace'),
                                     (dict(swcfg,mgmt_extracts=[':lo:192.0.2.10/32']),'management device'),
                                     (dict(swcfg,mgmt_extracts=[':mgmt-12345678901:192.0.2.10/32']),'management device'),
                                     (dict(swcfg,mgmt_extracts=[':mg0:169.254.169.254'],
                                           mgmt_services=[f'169.254.169.254:{10000+i}:192.0.2.1:{20000+i}'
                                                          for i in range(97)]),'metadata too large'),
                                     (dict(swcfg,mgmt_extracts=[':'+transit+':192.0.2.10/32']),'management device'),
                                     (dict(swcfg,mgmt_extracts=[names['sw']+':'+switch+'-dummy:192.0.2.10/32']),'management device'),
                                     (dict(swcfg,mgmt_extracts=[names['sw']+':'+switch+'-m0:192.0.2.10/32']),'management device'),
                                     (dict(swcfg,mgmt_extracts=[names['sw']+':'+switch+'-n1:192.0.2.10/32']),'management device'),
                                     (dict(swcfg,mgmt_extracts=[names['pn']+':'+switch+'-p2:192.0.2.10/32']),'management device'),
                                     (dict(swcfg,mgmt_extracts=[names['eg']+':'+gateway+':192.0.2.10/32']),'management device')]:
                write_json(output/'bad-switch.json',candidate)
                bad=ctl('egress','link','repair','--config',link_file,'--switch-config',output/'bad-switch.json',
                        '--mode=veth',check=False)
                check('invalid repair preserves pins slots and both devices '+reason,
                      bad.returncode!=0 and reason in bad.stderr and retained_pair()==before,bad.stderr)
            service=spawn([*gateway_exec,args.ctl,'egress','serve','--config',str(cfgfile),*receiver],
                          'gateway-preserved.log')
            wait_status(lambda st: st['configuration_generation']==1)
            owner=['ip','-n',names['ow'],'link']
            run(*owner,'add',transit,'type','dummy')
            blocked=stop_switch(check=False)
            check('occupied return name leaves managed Transit and switch intact',
                  blocked.returncode!=0 and (Path('/sys/fs/bpf')/switch/'metadata').exists()
                  and run('ip','-n',names['sw'],'link','show',transit,check=False).returncode==0,
                  blocked.stderr)
            run(*owner,'del',transit)
        stop_switch()
        state=switch_state()
        check('stop returns original pair to stable owner',state['pair_valid'] and state['switch_endpoint']==names['ow'],state)
        start_switch();stop_switch()
        check('same attachment supports second Start Stop cycle',switch_state()['pair_valid'])
        check_static_native('traffic')
        if args.remote:
            service.terminate();service.wait(timeout=5)
            check('remote shutdown preserves external transit and Pool interfaces',all(run('ip','-n',ns,'link','show',dev,check=False).returncode==0 for ns,dev in [(names['ow'],transit),(names['eg'],gateway),(names['eg'],tag+'x0'),(names['rt'],tag+'rg')]))
            (output/'result.json').write_text(json.dumps({'pass':True,'checks':len(checks),'uname':list(os.uname()),'locator':args.locator,'encap':args.encap,'workers':args.workers,'remote':True},indent=2))
            return
        start_switch()
        clients['ga'].terminate();clients['ga'].wait(timeout=3)
        attach('ga',1,3 if bits else 0)
        old_index=json.loads(run('ip','-n',names['eg'],'-j','link','show',gateway).stdout)[0]['ifindex']
        run('ip','-n',names['eg'],'link','del',gateway)
        wait_status(lambda st: any(i['interface']==gateway and 'error' in i for i in st['interfaces']))
        check('single lost interface does not stop unrelated dataplane paths',service.poll() is None)
        wait_status(lambda st: st['disabled_interfaces'].get(gateway))
        run('ip','-n',names['eg'],'link','add',gateway,'type','dummy')
        run('ip','-n',names['eg'],'link','set',gateway,'mtu','9000','up')
        observed=wait_status(lambda st: any(i['interface']==gateway and i.get('up') for i in st['interfaces']) and st['disabled_interfaces'].get(gateway))
        check('same-name replacement remains disabled despite administrative UP',True,observed['disabled_interfaces'])
        run('ip','-n',names['eg'],'link','del',gateway)
        service.terminate();service.wait(timeout=5)
        check('damaged pair is not silently adopted',ctl('egress','link','prepare','--config',link_file,check=False).returncode!=0)
        check('repair refuses active sandbox before replacing pair',ctl('egress','link','repair','--config',link_file,'--switch-config',swfile,'--mode=veth',check=False).returncode!=0)
        ctl('vswitch','detach',switch,'--port=1','--from-netns='+names['ga'])
        ctl('egress','link','repair','--config',link_file,'--switch-config',swfile,'--mode=veth')
        new_index=json.loads(run('ip','-n',names['eg'],'-j','link','show',gateway).stdout)[0]['ifindex']
        check('drained repair recreates pair and switch identity',new_index!=old_index)
        service=spawn(['ip','netns','exec',names['eg'],args.ctl,'egress','serve','--config',str(cfgfile)],'gateway-repair.log')
        wait_status(lambda st: st['configuration_generation']==1)
        clients['ga'].terminate();clients['ga'].wait(timeout=3)
        attach('ga',1,4 if bits else 0)
        check('reattachment after repair restores real return path',call('ga','repaired',31500,'203.0.113.12')['ok'])
        check_static_native('repair')
        ctl('vswitch','detach',switch,'--port=1','--from-netns='+names['ga'])
        stop_switch()
        if args.locator=='port' and args.encap=='ether' and not args.legacy:
            # A stopped native process remains alive but cannot answer the
            # supervisor's periodic diagnostics. A poisoned stream must make
            # the supervisor fail and reap that child for service recovery.
            native_pid=status()['native_pid']
            os.kill(native_pid,signal.SIGSTOP)
            service.wait(timeout=40)
            check('diagnostic stream timeout terminates the supervisor',service.returncode!=0)
            check('failed supervisor reaps the unresponsive native process',not Path('/proc',str(native_pid)).exists())
        else:
            service.terminate();service.wait(timeout=5)
        check('uninstall preserves Pool-owned interfaces',ctl('egress','link','uninstall','--config',link_file,check=False).returncode!=0 and run('ip','-n',names['eg'],'link','show',tag+'x0',check=False).returncode==0)
        for n in [0,1]:run('ip','-n',names['eg'],'link','del',tag+'x'+str(n))
        ctl('egress','link','uninstall','--config',link_file)
        check('safe uninstall removes owned pair and namespaces',run('ip','netns','list').stdout.find(names['eg']+' ')==-1)
        (output/'result.json').write_text(json.dumps({'pass':True,'checks':len(checks),'uname':list(os.uname()),'locator':args.locator,'encap':args.encap,'workers':args.workers,'legacy':args.legacy},indent=2))
    except Exception:
        for command in [['vswitch','show','slots',switch],['vswitch','stats',switch]]:
            diagnostic=ctl(*command,check=False)
            (output/('-'.join(command[:-1])+'.json')).write_text(diagnostic.stdout+diagnostic.stderr)
        (output/'result.json').write_text(json.dumps({'pass':False,'checks':checks,'error':traceback.format_exc()},indent=2))
        raise
    finally:
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=4)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        ctl('vswitch','stop',switch,'--force',check=False)
        for name in names.values():run('ip','netns','del',name,check=False)
        for f in files:f.close()
        (output/'commands.json').write_text(json.dumps(commands,indent=2))

if __name__=='__main__':main()
