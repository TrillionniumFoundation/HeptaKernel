#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native HIA TCP6 timeout state and bytes against independent oracles."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import re
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_tcp6_support as tcp
import net_tcp6_retransmit_support as ref
import test_net_tcp6 as owner_test
from net_ipv6_support import ROOT, CORE_SHA, BAD, sha, run, compile_subject, bind_text
SOURCE = ROOT / 'src/net_tcp6_retransmit.hepta'


def load(compiler, source, out):
    subject = compile_subject(compiler, source, out / 'timer', {'f0': 'tcp6_retransmit'})
    shared = out / 'timer.so'
    run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', shared, subject['path']])
    binding = bind_text(shared, [subject], out)
    lib = C.CDLL(str(shared)); fn = lib.tcp6_retransmit
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3; fn.restype = C.c_uint32
    return fn, dict(native_text=binding, shared_sha256=sha(shared.read_bytes()))


class Checker:
    def __init__(self, fn):
        self.fn = fn
        self.counts = dict(calls=0, retransmissions=0, refused=0, quiet=0)
    def call(self, owner, timer, capacity=tcp.OUTPUT_BYTES):
        wanted, wire, after = ref.model(owner, timer, capacity)
        guard = bytes([0x96]) * 32
        original = (guard + owner + guard, guard + bytes([0xa5]) * capacity + guard, guard + timer + guard)
        a, b, c = (C.create_string_buffer(x) for x in original)
        result = self.fn(C.addressof(a)+32, len(owner), C.addressof(b)+32, capacity, C.addressof(c)+32, len(timer))
        assert result == wanted, ('status', result, wanted, owner.hex(), timer.hex())
        assert a.raw[:-1] == original[0], 'read-only TCP owner changed'
        assert b.raw[:-1] == guard + wire + bytes([0xa5]) * (capacity-len(wire)) + guard, 'retransmission bytes or output bounds'
        assert c.raw[:-1] == guard + after + guard, ('timer state or bounds', [(i,x,y) for i,(x,y) in enumerate(zip(c.raw[32:],after)) if x!=y])
        self.counts['calls'] += 1
        self.counts['refused' if result == BAD else 'retransmissions' if result else 'quiet'] += 1
        return result, wire, after


class Peer:
    def __init__(self, check, native_owner, iss=0xffffffff, irs=0xfffffff0, mss=512):
        self.check = check; self.native_owner = owner_test.Checker(native_owner)
        self.owner = tcp.fresh(iss); self.timer = bytes(ref.TIMER_BYTES)
        self.incoming(b'')
        self.tick(ref.POLL, 0)
        self.syn = tcp.packet(seq=irs, flags=2, options=struct.pack('!BBH',2,4,mss))
        self.incoming(self.syn)
        self.tick(ref.POLL, 0)  # Preparing a SYN-ACK is not transmit completion.
        assert self.tick(ref.TX_DONE, 0)[0] == BAD
        self.tick(ref.ACK_SYNC, 0)  # Native owner issues the first submission ticket.
    def incoming(self, frame):
        result, wire, self.owner = self.native_owner.call(frame, self.owner)
        return result, wire
    def send(self, data=b'', flags=16, ack=None, window=4096):
        return self.incoming(tcp.packet(seq=tcp.get(self.owner,20), ack=tcp.get(self.owner,16) if ack is None else ack,
                                       data=data,flags=flags,window=window))
    def tick(self, op, epoch, completion=None):
        result, wire, self.timer = self.check.call(self.owner, ref.command(self.timer,op,epoch,completion))
        return result, wire
    def establish(self):
        self.tick(ref.TX_DONE, 10)
        self.send(); self.tick(ref.ACK_SYNC, 11)
        assert self.timer[36] == ref.IDLE
    def outgoing(self, payload=b'deadline payload', flags=24, epoch=12):
        result, wire = self.send(data=payload, flags=flags)
        self.tick(ref.ACK_SYNC, epoch)
        assert self.timer[36] == ref.AWAITING_TX
        self.tick(ref.POLL, epoch+100)
        self.tick(ref.TX_DONE, epoch+101)
        return result, wire


def campaign(fn, owner):
    check = Checker(fn); rng=random.Random(0x62989293)
    # SYN timeout, exact conservative lower bound, pending TX ownership and backoff.
    p=Peer(check,owner);p.tick(ref.TX_DONE,100)
    for i in range(10):
        start=ref.field(p.timer,8); delay=ref.epochs(ref.field(p.timer,24))
        assert p.tick(ref.POLL,start+delay-1)[0]==0
        result,wire=p.tick(ref.POLL,start+delay)
        assert result==78 and wire[67]==18
        assert p.timer[36]==ref.AWAITING_TX
        assert p.tick(ref.POLL,start+delay+3000)[0]==0
        p.tick(ref.TX_DONE,start+delay+3001)
    assert ref.field(p.timer,24)==60
    p.send();p.tick(ref.ACK_SYNC,ref.field(p.timer,16)+1)
    assert p.timer[36]==ref.IDLE
    assert p.tick(ref.POLL,ref.field(p.timer,16)+10000)[0]==0
    # Retransmitted SYN imposes at least three seconds before later data.
    p=Peer(check,owner);p.tick(ref.TX_DONE,100);p.tick(ref.POLL,122)
    p.tick(ref.TX_DONE,123);p.send();p.tick(ref.ACK_SYNC,124)
    assert ref.field(p.timer,24)==4
    p.outgoing(epoch=125)
    first=ref.field(p.timer,8);delay=ref.epochs(4)
    assert p.tick(ref.POLL,first+delay-1)[0]==0
    assert p.tick(ref.POLL,first+delay)[0]>74
    # Every payload length and both sequence spaces wrap; empty payload uses FIN.
    for n in range(513):
        p=Peer(check,owner,rng.getrandbits(32),(0xffffffff-n//2)&tcp.MASK)
        p.establish();payload=rng.randbytes(n);p.outgoing(payload,25 if n%2==0 else 24)
        original_owner=p.owner; start=ref.field(p.timer,8)
        assert p.tick(ref.POLL,start+21)[0]==0
        result,wire=p.tick(ref.POLL,start+22)
        assert wire[74:]==payload and p.owner==original_owner
        assert result==74+n
        assert bool(wire[67]&1)==(n%2==0)
        # An interval changed by ACK must invalidate an old transmit completion.
        old_timer=p.timer;p.send();r,_,_=check.call(p.owner,ref.command(old_timer,ref.TX_DONE,start+23));assert r==BAD
        assert check.call(p.owner,ref.command(old_timer,ref.POLL,start+23))[0]==BAD
        p.tick(ref.ACK_SYNC,start+23);assert p.timer[36]==ref.IDLE
    # Every partial ACK point; timer restarts while the old owner queue remains.
    for n in (2,7,31,512):
        for partial in range(1,n+1):
            p=Peer(check,owner,0xfffffff0,0xfffffff0);p.establish();data=rng.randbytes(n)
            p.outgoing(data,25)
            start=ref.field(p.timer,8); origin=tcp.get(p.owner,72)
            p.send(ack=(origin+partial)&tcp.MASK)
            p.tick(ref.ACK_SYNC,start+5)
            assert ref.field(p.timer,8)==start+5
            duplicate=p.timer;p.send(ack=tcp.get(p.owner,12));p.tick(ref.ACK_SYNC,start+10)
            assert ref.field(p.timer,8)==ref.field(duplicate,8)
            assert p.tick(ref.POLL,start+26)[0]==0
            _,wire=p.tick(ref.POLL,start+27)
            assert wire[74:]==data[partial:] and wire[67]&1
            assert int.from_bytes(wire[58:62],'big')==((origin+partial)&tcp.MASK)
    # Clock rollback, invalid/busy sentinel, malformed input, foreign binding.
    p=Peer(check,owner);p.establish();p.outgoing();now=ref.field(p.timer,16)
    state,timer=p.owner,p.timer
    for epoch in (0,now-1,ref.MAX_EPOCH,ref.MAX_EPOCH+1,(1<<64)-1):
        assert check.call(state,ref.command(timer,ref.POLL,epoch))[0]==BAD
    for op in (0,4,255,(1<<64)-1):
        assert check.call(state,ref.command(timer,op,now))[0]==BAD
    for at,value in ((32,0),(36,3),(37,2),(38,1),(39,1),(120,1),(159,1),(72,0),(76,0),(80,0),(82,0),(88,0)):
        altered=bytearray(timer);altered[at]=value if value!=altered[at] else value^1
        assert check.call(state,ref.command(bytes(altered),ref.POLL,now))[0]==BAD
    for at,value in ((8,now+1),(16,ref.MAX_EPOCH),(24,0),(24,3),(24,61)):
        altered=bytearray(timer);ref.put(altered,at,value)
        assert check.call(state,ref.command(bytes(altered),ref.POLL,now))[0]==BAD
    for size in (0,1,15,16,31,32,127,128,159,161):
        assert check.call(state,timer[:size]+bytes(max(0,size-len(timer))))[0]==BAD
    for size in (0,1,63,127,639,641):
        assert check.call(state[:size]+bytes(max(0,size-len(state))),timer)[0]==BAD
    for size in range(tcp.OUTPUT_BYTES):
        assert check.call(state,timer,size)[0]==BAD
    # Non-wrapping epoch admission near UINT64_MAX and saturated retry count.
    p=Peer(check,owner);p.tick(ref.TX_DONE,ref.MAX_EPOCH-23)
    assert p.tick(ref.POLL,ref.MAX_EPOCH-2)[0]==0
    assert p.tick(ref.POLL,ref.MAX_EPOCH-1)[0]==78
    p=Peer(check,owner);p.tick(ref.TX_DONE,0)
    saturated=bytearray(p.timer);ref.put(saturated,72,(1<<64)-1)
    assert check.call(p.owner,ref.command(bytes(saturated),ref.POLL,22))[0]==BAD
    # New output created as the previous segment retires waits for its own TX.
    p=Peer(check,owner,mss=3);p.establish();p.outgoing(b'abcdefgh')
    now=ref.field(p.timer,16);p.send();p.tick(ref.ACK_SYNC,now+1)
    assert p.timer[36]==ref.AWAITING_TX
    assert p.tick(ref.POLL,now+10000)[0]==0
    p.tick(ref.TX_DONE,now+10001);_,wire=p.tick(ref.POLL,now+10023)
    assert wire[74:]==b'def'
    # Completion identity belongs to the actual earlier submission, never to
    # whatever interval ACK_SYNC has since published. This reproduces the
    # independent review's formerly accepted old [101,104] -> new [104,107].
    p=Peer(check,owner,100,200,mss=3);p.establish();p.outgoing(b'abcdef')
    old_ticket=ref.ticket(p.timer);now=ref.field(p.timer,16)
    p.send();p.tick(ref.ACK_SYNC,now+1)
    assert p.timer[36]==ref.AWAITING_TX and ref.ticket(p.timer)!=old_ticket
    before=p.timer
    assert p.tick(ref.TX_DONE,now+2,old_ticket)[0]==BAD
    assert p.timer[32:]==before[32:] and p.timer[36]==ref.AWAITING_TX
    assert p.tick(ref.POLL,now+10000)[0]==0
    p.tick(ref.TX_DONE,now+10001);assert p.tick(ref.POLL,now+10023)[0]==77
    # Same interval, different retransmission attempt also needs a new ticket.
    before=p.timer;stale=old_ticket
    assert p.tick(ref.TX_DONE,ref.field(p.timer,16)+1,stale)[0]==BAD
    current=ref.ticket(p.timer);p.tick(ref.TX_DONE,ref.field(p.timer,16)+1,current)
    first=ref.field(p.timer,8);deadline=first+ref.epochs(ref.field(p.timer,24))
    p.tick(ref.POLL,deadline);assert ref.ticket(p.timer)[1:]==current[1:]
    assert ref.ticket(p.timer)[0]!=current[0]
    assert p.tick(ref.TX_DONE,deadline+1,current)[0]==BAD
    # Partial ACK invalidates a prepared retransmission and its completion.
    pending=ref.ticket(p.timer);p.send(ack=(tcp.get(p.owner,12)+1)&tcp.MASK)
    p.tick(ref.ACK_SYNC,deadline+2);assert p.tick(ref.TX_DONE,deadline+3,pending)[0]==BAD
    for op in (ref.ACK_SYNC,ref.POLL):
        assert check.call(p.owner,ref.command(p.timer,op,deadline+4,(1,0,0)))[0]==BAD
    # The native generation never wraps, either on expiry or ACK advancement.
    p=Peer(check,owner);p.establish();p.outgoing(b'last generation')
    saturated=bytearray(p.timer);ref.put(saturated,80,(1<<64)-1)
    assert check.call(p.owner,ref.command(bytes(saturated),ref.POLL,ref.field(saturated,8)+22))[0]==BAD
    p.send(ack=(tcp.get(p.owner,12)+1)&tcp.MASK)
    assert check.call(p.owner,ref.command(bytes(saturated),ref.ACK_SYNC,ref.field(saturated,16)+1))[0]==BAD
    return check.counts


def mutations(source):
    text=source.decode()
    def edit(fn,block,old,new):
        pattern=r'(^fn '+re.escape(fn)+r'\(.*?^block '+re.escape(block)+r'\([^\n]*\n)(.*?)(?=^block |^end$)'
        match=re.search(pattern,text,re.M|re.S);assert match,(fn,block)
        body=match[2];assert old in body,(fn,block,old)
        return (text[:match.start(2)]+body.replace(old,new,1)+text[match.end(2):]).encode()
    result={}
    result['credit-partly-elapsed-first-window']=edit('rt_epochs','start','{"value":22}','{"value":21}')
    result['restart-before-transmit-completion']=edit('rt_main','retransmit','v157:u64 = const() {"value":2}','v157:u64 = const() {"value":1}')
    result['omit-initial-rto-backoff']=edit('rt_main','retransmit','{"value":2}','{"value":1}')
    result['omit-fin-on-retransmit']=edit('rt_emit','start','{"value":3}','{"value":4}')
    # Bind the conditional to an always-true constant without changing grammar.
    for name,fn,block in [('ignore-clock-rollback','rt_main','clock'),('ignore-sequence-interval','rt_main','interval'),('ignore-timer-identity','rt_main','identity'),('ignore-submission-ticket','rt_main','tx_ticket')]:
        pat=r'(^fn '+fn+r'\(.*?^block '+block+r'\([^\n]*\n)(.*?)(?=^block |^end$)'
        match=re.search(pat,text,re.M|re.S);body=match[2];cond=re.search(r'^  branch (\w+) ',body,re.M)[1]
        altered=body.replace('  branch '+cond+' ','  injected:bool = const() {"value":true}\n  branch injected ',1)
        result[name]=(text[:match.start(2)]+altered+text[match.end(2):]).encode()
    result['retransmit-acknowledged-prefix']=edit('rt_emit','start','int.sub.wrap(v7,v10)','int.sub.wrap(v7,v7)')
    result['restart-on-duplicate-ack']=edit('rt_sync','start',' quiet(',' write(')
    result['too-small-backoff-cap']=edit('rt_main','retransmit','{"value":60}','{"value":32}')
    return {k:v for k,v in result.items() if v is not None}


def protected_pages(fn, native_owner):
    readfd,writefd=os.pipe();pid=os.fork()
    if pid==0:
        os.close(readfd)
        try:
            page=mmap.PAGESIZE;libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=(C.c_void_p,C.c_size_t,C.c_int);maps=[]
            def region():
                area=mmap.mmap(-1,3*page,prot=3);maps.append(area);base=C.addressof(C.c_char.from_buffer(area))
                assert libc.mprotect(base,page,0)==0 and libc.mprotect(base+2*page,page,0)==0
                return base+page,base+2*page
            a,ae=region();b,be=region();c,ce=region();ap=ae-tcp.STATE_BYTES;bp=be-tcp.OUTPUT_BYTES;cp=ce-ref.TIMER_BYTES
            check=Checker(fn);p=Peer(check,native_owner);p.establish();p.outgoing(bytes(range(256))*2,25)
            calls=0
            def trial(owner,timer,inaccessible=False):
                nonlocal calls
                status,wire,after=ref.model(owner,timer)
                assert libc.mprotect(a,page,3)==0;C.memmove(ap,owner,len(owner));assert libc.mprotect(a,page,1)==0
                C.memmove(cp,timer,len(timer));C.memset(b,0xa5,page)
                result=fn(ap,len(owner),be if inaccessible else bp,tcp.OUTPUT_BYTES,cp,len(timer))
                assert result==status and C.string_at(ap,len(owner))==owner and C.string_at(cp,len(timer))==after
                assert C.string_at(b,page)==bytes([0xa5])*(page-tcp.OUTPUT_BYTES)+wire+bytes([0xa5])*(tcp.OUTPUT_BYTES-len(wire))
                calls+=1
            now=ref.field(p.timer,8)
            trial(p.owner,ref.command(p.timer,ref.POLL,now+21),True)
            trial(p.owner,ref.command(p.timer,ref.POLL,now+22))
            trial(p.owner,ref.command(p.timer,ref.POLL,now-1),True)
            assert fn(ae,639,be,586,ce,160)==BAD
            assert fn(ae,640,be,585,ce,160)==BAD
            assert fn(ae,640,be,586,ce,159)==BAD
            calls+=3
            os.write(writefd,struct.pack('<I',calls));os._exit(0)
        except BaseException:
            import traceback;traceback.print_exc();os._exit(1)
    os.close(writefd);_,status=os.waitpid(pid,0);data=os.read(readfd,4);os.close(readfd)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0 and len(data)==4,('guard page',status)
    return struct.unpack('<I',data)[0]


def frozen():
    paths=['src/net_tcp6_retransmit.hepta','src/net_ethernet_tcp6.hepta','src/net_ethernet_tcp6_endpoint.hepta',
           'tests/net_tcp6_retransmit_support.py','tests/test_net_tcp6_retransmit.py','tests/net_tcp6_support.py',
           'tests/net_ipv6_support.py','tests/test_net_tcp6.py','tools/net_tcp6_retransmit.mk',
           'docs/net-tcp6-retransmit-native.md','compatibility/hia-toolchain-lock.json']
    return {p:sha((ROOT/p).read_bytes()) for p in paths}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args()
    compiler=a.compiler.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    assert sha(compiler.read_bytes())==CORE_SHA
    source=SOURCE.read_bytes();inputs=frozen()
    original=(ROOT/'src/net_ethernet_tcp6.hepta').read_bytes()
    inherited=[]
    for name in ('tc_get','tc_put','tc_netput','tc_zero_check','tc_zero','tc_sum_output'):
        inherited.append(re.search(rb'^fn '+name.encode()+rb'\(.*?^end\n',original,re.M|re.S)[0])
    assert source.endswith(b''.join(inherited)), 'original byte helpers changed'
    for name in ('tc_state','tc_get','tc_zero_check'):
        body=re.search(rb'^fn '+name.encode()+rb'\(.*?^end\n',original,re.M|re.S)[0]
        cloned=body.replace(b':mutbuf',b':readbuf').replace(b'fn '+name.encode()+b'(',b'fn rt_owner_'+name.encode()[3:]+b'(').replace(b'"function":"tc_get"',b'"function":"rt_owner_get"').replace(b'"function":"tc_zero_check"',b'"function":"rt_owner_zero_check"')
        assert cloned in source, 'read-only owner admission drift: '+name
    native_owner,owner_identity=owner_test.load(compiler,(ROOT/'src/net_ethernet_tcp6.hepta').read_bytes(),out/'owner')
    fn,identity=load(compiler,source,out)
    counts=campaign(fn,native_owner)
    report=dict(schema='heptakernel.native-tcp6-retransmit-host.v1',status='PASS',full_linux_acceptance='HOLD',
        hardware_automatic_retransmission=False,source_sha256=sha(source),compiler_sha256=CORE_SHA,
        identity=identity,owner_identity=owner_identity,counts=counts,protected_page_calls=protected_pages(fn,native_owner),inputs=inputs,mutants={})
    for name,altered in mutations(source).items():
        control,binding=load(compiler,altered,out/name)
        assert binding['native_text'][0]['text_sha256']!=identity['native_text'][0]['text_sha256']
        try:campaign(control,native_owner)
        except AssertionError as error:report['mutants'][name]=dict(identity=binding,detected=str(error)[:500])
        else:raise AssertionError('undetected native mutation: '+name)
    assert frozen()==inputs and sha(compiler.read_bytes())==CORE_SHA
    report['source_and_compiler_hashes_unchanged']=True
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'counts':counts,'mutants':list(report['mutants']),'guard_pages':report['protected_page_calls']},sort_keys=True))
if __name__=='__main__':main()
