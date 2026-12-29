#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the ordinary current-capture-result to private-preparation adapter."""
from pathlib import Path
import argparse,hashlib,json,re
from author_disk_init_exec_commit_prepare_v1 import Function as Base
ROOT=Path(__file__).resolve().parents[1]
EXPORT='native_disk_init_exec_capture_prepare_v1'
PROVIDER='native_disk_init_exec_commit_prepare_compact_v1'
RAW=0;CTX=160;CAP=123040;SELECT=131808;BINDING=131848;PACKET=390704
WINDOW=CAP+320;BASE=0x600000;PAGE=4096
CAPMAGIC=3544385972157827912;PREPMAGIC=3544421156914547528
class Function(Base):
    def read(self,p,offset):return self.call('u64','cp_read',p,self.c(offset))
    def write(self,p,offset,value):return self.call('u32','cp_write',p,self.c(offset),value)
    def add(self,a,b):return self.op('u64','int.add.wrap',a,b)
    def sub(self,a,b):return self.op('u64','int.sub.wrap',a,b)
    def mul(self,a,b):return self.op('u64','int.mul.wrap',a,b)
def generate():
    out=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf',
      'exports('+EXPORT+')',
      'import '+PROVIDER+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)']
    def add(f):out.append(f.end().rstrip())
    f=Function(EXPORT,'capture_status:u64,binding:readbuf,packet:mutbuf','u64')
    code=f.call('u64','cp_admit','capture_status','binding','packet')
    okay=f.eq(code,f.c(0))
    f.emit(f'  branch {okay} invoke(binding,packet) done({code})')
    f.block('invoke','ib:readbuf,ip:mutbuf')
    raw=f.op('readbuf','borrow.read_range','ib',f.c(RAW,'usize'),f.c(160,'usize'))
    context=f.op('readbuf','borrow.read_range','ib',f.c(CTX,'usize'),f.c(122880,'usize'))
    code=f.call('u64',PROVIDER,raw,context,'ip')
    f.emit(f'  _ = loan.end({context})');f.emit(f'  _ = loan.end({raw})')
    complete=f.call('u64','cp_finish','ib','ip',code)
    f.ret(complete)
    f.block('done','status:u64');f.ret('status');add(f)

    f=Function('cp_admit','capture_status:u64,binding:readbuf,packet:mutbuf','u64')
    okay=f.all([f.eq(f.op('usize','buffer.len','binding'),f.c(BINDING,'usize')),
                f.eq(f.op('usize','buffer.len','packet'),f.c(PACKET,'usize'))])
    f.emit(f'  branch {okay} status(capture_status,binding,packet) shape()')
    f.block('status','ss:u64,sb:readbuf,sp:mutbuf')
    zero=f.eq('ss',f.c(0));f.emit(f'  branch {zero} admitted(sb,sp) normalize(ss)')
    f.block('admitted','ab:readbuf,ap:mutbuf')
    f.write('ap',0,f.c(0))
    valid=f.call('bool','cp_capture_header','ab')
    f.emit(f'  branch {valid} window(ab,ap) malformed()')
    f.block('window','wb:readbuf,wp:mutbuf')
    valid=f.call('bool','cp_window','wb')
    f.emit(f'  branch {valid} request(wb,wp) malformed()')
    f.block('request','qb:readbuf,qp:mutbuf')
    f.call('u32','cp_request','qb','qp');f.ret(f.c(0))
    f.block('normalize','nc:u64');value=f.call('u64','cp_error','nc');f.ret(value)
    f.block('shape');f.ret(f.c((1<<64)-22))
    f.block('malformed');f.ret(f.c((1<<64)-5));add(f)

    f=Function('cp_finish','b:readbuf,p:mutbuf,status:u64','u64')
    okay=f.eq('status',f.c(0))
    f.emit(f'  branch {okay} prepared(b,p) refused(p,status)')
    f.block('prepared','pb:readbuf,pp:mutbuf')
    view=f.op('readbuf','borrow.read','pp')
    valid=f.call('bool','cp_prepared','pb',view)
    f.emit(f'  _ = loan.end({view})')
    f.emit(f'  branch {valid} success() malformed(pp)')
    f.block('refused','rp:mutbuf,rs:u64')
    f.write('rp',0,f.c(0));value=f.call('u64','cp_error','rs');f.ret(value)
    f.block('malformed','mp:mutbuf')
    f.write('mp',0,f.c(0));f.ret(f.c((1<<64)-5))
    f.block('success');f.ret(f.c(0));add(f)
    f=Function('cp_error','status:u64','u64','')
    negative=f.op('bool','compare.ge','status',f.c(1<<63))
    value=f.op('u64','select',negative,'status',f.c((1<<64)-5));f.ret(value);add(f)

    f=Function('cp_capture_header','b:readbuf','bool','read,trap')
    tests=[]
    for offset,value in [(0,CAPMAGIC),(8,1),(16,160),(24,8768),(88,59),(96,320),(120,3)]:
        tests.append(f.eq(f.read('b',CAP+offset),f.c(value)))
    number=f.op('u64','bit.and',f.read('b',112),f.c(0xffffffff))
    tests.append(f.eq(number,f.c(59)))
    tests.append(f.call('bool','cp_equal','b','b',f.c(0),f.c(CAP+128),f.c(160)))
    tests.append(f.call('bool','cp_zero','b',f.c(CAP+288),f.c(32)))
    tests.append(f.eq(f.read('b',SELECT+24),f.c(0)))
    tests.append(f.eq(f.read('b',CAP+112),f.read('b',SELECT+32)))
    argc=f.read('b',CAP+48);envc=f.read('b',CAP+56)
    av=f.read('b',80);ev=f.read('b',88)
    anon=f.op('bool','compare.ne',av,f.c(0));enon=f.op('bool','compare.ne',ev,f.c(0))
    ai=f.op('u64','select',anon,f.c(1),f.c(0));ei=f.op('u64','select',enon,f.c(1),f.c(0))
    at=f.mul(f.add(argc,ai),f.c(8));et=f.mul(f.add(envc,ei),f.c(8))
    table=f.add(at,et);strings=f.read('b',CAP+64);tail=f.read('b',CAP+80)
    wanted_av=f.op('u64','select',anon,f.c(BASE),f.c(0))
    wanted_ev=f.op('u64','select',enon,f.add(f.c(BASE),at),f.c(0))
    tests.extend([f.op('bool','compare.le',argc,f.c(512)),
      f.op('bool','compare.le',envc,f.c(512)),
      f.op('bool','bool.or',anon,f.eq(argc,f.c(0))),
      f.op('bool','bool.or',enon,f.eq(envc,f.c(0))),
      f.eq(f.read('b',CAP+32),wanted_av),f.eq(f.read('b',CAP+40),wanted_ev),
      f.eq(f.read('b',CAP+72),table),f.op('bool','compare.le',table,f.c(PAGE)),
      f.op('bool','compare.le',strings,f.c(PAGE)),
      f.eq(tail,f.sub(f.c(PAGE),strings)),f.op('bool','compare.le',table,tail)])
    calls=f.add(f.add(f.c(1),f.mul(f.add(argc,envc),f.c(2))),f.add(ai,ei))
    tests.append(f.eq(f.read('b',CAP+104),calls))
    f.ret(f.all(tests));add(f)

    f=Function('cp_window','b:readbuf','bool','read,trap')
    count=f.read('b',CAP+48);tail=f.call('u64','cp_vector','b',f.c(0),count,f.c(PAGE))
    good=f.op('bool','compare.le',tail,f.c(PAGE))
    f.emit(f'  branch {good} environment(b,{tail}) no()')
    f.block('environment','eb:readbuf,et:u64')
    av=f.read('eb',80);anon=f.op('bool','compare.ne',av,f.c(0))
    ai=f.op('u64','select',anon,f.c(1),f.c(0))
    start=f.mul(f.add(f.read('eb',CAP+48),ai),f.c(8))
    tail=f.call('u64','cp_vector','eb',start,f.read('eb',CAP+56),'et')
    good=f.op('bool','compare.le',tail,f.c(PAGE))
    f.emit(f'  branch {good} finish(eb,{tail}) no()')
    f.block('finish','fb:readbuf,ft:u64')
    tests=[f.eq('ft',f.read('fb',CAP+80))]
    table=f.read('fb',CAP+72)
    tests.append(f.call('bool','cp_zero','fb',f.add(f.c(WINDOW),table),f.sub('ft',table)))
    valid=f.all(tests)
    f.emit(f'  branch {valid} argv_end(fb) no()')
    f.block('argv_end','aeb:readbuf')
    present=f.op('bool','compare.ne',f.read('aeb',80),f.c(0))
    f.emit(f'  branch {present} argv_zero(aeb) env_end(aeb)')
    f.block('argv_zero','azb:readbuf')
    at=f.add(f.c(WINDOW),f.mul(f.read('azb',CAP+48),f.c(8)))
    value=f.call('u64','cp_read','azb',at);good=f.eq(value,f.c(0))
    f.emit(f'  branch {good} env_end(azb) no()')
    f.block('env_end','eeb:readbuf')
    present=f.op('bool','compare.ne',f.read('eeb',88),f.c(0))
    f.emit(f'  branch {present} env_zero(eeb) yes()')
    f.block('env_zero','ezb:readbuf')
    at=f.sub(f.read('ezb',CAP+72),f.c(8));at=f.add(f.c(WINDOW),at)
    good=f.eq(f.call('u64','cp_read','ezb',at),f.c(0))
    f.ret(good)
    f.block('yes');f.ret(f.c(True,'bool'))
    f.block('no');f.ret(f.c(False,'bool'));add(f)

    f=Function('cp_vector','b:readbuf,start:u64,count:u64,tail:u64','u64','read,trap')
    z=f.c(0);f.emit(f'  jump loop(b,start,count,tail,{z})')
    f.block('loop','lb:readbuf,ls:u64,ln:u64,lt:u64,li:u64')
    more=f.op('bool','compare.lt','li','ln')
    f.emit(f'  branch {more} pointer(lb,ls,ln,lt,li) done(lt)')
    f.block('pointer','pb:readbuf,ps:u64,pn:u64,pt:u64,pi:u64')
    at=f.add(f.c(WINDOW),f.add('ps',f.mul('pi',f.c(8))))
    pointer=f.call('u64','cp_read','pb',at)
    low=f.add(f.c(BASE),f.read('pb',CAP+72));high=f.add(f.c(BASE),'pt')
    okay=f.all([f.op('bool','compare.ge',pointer,low),f.op('bool','compare.lt',pointer,high)])
    offset=f.sub(pointer,f.c(BASE))
    f.emit(f'  branch {okay} string(pb,ps,pn,pt,pi,{offset}) bad()')
    f.block('string','sb:readbuf,ss:u64,sn:u64,st:u64,si:u64,so:u64')
    okay=f.call('bool','cp_string','sb','so','st')
    ni=f.add('si',f.c(1));f.emit(f'  branch {okay} loop(sb,ss,sn,so,{ni}) bad()')
    f.block('done','dt:u64');f.ret('dt')
    f.block('bad');f.ret(f.c((1<<64)-1));add(f)

    f=Function('cp_string','b:readbuf,start:u64,tail:u64','bool','read,trap')
    end=f.sub('tail',f.c(1));f.emit(f'  jump loop(b,start,{end})')
    f.block('loop','lb:readbuf,li:u64,le:u64')
    at=f.add(f.c(WINDOW),'li');value=f.call('u8','cp_byte','lb',at)
    last=f.eq('li','le')
    f.emit(f'  branch {last} last({value}) interior(lb,li,le,{value})')
    f.block('last','lv:u8');f.ret(f.eq('lv',f.c(0,'u8')))
    f.block('interior','ib:readbuf,ii:u64,ie:u64,iv:u8')
    good=f.op('bool','compare.ne','iv',f.c(0,'u8'));after=f.add('ii',f.c(1))
    f.emit(f'  branch {good} loop(ib,{after},ie) no()')
    f.block('no');f.ret(f.c(False,'bool'));add(f)

    f=Function('cp_zero','b:readbuf,start:u64,count:u64','bool','read,trap')
    z=f.c(0);f.emit(f'  jump loop(b,start,count,{z})')
    f.block('loop','lb:readbuf,ls:u64,ln:u64,li:u64')
    more=f.op('bool','compare.lt','li','ln')
    f.emit(f'  branch {more} octet(lb,ls,ln,li) yes()')
    f.block('octet','ob:readbuf,os:u64,on:u64,oi:u64')
    at=f.add('os','oi');value=f.call('u8','cp_byte','ob',at)
    good=f.eq(value,f.c(0,'u8'));after=f.add('oi',f.c(1))
    f.emit(f'  branch {good} loop(ob,os,on,{after}) no()')
    f.block('yes');f.ret(f.c(True,'bool'))
    f.block('no');f.ret(f.c(False,'bool'));add(f)
    f=Function('cp_byte','b:readbuf,at:u64','u8','read,trap')
    offset=f.v('usize','int.cast(at) {"mode":"wrap"}')
    value=f.op('u8','buffer.load','b',offset);f.ret(value);add(f)

    f=Function('cp_request','b:readbuf,p:mutbuf','u32')
    f.write('p',256,f.c(1));f.write('p',264,f.c(59))
    for src,dst,size in [(SELECT,272,32),(CTX+70112,304,9024),(CAP+32,9328,16),(WINDOW,9344,4096)]:
        f.call('u32','cp_copy','b','p',f.c(src),f.c(dst),f.c(size))
    f.ret(f.c(0,'u32'));add(f)

    f=Function('cp_prepared','b:readbuf,p:readbuf','bool','read,trap')
    tests=[]
    for at,value in [(0,PREPMAGIC),(8,1),(16,PACKET),(24,122880),(32,160),(40,65440),
          (96,0),(104,0),(112,0),(120,0),(128,0),(136,0),(144,0),(152,7),
          (256,1),(264,59),(13440,3552861064003930952),(78880,3552861064003930952)]:
        tests.append(f.eq(f.read('p',at),f.c(value)))
    for dst,src,size in [(390080,RAW,160),(144320,CTX,122880),
          (272,SELECT,32),(304,CTX+70112,9024),(9328,CAP+32,16),(9344,WINDOW,4096)]:
        tests.append(f.call('bool','cp_equal','b','p',f.c(src),f.c(dst),f.c(size)))
    tests.append(f.call('bool','cp_zero','p',f.c(160),f.c(96)))
    for dst,src in [(48,13488),(64,13472),(72,13480),(80,13496),(88,13512)]:
        tests.append(f.eq(f.read('p',dst),f.read('p',src)))
    tests.append(f.eq(f.read('p',56),f.add(f.read('p',13488),f.c(1))))
    tests.append(f.call('bool','cpk_bindings','p'))
    f.ret(f.all(tests));add(f)

    prior=(ROOT/'src/disk_init_production_exec_plan_v1.hepta').read_text()
    assert hashlib.sha256(prior.encode()).hexdigest()=='196c8b80a79dba4456b5b0065a8ef32d0b82047754360112e7784c8d2296a4dd'
    for name in ['cx_read','cx_write','cx_copy','cx_equal']:
        m=re.search(r'^fn '+name+r'\([\s\S]*?^end$',prior,re.M);assert m
        out.append(m[0].replace('cx_','cp_'))
    prep=(ROOT/'src/disk_init_exec_commit_prepare_v1.hepta').read_text()
    assert hashlib.sha256(prep.encode()).hexdigest()=='44b14bd7e0155040e12798e581f277f147c4bd6217d524ce11c21571600e00bb'
    for name in ['kp_bindings','kp_match','kp_zero','kp_context_preserved','kp_canonical',
                 'kp_frame_valid','kp_nonblock','kp_read']:
        m=re.search(r'^fn '+name+r'\([\s\S]*?^end$',prep,re.M);assert m
        out.append(m[0].replace('kp_','cpk_'))
    return '\n'.join(out)+'\n'
def contract(raw):
    return dict(schema='heptakernel.disk-init-exec-capture-prepare-abi.v1',export=EXPORT,
      source='src/disk_init_exec_capture_prepare_v1.hepta',source_sha256=hashlib.sha256(raw).hexdigest(),
      profile='hepta.hia.program.disjoint.v1',parameters=['u64','readbuf','mutbuf'],machine_argument_words=5,
      exact_root_bytes=[BINDING,PACKET],result='u64',effects=['read','write','trap'],
      binding_regions={'raw':[RAW,160],'context':[CTX,122880],'capture':[CAP,8768],'selection':[SELECT,32],'expected_capture_generation':[SELECT+32,8]},
      selection_fields=['expected_exec_epoch','candidate_inode','candidate_inode_epoch','reserved_zero'],
      capture_current_status_first=True,positive_nonzero_status_maps_to=-5,
      raw_snapshot_complete_bytes=160,captured_window_complete_bytes=4096,
      same_call_generation_snapshot_binding=True,expected_generation_source='same actual owners root offset 272',
      canonical_capture_layout_checked=True,complete_request_bytes=13184,
      ready_magic=PREPMAGIC,ready_owned_by_compact_prepare=True,
      shape_or_capture_status_refusal_preserves_output=True,
      admitted_failures_clear_ready=True,consumer_requires_current_status_zero=True,
      immutable_capture_snapshot_caller_precondition=True,
      window_byte_authentication_not_claimed=True,pathname_selection_caller_supplied=True,
      provider=PROVIDER,ordinary_graph=dict(objects=13,abi_records=32,external_call_relocations=18,native_gate_capacity=24),
      real_capture_positive_transport='existing-C-double',privileged_imports=0,
      physical_page_writes=0,guest_executions=0,actual_image_publication=False,
      default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--abi',type=Path,required=True);p.add_argument('--check',action='store_true')
    a=p.parse_args();raw=generate().encode();abi=(json.dumps(contract(raw),sort_keys=True,indent=2)+'\n').encode()
    if a.check:assert a.output.read_bytes()==raw and a.abi.read_bytes()==abi
    else:
        with a.output.open('xb') as f:f.write(raw)
        with a.abi.open('xb') as f:f.write(abi)
    print(json.dumps(dict(source_bytes=len(raw),source_sha256=hashlib.sha256(raw).hexdigest(),
      abi_bytes=len(abi),machine_argument_words=5,privileged_imports=0)))
if __name__=='__main__':main()
