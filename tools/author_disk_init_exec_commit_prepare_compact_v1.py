#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an ordinary private prepare owner with a smaller sequencing frame."""
from pathlib import Path
import argparse,hashlib,json,re
from author_disk_init_exec_commit_prepare_v1 import Function
ROOT=Path(__file__).resolve().parents[1]
EXPORT='native_disk_init_exec_commit_prepare_compact_v1'
FROZEN='44b14bd7e0155040e12798e581f277f147c4bd6217d524ce11c21571600e00bb'
def generate():
    original=(ROOT/'src/disk_init_exec_commit_prepare_v1.hepta').read_text()
    assert hashlib.sha256(original.encode()).hexdigest()==FROZEN
    funcs=re.findall(r'^fn [\s\S]*?^end$',original,re.M)
    assert len(funcs)==23 and funcs[0].startswith('fn native_disk_init_exec_commit_prepare_v1(')
    header=original[:original.index('fn ')].replace('exports(native_disk_init_exec_commit_prepare_v1)','exports('+EXPORT+')').rstrip()
    out=[header]
    def add(f):out.append(f.end().rstrip())
    f=Function(EXPORT,'raw:readbuf,context:readbuf,packet:mutbuf','u64')
    code=f.call('u64','kpc_enter','raw','context','packet');ok=f.eq(code,f.c(0))
    f.emit(f'  branch {ok} plan(packet) forward({code})')
    for name,provider,after,nextblock in [('plan','kp_plan','kpc_after_plan','validate'),('validate','kp_validate','kpc_after_validate','finish')]:
        p=name+'_p';f.block(name,p+':mutbuf')
        code=f.call('u64',provider,p);status=f.call('u64',after,p,code);ok=f.eq(status,f.c(0))
        f.emit(f'  branch {ok} {nextblock}({p}) forward({status})')
    f.block('finish','p:mutbuf');result=f.call('u64','kpc_finish','p');f.ret(result)
    f.block('forward','code:u64');f.ret('code');add(f)
    f=Function('kpc_enter','raw:readbuf,context:readbuf,packet:mutbuf','u64')
    tests=[f.eq(f.op('usize','buffer.len',r),f.c(n,'usize')) for r,n in [('raw',160),('context',122880),('packet',390704)]]
    good=f.all(tests);f.emit(f'  branch {good} initialize(raw,context,packet) invalid()')
    f.block('initialize','ir:readbuf,ic:readbuf,ip:mutbuf')
    f.call('u32','kp_initialize','ir','ic','ip');f.call('u32','kp_stage','ip',f.c(1))
    ok=f.call('bool','kp_initial','ip');f.emit(f'  branch {ok} begin(ip) invalid()')
    f.block('begin','p:mutbuf');status=f.call('u64','kp_begin','p');f.write('p',96,status)
    ok=f.eq(status,f.c(0));f.emit(f'  branch {ok} done(p) forward({status})')
    f.block('done','d:mutbuf');f.call('u32','kp_stage','d',f.c(2));f.call('u32','kp_save_begin','d');f.ret(f.c(0))
    f.block('forward','code:u64');f.ret('code')
    f.block('invalid');f.ret(f.c((1<<64)-22));add(f)
    for name,slot,stage in [('kpc_after_plan',104,3),('kpc_after_validate',112,4)]:
        f=Function(name,'p:mutbuf,status:u64','u64')
        f.write('p',slot,'status');okay=f.eq('status',f.c(0))
        f.emit(f'  branch {okay} success(p) refused(status)')
        f.block('success','s:mutbuf');f.call('u32','kp_stage','s',f.c(stage));f.ret(f.c(0))
        f.block('refused','code:u64');f.ret('code');add(f)
    f=Function('kpc_finish','p:mutbuf','u64')
    f.call('u32','kp_copy_staged_canonical','p')
    fs=f.call('u32','kp_frame','p');fs64=f.v('u64',f'int.cast({fs}) '+ '{"mode":"wrap"}');f.write('p',120,fs64)
    ok=f.eq(fs64,f.c(0));f.emit(f'  branch {ok} end_nonblock(p) io()')
    f.block('end_nonblock','ep:mutbuf');f.call('u32','kp_stage','ep',f.c(5))
    status=f.call('u64','kp_end','ep');f.write('ep',128,status)
    ok=f.eq(status,f.c(0));f.emit(f'  branch {ok} bindings(ep) forward({status})')
    f.block('bindings','bp:mutbuf');f.call('u32','kp_stage','bp',f.c(6))
    view=f.op('readbuf','borrow.read','bp');ok=f.call('bool','kp_bindings',view);f.emit(f'  _ = loan.end({view})')
    f.emit(f'  branch {ok} publish(bp) io()')
    f.block('publish','pp:mutbuf');result=f.call('u64','kp_publish','pp');f.ret(result)
    f.block('forward','code:u64');f.ret('code')
    f.block('io');f.ret(f.c((1<<64)-5));add(f)
    out.extend(funcs[1:])
    candidate='\n'.join(out)+'\n'
    newfuncs=re.findall(r'^fn [\s\S]*?^end$',candidate,re.M)
    assert len(newfuncs)==27 and newfuncs[5:]==funcs[1:]
    return candidate
def contract(raw):
    return dict(schema='heptakernel.disk-init-exec-commit-prepare-compact-abi.v1',
      export=EXPORT,source='src/disk_init_exec_commit_prepare_compact_v1.hepta',
      source_sha256=hashlib.sha256(raw).hexdigest(),profile='hepta.hia.program.disjoint.v1',
      parameters=['readbuf','readbuf','mutbuf'],machine_argument_words=6,
      exact_root_bytes=[160,122880,390704],result='u64',effects=['read','write','trap'],
      frozen_parent_source='src/disk_init_exec_commit_prepare_v1.hepta',
      frozen_parent_source_sha256=FROZEN,unchanged_parent_helper_functions=22,
      change='sequence-only helper factoring; original body operations and error precedence retained',
      external_imports_unchanged=True,packet_abi_unchanged=True,
      original_frozen_source_modified=False,physical_page_writes=0,
      privileged_imports=0,guest_executions=0,actual_image_publication=False,
      default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--abi',type=Path,required=True);p.add_argument('--check',action='store_true')
    a=p.parse_args();raw=generate().encode();abi=(json.dumps(contract(raw),sort_keys=True,indent=2)+'\n').encode()
    if a.check:assert a.output.read_bytes()==raw and a.abi.read_bytes()==abi
    else:
        with a.output.open('xb') as stream:stream.write(raw)
        with a.abi.open('xb') as stream:stream.write(abi)
    print(json.dumps(dict(source_bytes=len(raw),source_sha256=hashlib.sha256(raw).hexdigest(),unchanged_helper_functions=22)))
if __name__=='__main__':main()
