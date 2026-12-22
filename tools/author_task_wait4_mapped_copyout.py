#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded HIA output stage for an already-published wait4 result.

Only source text is generated. No terminal event, mapping authority, compiler,
native execution, real user-memory fault, or guest is exercised here.
"""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Wait4 mapped-copyout source checks require assertions')
TOOLS = Path(__file__).resolve().parent
PINS = {
    'author_task_rusage_values.py': 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3',
    'author_task_rusage_adjusted_snapshot.py': 'cce7eebd1bf38a4e5f8bf9ddbb217145b62b3385de14c61d156a8fd02f4fce73',
}
for name, digest in PINS.items():
    if hashlib.sha256((TOOLS/name).read_bytes()).hexdigest() != digest:
        raise RuntimeError('Wait4 source-author dependency changed: '+name)
sys.path.insert(0,str(TOOLS))
from author_task_rusage_values import Function, HELPERS
from author_task_rusage_adjusted_snapshot import borrow, end

EXPORT = 'native_task_wait4_mapped_copyout'
SIZES = (32,336,4096)
MASK = (1<<64)-1
INVALID, FAULT, ECHILD = MASK-21, MASK-13, MASK-9
PREDECESSOR_READY = int.from_bytes(b'HIAW4R01','little')
READY = int.from_bytes(b'HIAW4C01','little')

def eq(f,left,right):
    return f.op('compare.eq','bool',(left,right))

def positive(f,value):
    return f.op('compare.lt','bool',(f.const(0),value))

def packet_valid():
    f=Function('w4c_packet_valid',(('packet','readbuf'),),'bool',('read','trap'))
    size=f.op('buffer.len','usize',('packet',))
    f.branch(eq(f,size,f.const(272,'usize')),'header',('packet',),'invalid')
    f.block('header',(('header_packet','readbuf'),))
    fields={at:f.read('header_packet',at) for at in range(0,128,8)}
    checks=[eq(f,fields[0],f.const(PREDECESSOR_READY)),eq(f,fields[8],f.const(1)),
            eq(f,fields[16],f.const(272)),f.op('compare.le','bool',(fields[24],f.const(3))),
            positive(f,fields[80]),eq(f,fields[120],f.const(0))]
    f.branch(f.all(checks),'kind',('header_packet',),'invalid')
    f.block('kind',(('kind_packet','readbuf'),))
    kind=f.read('kind_packet',24)
    f.branch(eq(f,kind,f.const(3)),'child',('kind_packet',),'other',('kind_packet',))
    f.block('child',(('child_packet','readbuf'),))
    values={at:f.read('child_packet',at) for at in (32,40,48,56,64,72,80,88,96,104,112)}
    checks=[eq(f,values[at],f.const(1)) for at in (32,48,72,96,112)]
    checks += [positive(f,values[64]),f.op('compare.lt','bool',(values[64],f.const(1<<31))),
               eq(f,values[40],values[64]),positive(f,values[104]),positive(f,values[88]),
               f.op('compare.lt','bool',(values[88],values[80])),
               eq(f,f.op('bit.and','u64',(values[56],f.const(0xff00))),values[56])]
    f.ret(f.all(checks))
    f.block('other',(('other_packet','readbuf'),))
    kind=f.read('other_packet',24);zero=f.const(0)
    present=f.op('select','u64',(eq(f,kind,zero),zero,f.const(1)))
    result=f.op('select','u64',(eq(f,kind,f.const(2)),f.const(ECHILD),zero))
    checks=[eq(f,f.read('other_packet',32),present),eq(f,f.read('other_packet',40),result)]
    checks += [eq(f,f.read('other_packet',at),zero) for at in (48,56,64,72,88,96,104,112)]
    snapshot=borrow(f,'other_packet',128,144,False)
    empty=f.call('w4c_zero','bool',snapshot);end(f,snapshot);checks.append(empty)
    f.ret(f.all(checks))
    f.block('invalid');f.ret(f.const(False,'bool'))
    return f.finish()

def publish():
    f=Function('w4c_publish',(('work','mutbuf'),('result','u64'),('disposition','u64'),('flags','u64')))
    zero=f.const(0);one=f.const(1)
    present=f.op('bit.and','u64',('flags',one))
    status_done=f.op('bit.and','u64',(f.op('int.shr.checked','u64',('flags',one)),one))
    usage_done=f.op('bit.and','u64',(f.op('int.shr.checked','u64',('flags',f.const(2))),one))
    f.write('work',272,zero)
    for at,value in ((280,one),(288,f.const(64)),(296,present),(304,'result'),
                     (312,'disposition'),(320,status_done),(328,usage_done)):
        f.write('work',at,value)
    f.write('work',272,f.const(READY));f.ret(zero)
    return f.finish()

ROOTS=(('request','readbuf'),('work','mutbuf'),('page','mutbuf'))

def block(f,name,extra=()):
    params=tuple((name+'_'+field,typ) for field,typ in ROOTS+tuple((field,'u64') for field in extra))
    f.block(name,params)
    return tuple(field for field,_ in params)

def jump(f,name,args):
    f.lines.append('  jump '+name+'('+','.join(args)+')')

def component():
    f=Function(EXPORT,ROOTS)
    checks=[eq(f,f.op('buffer.len','usize',(name,)),f.const(size,'usize'))
            for (name,_),size in zip(ROOTS,SIZES,strict=True)]
    f.branch(f.all(checks),'version',('request','work','page'),'invalid')
    r,w,p=block(f,'version')
    f.branch(eq(f,f.read(r,0),f.const(1)),'packet',(r,w,p),'invalid')
    r,w,p=block(f,'packet')
    packet=borrow(f,w,0,272,False);valid=f.call('w4c_packet_valid','bool',packet);end(f,packet)
    f.branch(valid,'dispatch',(r,w,p),'invalid')
    r,w,p=block(f,'dispatch')
    packet=borrow(f,w,0,272,False)
    disposition=f.read(packet,24);result=f.read(packet,40);present=f.read(packet,32);end(f,packet)
    f.branch(eq(f,disposition,f.const(3)),'requested',(r,w,p),'nonchild',(r,w,p,result,disposition,present))
    r,w,p,result,disposition,present=block(f,'nonchild',('result','disposition','present'))
    f.ret(f.call('w4c_publish','u64',w,result,disposition,present))

    r,w,p=block(f,'requested')
    status_address=f.read(r,8);rusage_address=f.read(r,16)
    both_null=f.all((eq(f,status_address,f.const(0)),eq(f,rusage_address,f.const(0))))
    f.branch(both_null,'success',(r,w,p,f.const(1)),'mapping',(r,w,p))
    r,w,p=block(f,'mapping');base=f.read(r,24)
    checks=[positive(f,base),eq(f,f.op('bit.and','u64',(base,f.const(4095))),f.const(0)),
            f.op('compare.le','bool',(base,f.const((1<<47)-4096)))]
    f.branch(f.all(checks),'status_pointer',(r,w,p,base),'invalid')
    r,w,p,base=block(f,'status_pointer',('base',));address=f.read(r,8)
    f.branch(eq(f,address,f.const(0)),'rusage_pointer',(r,w,p,base,f.const(1)),
             'status_lower',(r,w,p,base,address))
    r,w,p,base,address=block(f,'status_lower',('base','address'))
    f.branch(f.op('compare.le','bool',(base,address)),'status_range',(r,w,p,base,address),
             'fault',(r,w,p,f.const(1)))
    r,w,p,base,address=block(f,'status_range',('base','address'))
    offset=f.op('int.sub.wrap','u64',(address,base))
    f.branch(f.op('compare.le','bool',(offset,f.const(4092))),'status_copy',(r,w,p,base,offset),
             'fault',(r,w,p,f.const(1)))
    r,w,p,base,offset=block(f,'status_copy',('base','offset'))
    status=borrow(f,w,56,4,False);f.call('w4c_copy','u32',status,p,offset);end(f,status)
    jump(f,'rusage_pointer',(r,w,p,base,f.const(3)))

    r,w,p,base,flags=block(f,'rusage_pointer',('base','flags'));address=f.read(r,16)
    f.branch(eq(f,address,f.const(0)),'success',(r,w,p,flags),'rusage_lower',(r,w,p,base,address,flags))
    r,w,p,base,address,flags=block(f,'rusage_lower',('base','address','flags'))
    f.branch(f.op('compare.le','bool',(base,address)),'rusage_range',(r,w,p,base,address,flags),
             'fault',(r,w,p,flags))
    r,w,p,base,address,flags=block(f,'rusage_range',('base','address','flags'))
    offset=f.op('int.sub.wrap','u64',(address,base))
    f.branch(f.op('compare.le','bool',(offset,f.const(3952))),'rusage_copy',(r,w,p,offset,flags),
             'fault',(r,w,p,flags))
    r,w,p,offset,flags=block(f,'rusage_copy',('offset','flags'))
    snapshot=borrow(f,w,128,144,False);f.call('w4c_copy','u32',snapshot,p,offset);end(f,snapshot)
    jump(f,'success',(r,w,p,f.op('bit.or','u64',(flags,f.const(4)))))
    r,w,p,flags=block(f,'success',('flags',))
    packet=borrow(f,w,0,272,False);result=f.read(packet,40);end(f,packet)
    f.ret(f.call('w4c_publish','u64',w,result,f.const(3),flags))
    r,w,p,flags=block(f,'fault',('flags',))
    f.ret(f.call('w4c_publish','u64',w,f.const(FAULT),f.const(3),flags))
    f.invalid()
    return f.finish()

BYTE_HELPERS=r'''fn w4c_zero(source:readbuf) -> (bool) effects(read,trap) entry(start)
block start(source:readbuf)
  length:usize = buffer.len(source)
  zero:usize = const() {"value":0}
  jump loop(source,length,zero)
block loop(loop_source:readbuf,loop_length:usize,loop_at:usize)
  more:bool = compare.lt(loop_at,loop_length)
  branch more byte(loop_source,loop_length,loop_at) good()
block byte(byte_source:readbuf,byte_length:usize,byte_at:usize)
  value:u8 = buffer.load(byte_source,byte_at)
  zero_byte:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero_byte)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(byte_at,one)
  branch empty loop(byte_source,byte_length,next) bad()
block good()
  yes:bool = const() {"value":true}
  ret(yes)
block bad()
  no:bool = const() {"value":false}
  ret(no)
end
fn w4c_copy(source:readbuf,page:mutbuf,offset:u64) -> (u32) effects(read,write,trap) entry(start)
block start(source:readbuf,page:mutbuf,offset:u64)
  length_usize:usize = buffer.len(source)
  length:u64 = int.cast(length_usize) {"mode":"wrap"}
  zero:u64 = const() {"value":0}
  jump loop(source,page,offset,length,zero)
block loop(loop_source:readbuf,loop_page:mutbuf,loop_offset:u64,loop_length:u64,loop_at:u64)
  more:bool = compare.lt(loop_at,loop_length)
  branch more byte(loop_source,loop_page,loop_offset,loop_length,loop_at) done()
block byte(byte_source:readbuf,byte_page:mutbuf,byte_offset:u64,byte_length:u64,byte_at:u64)
  source_at:usize = int.cast(byte_at) {"mode":"wrap"}
  value:u8 = buffer.load(byte_source,source_at)
  address:u64 = int.add.wrap(byte_offset,byte_at)
  page_at:usize = int.cast(address) {"mode":"wrap"}
  _ = buffer.store(byte_page,page_at,value)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(byte_at,one)
  jump loop(byte_source,byte_page,byte_offset,byte_length,next)
block done()
  zero_status:u32 = const() {"value":0}
  ret(zero_status)
end
'''

def source():
    bodies=component()+packet_valid()+publish()+BYTE_HELPERS+HELPERS
    bodies=bodies.replace('rr_read64','w4c_read64').replace('rr_write64','w4c_write64')
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
            'exports('+EXPORT+')\n'+bodies).encode('ascii')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output',type=Path);group.add_argument('--check',type=Path)
    args=parser.parse_args();raw=source()
    if args.check:
        if args.check.read_bytes()!=raw:
            raise RuntimeError('Wait4 mapped-copyout HIA differs from deterministic author')
    else:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        with args.output.open('xb') as handle:handle.write(raw)
        if args.output.read_bytes()!=raw:raise RuntimeError('HIA source write/readback differs')
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
                         export=EXPORT,imports=[],native_executions=0,guest_executions=0),sort_keys=True))

if __name__=='__main__':main()
