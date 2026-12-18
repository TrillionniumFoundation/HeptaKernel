#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the supplied-group adjusted-resource composition as HIA source text."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('Group-resource source author requires Python without -O or -OO')

TOOLS=Path(__file__).resolve().parent
DEPENDENCY=TOOLS/'author_task_rusage_values.py'
DEPENDENCY_SHA256='ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3'
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest()!=DEPENDENCY_SHA256:
    raise RuntimeError('Group-resource author dependency identity mismatch')
sys.path.insert(0,str(TOOLS))
from author_task_rusage_values import Function

EXPORT='native_task_group_rusage_adjusted_snapshot'
IMPORTS=('native_task_group_accounting_snapshot','native_task_cputime_adjust_values','native_task_rusage_snapshot')


COPY='fn grc_copy(start_source:readbuf,start_destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(start_source:readbuf,start_destination:mutbuf)\n  start_length_usize:usize = buffer.len(start_source)\n  start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}\n  start_index:u64 = const() {"value":0}\n  jump loop(start_source,start_destination,start_length,start_index)\nblock loop(loop_source:readbuf,loop_destination:mutbuf,loop_length:u64,loop_index:u64)\n  loop_more:bool = compare.lt(loop_index,loop_length)\n  branch loop_more byte(loop_source,loop_destination,loop_length,loop_index) done()\nblock byte(byte_source:readbuf,byte_destination:mutbuf,byte_length:u64,byte_index:u64)\n  byte_at:usize = int.cast(byte_index) {"mode":"wrap"}\n  byte_value:u8 = buffer.load(byte_source,byte_at)\n  _ = buffer.store(byte_destination,byte_at,byte_value)\n  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_index,byte_one)\n  jump loop(byte_source,byte_destination,byte_length,byte_next)\nblock done()\n  done_status:u32 = const() {"value":0}\n  ret(done_status)\nend\n'

def borrow(f,root,offset,length,mutable):
    return f.op('borrow.mut_range' if mutable else 'borrow.read_range',
                'mutbuf' if mutable else 'readbuf',
                (root,f.const(offset,'usize'),f.const(length,'usize')))

def end(f,view):
    f.lines.append('  _ = loan.end('+view+')')

def copy_range(f,work,source,destination,length):
    source_view=borrow(f,work,source,length,False)
    destination_view=borrow(f,work,destination,length,True)
    f.call('grc_copy','u32',source_view,destination_view)
    end(f,destination_view);end(f,source_view)

def accept(f,status,next_block,arguments):
    zero=f.const(0)
    okay=f.op('compare.eq','bool',(status,zero))
    f.branch(okay,next_block,arguments,'refused',(status,))


def composition():
    params=(('start_descriptor','readbuf'),('start_leaves','readbuf'),('start_work','mutbuf'))
    f=Function(EXPORT,params)
    checks=[]
    for root,size in (('start_descriptor',64),('start_work',480)):
        actual=f.op('buffer.len','usize',(root,))
        checks.append(f.op('compare.eq','bool',(actual,f.const(size,'usize'))))
    f.branch(f.all(checks),'valid',tuple(name for name,_ in params),'invalid')

    f.block('valid',(('valid_descriptor','readbuf'),('valid_leaves','readbuf'),('valid_work','mutbuf')))
    copy_range(f,'valid_work',144,168,24)
    group=borrow(f,'valid_work',192,128,True)
    status=f.call(IMPORTS[0],'u64','valid_descriptor','valid_leaves',group)
    end(f,group)
    accept(f,status,'adjust',('valid_work',))

    f.block('adjust',(('adjust_work','mutbuf'),))
    current=borrow(f,'adjust_work',192,40,False)
    previous=borrow(f,'adjust_work',168,24,True)
    times=borrow(f,'adjust_work',320,16,True)
    status=f.call(IMPORTS[1],'u64',current,previous,times)
    end(f,times);end(f,previous);end(f,current)
    accept(f,status,'snapshot',('adjust_work',))

    f.block('snapshot',(('snapshot_work','mutbuf'),))
    # Group raw88 already contains per-task floored I/O counts.
    # Replace only its two CPU nanosecond words; never normalize raw88 again.
    copy_range(f,'snapshot_work',320,248,16)
    raw=borrow(f,'snapshot_work',232,88,False)
    output=borrow(f,'snapshot_work',336,144,True)
    status=f.call(IMPORTS[2],'u64',raw,output)
    end(f,output);end(f,raw)
    accept(f,status,'commit',('snapshot_work',))

    f.block('commit',(('commit_work','mutbuf'),))
    copy_range(f,'commit_work',336,0,144)
    copy_range(f,'commit_work',168,144,24)
    f.ret(f.const(0))
    f.block('refused',(('refused_status','u64'),));f.ret('refused_status')
    f.invalid()
    return f.finish()

def render():
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
        +'exports('+EXPORT+')\n'
        +'import '+IMPORTS[0]+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
        +'import '+IMPORTS[1]+'(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
        +'import '+IMPORTS[2]+'(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
        +composition()+COPY)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--write-to',type=Path);group.add_argument('--check',type=Path)
    args=parser.parse_args();raw=render().encode('ascii')
    if args.write_to:
        args.write_to.parent.mkdir(parents=True,exist_ok=True)
        with args.write_to.open('xb')as stream:stream.write(raw)
        if args.write_to.read_bytes()!=raw:raise RuntimeError('Source readback mismatch')
    elif args.check.read_bytes()!=raw:
        raise RuntimeError('Group-resource source does not match author output')
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        exports=[EXPORT],imports=list(IMPORTS),HIA_executed=False,native_executed=False),sort_keys=True))

if __name__=='__main__':main()
