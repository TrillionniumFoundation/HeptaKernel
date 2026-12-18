#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the ordinary owned-buffer adjusted-resource snapshot composition."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('Adjusted-resource source author requires Python without -O or -OO')

TOOLS=Path(__file__).resolve().parent
DEPENDENCY=TOOLS/'author_task_rusage_values.py'
DEPENDENCY_SHA256='ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3'
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest()!=DEPENDENCY_SHA256:
    raise RuntimeError('Adjusted-resource author dependency identity mismatch')
sys.path.insert(0,str(TOOLS))
from author_task_rusage_values import Function, shape

EXPORT='native_task_rusage_adjusted_snapshot'
IMPORTS=('native_task_cputime_adjust_values','native_task_rusage_normalize_sample','native_task_rusage_snapshot')

COPY=r'''fn rac_copy(start_source:readbuf,start_destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_source:readbuf,start_destination:mutbuf)
  start_length_usize:usize = buffer.len(start_source)
  start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}
  start_index:u64 = const() {"value":0}
  jump loop(start_source,start_destination,start_length,start_index)
block loop(loop_source:readbuf,loop_destination:mutbuf,loop_length:u64,loop_index:u64)
  loop_more:bool = compare.lt(loop_index,loop_length)
  branch loop_more byte(loop_source,loop_destination,loop_length,loop_index) done()
block byte(byte_source:readbuf,byte_destination:mutbuf,byte_length:u64,byte_index:u64)
  byte_at:usize = int.cast(byte_index) {"mode":"wrap"}
  byte_value:u8 = buffer.load(byte_source,byte_at)
  _ = buffer.store(byte_destination,byte_at,byte_value)
  byte_one:u64 = const() {"value":1}
  byte_next:u64 = int.add.wrap(byte_index,byte_one)
  jump loop(byte_source,byte_destination,byte_length,byte_next)
block done()
  done_status:u32 = const() {"value":0}
  ret(done_status)
end
'''

def borrow(f,root,offset,length,mutable):
    return f.op('borrow.mut_range' if mutable else 'borrow.read_range',
                'mutbuf' if mutable else 'readbuf',
                (root,f.const(offset,'usize'),f.const(length,'usize')))

def end(f,view):
    f.lines.append('  _ = loan.end('+view+')')

def copy_range(f,work,source,destination,length):
    source_view=borrow(f,work,source,length,False)
    destination_view=borrow(f,work,destination,length,True)
    f.call('rac_copy','u32',source_view,destination_view)
    end(f,destination_view);end(f,source_view)

def accept(f,status,next_block,arguments):
    zero=f.const(0)
    okay=f.op('compare.eq','bool',(status,zero))
    f.branch(okay,next_block,arguments,'refused',(status,))

def composition():
    params=(('start_current','readbuf'),('start_sample','readbuf'),('start_work','mutbuf'))
    f=Function(EXPORT,params)
    shape(f,params,(40,96,536))
    f.block('valid',(('valid_current','readbuf'),('valid_sample','readbuf'),('valid_work','mutbuf')))
    copy_range(f,'valid_work',144,168,24)
    sample=borrow(f,'valid_work',208,96,True)
    f.call('rac_copy','u32','valid_sample',sample);end(f,sample)
    f.lines.append('  jump adjust(valid_current,valid_work)')

    f.block('adjust',(('adjust_current','readbuf'),('adjust_work','mutbuf')))
    previous=borrow(f,'adjust_work',168,24,True)
    times=borrow(f,'adjust_work',192,16,True)
    status=f.call(IMPORTS[0],'u64','adjust_current',previous,times)
    end(f,times);end(f,previous)
    accept(f,status,'normalize',('adjust_work',))

    f.block('normalize',(('normalize_work','mutbuf'),))
    # The caller's two sample CPU fields are replaced by adjusted nanoseconds.
    copy_range(f,'normalize_work',192,232,16)
    sample=borrow(f,'normalize_work',208,96,False)
    raw=borrow(f,'normalize_work',304,88,True)
    status=f.call(IMPORTS[1],'u64',sample,raw)
    end(f,raw);end(f,sample)
    accept(f,status,'snapshot',('normalize_work',))

    f.block('snapshot',(('snapshot_work','mutbuf'),))
    raw=borrow(f,'snapshot_work',304,88,False)
    output=borrow(f,'snapshot_work',392,144,True)
    status=f.call(IMPORTS[2],'u64',raw,output)
    end(f,output);end(f,raw)
    accept(f,status,'commit',('snapshot_work',))

    f.block('commit',(('commit_work','mutbuf'),))
    copy_range(f,'commit_work',392,0,144)
    copy_range(f,'commit_work',168,144,24)
    f.ret(f.const(0))
    f.block('refused',(('refused_status','u64'),));f.ret('refused_status')
    f.invalid()
    return f.finish()

def render():
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
        +'exports('+EXPORT+')\n'
        +'import '+IMPORTS[0]+'(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
        +'import '+IMPORTS[1]+'(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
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
        raise RuntimeError('Adjusted-resource source does not match author output')
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        exports=[EXPORT],imports=list(IMPORTS),HIA_executed=False,native_executed=False),sort_keys=True))

if __name__=='__main__':main()
