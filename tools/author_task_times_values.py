#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the native x86-64 USER_HZ=100 supplied-times snapshot component."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('Times source author requires Python without -O or -OO')

TOOLS=Path(__file__).resolve().parent
DEPENDENCY=TOOLS/'author_task_rusage_values.py'
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest()!='ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3':
    raise RuntimeError('Times source author dependency identity mismatch')
sys.path.insert(0,str(TOOLS))
from author_task_rusage_values import Function, HELPERS, shape

EXPORT='native_task_times_snapshot_values'
NANOSECONDS_PER_TICK=10000000

class TimesFunction(Function):
    def read(self,root,offset):
        return self.call('tt_read64','u64',root,self.const(offset))
    def write(self,root,offset,value):
        return self.call('tt_write64','u32',root,self.const(offset),value)

def snapshot():
    params=(('start_record','readbuf'),('start_output','mutbuf'))
    f=TimesFunction(EXPORT,params)
    shape(f,params,(48,32))
    f.block('valid',(('valid_record','readbuf'),('valid_output','mutbuf')))
    version=f.read('valid_record',0);rate=f.read('valid_record',8)
    accepted=f.all((f.op('compare.eq','bool',(version,f.const(1))),
                    f.op('compare.eq','bool',(rate,f.const(100)))))
    f.branch(accepted,'write',('valid_record','valid_output'),'invalid')
    f.block('write',(('write_record','readbuf'),('write_output','mutbuf')))
    divisor=f.const(NANOSECONDS_PER_TICK)
    # All conversions precede the first public store; the constant divisor is positive.
    values=[f.op('int.div.checked','u64',(f.read('write_record',16+8*i),divisor))for i in range(4)]
    for i,value in enumerate(values):f.write('write_output',8*i,value)
    f.ret(f.const(0));f.invalid()
    return f.finish()

def render():
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
        +'exports('+EXPORT+')\n'+snapshot()+HELPERS.replace('rr_','tt_'))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--write-to',type=Path);group.add_argument('--check',type=Path)
    args=parser.parse_args();raw=render().encode('ascii')
    if args.write_to:
        args.write_to.parent.mkdir(parents=True,exist_ok=True)
        with args.write_to.open('xb')as stream:stream.write(raw)
        if args.write_to.read_bytes()!=raw:raise RuntimeError('Times source readback mismatch')
    elif args.check.read_bytes()!=raw:
        raise RuntimeError('Times source does not match author output')
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        exports=[EXPORT],HIA_compiler_invocations=0,HIA_executed=False,native_executed=False),sort_keys=True))

if __name__=='__main__':main()
